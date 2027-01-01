using System;
using System.Data;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ACCP.Application.Chat;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Web.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Services.Chat;

public sealed class StaffIntakeHistoryService : IStaffIntakeHistoryService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly CaseAuthorizationService _authorization;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly IWebHostEnvironment _environment;
    private readonly IPiiMaskingService _piiMasking;

    public StaffIntakeHistoryService(
        IServiceScopeFactory scopes,
        CaseAuthorizationService authorization,
        IHttpContextAccessor httpContextAccessor,
        IWebHostEnvironment environment,
        IPiiMaskingService? piiMasking = null)
    {
        _scopes = scopes;
        _authorization = authorization;
        _httpContextAccessor = httpContextAccessor;
        _environment = environment;
        _piiMasking = piiMasking ?? new ACCP.Infrastructure.Security.PiiMaskingService();
    }

    public async Task<StaffIntakeHistory?> GetForCaseAsync(
        Guid caseId,
        CancellationToken cancellationToken = default)
    {
        if (caseId == Guid.Empty)
        {
            throw new ArgumentException(
                "معرّف القضية غير صالح.");
        }

        await using var scope = _scopes.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<AccpDbContext>();

        return await db.Database
            .CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using var transaction =
                    await db.Database.BeginTransactionAsync(
                        IsolationLevel.Serializable,
                        cancellationToken);

                var actor =
                    await _authorization.GetCurrentActorAsync(
                        cancellationToken);

                if (actor is null || !actor.HasRole("OFFICER"))
                    throw NoAccess();

                var account = await db.Users
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        x => x.Id == actor.UserId,
                        cancellationToken);

                var roles = await db.UserRoles
                    .Where(x => x.UserId == actor.UserId)
                    .Join(
                        db.Roles,
                        x => x.RoleId,
                        x => x.Id,
                        (_, role) => role.Name)
                    .ToListAsync(cancellationToken);

                // GetCurrentActorAsync already revalidated MFA or the narrowly
                // scoped local Admin exemption against current account state.
                // A Blazor circuit may have no live HttpContext; in that case
                // the returned actor is the authoritative validated principal.
                var currentContext = _httpContextAccessor.HttpContext;
                var hasLocalAdminExemption =
                    roles.Contains(IdentityRoles.Admin) &&
                    actor.HasRole(IdentityRoles.Admin) &&
                    (currentContext is null ||
                     LocalDevelopmentMfaExemption
                         .HasValidPrincipalClaim(
                             currentContext.User,
                             _environment,
                             account?.Email,
                             hasAdminRole: true) &&
                     LocalDevelopmentMfaExemption.IsLoopbackRequest(
                         currentContext));

                if (account is null ||
                    !account.IsActive ||
                    (!account.TwoFactorEnabled &&
                     !hasLocalAdminExemption) ||
                    !roles.Contains("OFFICER") ||
                    (account.LockoutEnabled &&
                     account.LockoutEnd > DateTimeOffset.UtcNow))
                {
                    throw NoAccess();
                }

                // التحقق من علاقة الموظف بالقضية قبل قراءة المحادثة.
                var cyberCase = await db.CyberCases
                    .AsNoTracking()
                    .Where(x => x.Id == caseId)
                    .Select(x => new CyberCase
                    {
                        Id = x.Id,
                        CaseNumber = x.CaseNumber,
                        Title = x.Title,
                        Description = x.Description,
                        IncidentType = x.IncidentType,
                        SeverityLevel = x.SeverityLevel,
                        ReporterId = x.ReporterId,
                        Path = x.Path,
                        AssignedOfficerId = x.AssignedOfficerId,

                        Collaborators = x.Collaborators
                            .Where(c => c.IsActive)
                            .Select(c => new CaseCollaborator
                            {
                                CyberCaseId = c.CyberCaseId,
                                OfficerId = c.OfficerId,
                                IsActive = c.IsActive
                            })
                            .ToList()
                    })
                    .SingleOrDefaultAsync(cancellationToken);

                if (cyberCase is null ||
                    cyberCase.Path != CasePath.FormalReport ||
                    !CaseAccessPolicy.IsAllowed(
                        actor,
                        cyberCase,
                        CasePermission.ReadDetails))
                {
                    throw NoAccess();
                }

                var conversation = await db.IntakeConversations
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        x => x.CyberCaseId == caseId,
                        cancellationToken);

                if (conversation is null)
                {
                    // البلاغات القديمة قد لا ترتبط بمحادثة استقبال.
                    await transaction.CommitAsync(
                        cancellationToken);

                    return (StaffIntakeHistory?)null;
                }

                if (conversation.ReporterId != cyberCase.ReporterId ||
                    conversation.FormalReportConsentAtUtc is not { } consentAt)
                {
                    throw InvalidHistory();
                }

                CaseRiskAssessment? assessment = null;
                IntakeRiskAssessment? stored = null;
                IntakeConversationMessage? approvedMessage = null;
                if (conversation.FormalReportAssessmentId is { } assessmentId)
                {
                    stored = await db.IntakeRiskAssessments.AsNoTracking()
                        .SingleOrDefaultAsync(x => x.Id == assessmentId &&
                                                   x.ConversationId == conversation.Id,
                            cancellationToken);
                    if (stored is null)
                        throw InvalidHistory();

                    assessment = new CaseRiskAssessment(
                        _piiMasking.MaskSensitiveText(stored.Title),
                        _piiMasking.MaskSensitiveText(stored.Summary),
                        _piiMasking.MaskSensitiveText(stored.IncidentType),
                        stored.RiskPercentage,
                        _piiMasking.MaskSensitiveText(stored.RiskExplanation));
                    if (!assessment.ShouldOfferFormalReport)
                        throw InvalidHistory();

                    approvedMessage = await db.IntakeConversationMessages.AsNoTracking()
                        .SingleOrDefaultAsync(x => x.ConversationId == conversation.Id &&
                                                   x.Id == stored.AssistantMessageId,
                            cancellationToken);
                    if (approvedMessage is null ||
                        approvedMessage.Role != IntakeMessageRole.Assistant ||
                        approvedMessage.AuthorUserId is not null ||
                        approvedMessage.SequenceNumber <= stored.BasedOnSequenceNumber)
                        throw InvalidHistory();
                }

                // لا نوسّع الصلاحية: يسبق قراءة المحادثة تحقق CaseAccessPolicy أعلاه.
                // في المسارين نعرض فقط المحادثة المرتبطة بالبلاغ الذي استلمه هذا الموظف.
                var messages = await db.IntakeConversationMessages.AsNoTracking()
                    .Where(x => x.ConversationId == conversation.Id)
                    .OrderBy(x => x.SequenceNumber)
                    .Take(401)
                    .ToListAsync(cancellationToken);

                if (messages.Count == 0 ||
                    messages.Count > 400 ||
                    messages.Any(x =>
                        x.SequenceNumber <= 0 ||
                        x.Role is not (
                            IntakeMessageRole.Reporter or
                            IntakeMessageRole.Assistant) ||
                        (x.Role == IntakeMessageRole.Reporter &&
                         x.AuthorUserId != conversation.ReporterId) ||
                        (x.Role == IntakeMessageRole.Assistant &&
                         x.AuthorUserId is not null)))
                {
                    throw InvalidHistory();
                }

                var historyForExtraction = messages.Select(x => new IntakeChatMessage(
                    x.Role == IntakeMessageRole.Reporter ? IntakeChatRole.User : IntakeChatRole.Assistant,
                    x.Content)).ToArray();
                var extractedState = IntakeConversationState.Extract(historyForExtraction);

                if (stored is not null && approvedMessage is not null)
                {
                    var basis = messages.SingleOrDefault(
                        x => x.SequenceNumber == stored.BasedOnSequenceNumber);
                    if (basis is null || basis.Role != IntakeMessageRole.Reporter ||
                        basis.OperationId == Guid.Empty ||
                        basis.OperationId != approvedMessage.OperationId ||
                        messages[^1].Id != approvedMessage.Id)
                        throw InvalidHistory();
                }
                else
                {
                    if (extractedState.BuildRequestedReportDraft() is null)
                        throw InvalidHistory();

                    var latestReporter = messages.LastOrDefault(
                        x => x.Role == IntakeMessageRole.Reporter);
                    if (latestReporter is null || messages[^1].Role != IntakeMessageRole.Assistant ||
                        messages[^1].AuthorUserId is not null ||
                        messages[^1].SequenceNumber <= latestReporter.SequenceNumber ||
                        messages[^1].OperationId == Guid.Empty ||
                        messages[^1].OperationId != latestReporter.OperationId)
                        throw InvalidHistory();
                }

                var copiedEvidenceCount = await db.EvidenceItems
                    .AsNoTracking()
                    .CountAsync(x => x.CyberCaseId == caseId, cancellationToken);

                var confirmed =
                    await _authorization.GetCurrentActorAsync(
                        cancellationToken);

                if (confirmed?.UserId != actor.UserId ||
                    !confirmed.HasRole("OFFICER"))
                {
                    throw NoAccess();
                }

                var detailedReport = BuildDetailedReport(
                    cyberCase,
                    conversation,
                    extractedState,
                    assessment,
                    copiedEvidenceCount,
                    messages.Count);

                var result = new StaffIntakeHistory(
                    conversation.Id,
                    consentAt,
                    assessment,
                    messages.Select(x => new StaffIntakeMessage(
                        x.SequenceNumber,
                        x.Role == IntakeMessageRole.Reporter
                            ? IntakeChatRole.User
                            : IntakeChatRole.Assistant,
                        _piiMasking.MaskSensitiveText(x.Content),
                        x.CreatedAtUtc))
                    .ToArray(),
                    detailedReport);

                await transaction.CommitAsync(
                    cancellationToken);

                return result;
            });
    }

    private StaffDetailedIntakeReport BuildDetailedReport(
        CyberCase cyberCase,
        IntakeConversation conversation,
        IntakeConversationState state,
        CaseRiskAssessment? assessment,
        int copiedEvidenceCount,
        int intakeMessageCount)
    {
        var notes = new List<string>();
        if (state.IsImmediatePhysicalDanger)
            notes.Add("أولوية قصوى: وردت مؤشرات خطر جسدي مباشر؛ تحقق من سلامة المشتكي وتواصله مع الطوارئ (911).");
        if (state.IsMinor)
            notes.Add("حماية القاصرين: أفاد المشتكي بأنه قاصر؛ تعامل بلطف ودون لوم ولا تطلب صورًا خاصة أو أسرارًا، وتابع وفق إجراءات حماية القاصرين.");
        if (state.HasSensitiveMediaWithheld)
            notes.Add("مرفق حساس محجوب: تم حجب صورة حساسة احترازيًا قبل الحفظ والتحليل؛ لم تُخزّن ولم تُرفق في البلاغ.");
        if (state.HasIntimateImageMention || state.IsAiModifiedImage)
            notes.Add("محتوى صور خاصة/معدّلة: لا تطلب رفع الصور الحميمية أو المعدّلة عبر الشات؛ اعتمد على رسائل التهديد وبيانات الحساب والقنوات الرسمية.");
        if (state.HasSharedOtp || state.MentionsCredentialRequest || state.IsBankOtpFraudContext)
            notes.Add("احتيال مالي/بيانات دخول: لا تطلب رموز OTP أو كلمات مرور أو أرقام بطاقات؛ وجّه للتحقق من إيقاف الحساب البنكي وتوثيق إشعارات التحويل.");
        if (copiedEvidenceCount > 0)
            notes.Add($"يوجد ({copiedEvidenceCount}) دليل/مرفق مرتبط بالبلاغ (تبقى الأدلة المقيدة غير معروضة تلقائيًا إلا وفق الصلاحيات).");
        notes.Add("الخصوصية: هوية حساب المشتكي محجوبة افتراضيًا، وجميع أرقام الهواتف والبريد ورموز التحقق في هذا التقرير محجوبة آليًا.");

        var executiveSummary = _piiMasking.MaskSensitiveText(
            !string.IsNullOrWhiteSpace(cyberCase.Description)
                ? cyberCase.Description
                : assessment?.Summary ?? state.BuildCumulativeSummary());

        return new StaffDetailedIntakeReport(
            CaseNumber: cyberCase.CaseNumber ?? string.Empty,
            Title: _piiMasking.MaskSensitiveText(cyberCase.Title ?? assessment?.Title ?? "بلاغ إلكتروني"),
            IncidentType: _piiMasking.MaskSensitiveText(cyberCase.IncidentType ?? assessment?.IncidentType ?? "غير محدد"),
            SeverityLevel: cyberCase.SeverityLevel,
            ConversationStatus: conversation.Status,
            ExecutiveSummary: executiveSummary,
            Platforms: state.Platforms.ToArray(),
            DemandedAmount: state.DemandedAmount,
            TransferredAmount: state.TransferredAmount,
            AdditionalDemandedAmount: state.AdditionalDemandedAmount,
            HasPaidMoney: state.HasPaidMoney,
            IsImmediatePhysicalDanger: state.IsImmediatePhysicalDanger,
            IsMinor: state.IsMinor,
            ReporterAge: state.ReporterAge,
            IsThreatOngoing: state.IsThreatOngoing,
            IsInSafePlace: state.IsInSafePlace,
            HasIntimateImageMention: state.HasIntimateImageMention,
            IsAiModifiedImage: state.IsAiModifiedImage,
            HasSensitiveMediaWithheld: state.HasSensitiveMediaWithheld,
            HasSharedOtp: state.HasSharedOtp,
            HasBankAccountFrozen: state.HasBankAccountFrozen,
            MentionsCredentialRequest: state.MentionsCredentialRequest,
            HasSavedEvidence: state.HasSavedMessagesOrEvidence,
            CopiedEvidenceCount: copiedEvidenceCount,
            IntakeMessageCount: intakeMessageCount,
            OfficerGuidanceNotes: notes);
    }

    private static UnauthorizedAccessException NoAccess() =>
        new("لا تملك صلاحية عرض سجل استقبال هذه القضية.");

    private static InvalidOperationException InvalidHistory() =>
        new("تعذر التحقق من سجل الاستقبال والتقييم المعتمد.");
}
