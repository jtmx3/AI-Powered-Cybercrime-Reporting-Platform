using System;
using System.Data;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ACCP.Application.Auditing;
using ACCP.Application.Chat;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using ACCP.Web.Security;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Services.Chat;

public sealed class IntakeFormalReportService : IIntakeFormalReportService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly CaseAuthorizationService _authorization;

    public IntakeFormalReportService(
        IServiceScopeFactory scopes,
        CaseAuthorizationService authorization)
    {
        _scopes = scopes;
        _authorization = authorization;
    }

    public async Task<IntakeFormalReportDraft?> GetRequestedDraftAsync(
        Guid conversationId,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty)
            throw new ArgumentException("معرّف المحادثة غير صالح.");

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        return await db.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(
                IsolationLevel.Serializable, cancellationToken);
            db.ChangeTracker.Clear();

            var reporter = await RequireReporterAsync(db, cancellationToken);
            var conversation = await db.IntakeConversations.SingleOrDefaultAsync(
                x => x.Id == conversationId && x.ReporterId == reporter.Id,
                cancellationToken);
            if (conversation is null)
                throw NoAccess();

            if (conversation.Status != IntakeConversationStatus.AwaitingReportDecision ||
                conversation.CyberCaseId is not null ||
                conversation.FormalReportConsentAtUtc is not null)
            {
                await transaction.CommitAsync(cancellationToken);
                return null;
            }

            var stored = await db.IntakeConversationMessages.AsNoTracking()
                .Where(x => x.ConversationId == conversationId)
                .OrderBy(x => x.SequenceNumber)
                .Take(401)
                .ToListAsync(cancellationToken);

            if (stored.Count is 0 or > 400 || stored.Any(x =>
                    x.SequenceNumber <= 0 ||
                    x.Role is not (IntakeMessageRole.Reporter or IntakeMessageRole.Assistant) ||
                    (x.Role == IntakeMessageRole.Reporter && x.AuthorUserId != reporter.Id) ||
                    (x.Role == IntakeMessageRole.Assistant && x.AuthorUserId is not null)))
            {
                throw new InvalidOperationException("تعذر التحقق من سجل المحادثة.");
            }

            var history = stored.Select(x => new IntakeChatMessage(
                x.Role == IntakeMessageRole.Reporter ? IntakeChatRole.User : IntakeChatRole.Assistant,
                x.Content)).ToArray();
            var draft = IntakeConversationState.Extract(history).BuildRequestedReportDraft();
            await transaction.CommitAsync(cancellationToken);
            return draft;
        });
    }

    public async Task<IntakeFormalReportInfo> SubmitAsync(
        Guid conversationId,
        Guid? assessmentId,
        bool consent,
        CancellationToken cancellationToken = default)
    {
        if (!consent)
        {
            throw new InvalidOperationException(
                "يجب الموافقة صراحة على تقديم البلاغ.");
        }

        if (conversationId == Guid.Empty ||
            assessmentId == Guid.Empty)
        {
            throw new ArgumentException(
                "معرّف المحادثة أو التقييم غير صالح.");
        }

        var caseId = Guid.NewGuid();

        var caseNumber =
            $"ACCP-{DateTime.UtcNow:yyyyMMdd}-{caseId:N}";

        for (var attempt = 0; ; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                await using var scope = _scopes.CreateAsyncScope();

                var db = scope.ServiceProvider
                    .GetRequiredService<AccpDbContext>();

                var auditService = scope.ServiceProvider
                    .GetService<IAuditService>()
                    ?? new AuditService(
                        db,
                        scope.ServiceProvider.GetService<IPiiMaskingService>(),
                        scope.ServiceProvider.GetService<ISecretKeyProvider>());

                return await db.Database
                    .CreateExecutionStrategy()
                    .ExecuteAsync(async () =>
                    {
                        await using var transaction =
                            await db.Database.BeginTransactionAsync(
                                IsolationLevel.Serializable,
                                cancellationToken);

                        db.ChangeTracker.Clear();

                        var reporter = await RequireReporterAsync(
                            db,
                            cancellationToken);

                        var conversation = await db.IntakeConversations
                            .SingleOrDefaultAsync(
                                x => x.Id == conversationId &&
                                     x.ReporterId == reporter.Id,
                                cancellationToken);

                        if (conversation is null)
                        {
                            throw NoAccess();
                        }

                        var result = await SubmitCoreAsync(
                            db,
                            auditService,
                            conversation,
                            reporter,
                            assessmentId,
                            caseId,
                            caseNumber,
                            cancellationToken);

                        await transaction.CommitAsync(
                            cancellationToken);

                        return result;
                    });
            }
            catch (Exception exception) when (
                attempt < 2 &&
                IsRetryableConflict(exception))
            {
                await Task.Delay(
                    TimeSpan.FromMilliseconds(
                        40 * (attempt + 1)),
                    cancellationToken);
            }
        }
    }

    private static async Task<IntakeFormalReportInfo> SubmitCoreAsync(
        AccpDbContext db,
        IAuditService auditService,
        IntakeConversation conversation,
        ApplicationUser reporter,
        Guid? assessmentId,
        Guid caseId,
        string caseNumber,
        CancellationToken ct)
    {
        // إعادة المحاولة ترجع البلاغ الموجود حتى بعد تعيينه أو إغلاقه.
        if (conversation.CyberCaseId is { } existingCaseId)
        {
            if (conversation.FormalReportAssessmentId != assessmentId ||
                conversation.FormalReportConsentAtUtc is null)
            {
                throw new InvalidOperationException(
                    "هذه المحادثة مرتبطة ببلاغ مقدم بتقييم آخر.");
            }

            var existing = await db.CyberCases
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    x => x.Id == existingCaseId &&
                         x.ReporterId == reporter.Id &&
                         x.Path == CasePath.FormalReport,
                    ct);

            if (existing is null)
            {
                throw new InvalidOperationException(
                    "تعذر التحقق من البلاغ المرتبط بالمحادثة.");
            }

            return ToInfo(
                conversation,
                existing,
                true);
        }

        if (conversation.Status !=
                IntakeConversationStatus.AwaitingReportDecision ||
            conversation.FormalReportAssessmentId is not null ||
            conversation.FormalReportConsentAtUtc is not null)
        {
            throw new InvalidOperationException(
                "المحادثة غير جاهزة لتقديم بلاغ جديد.");
        }

        CaseRiskAssessment? validated = null;
        IntakeFormalReportDraft? requestedDraft = null;
        IntakeConversationState? extractedState = null;
        IntakeRiskAssessment? assessment = null;

        if (assessmentId is { } selectedAssessmentId)
        {
            assessment = await db.IntakeRiskAssessments.AsNoTracking()
                .SingleOrDefaultAsync(x => x.Id == selectedAssessmentId &&
                                           x.ConversationId == conversation.Id, ct);
            if (assessment is null)
                throw new InvalidOperationException("التقييم المطلوب غير متاح لهذه المحادثة.");

            validated = new CaseRiskAssessment(
                assessment.Title, assessment.Summary, assessment.IncidentType,
                assessment.RiskPercentage, assessment.RiskExplanation);
            if (!validated.ShouldOfferFormalReport)
                throw new InvalidOperationException("تقييم الخطورة لم يعد مؤهلاً لمسار البلاغ.");

            var lastMessage = await db.IntakeConversationMessages.AsNoTracking()
                .Where(x => x.ConversationId == conversation.Id)
                .OrderByDescending(x => x.SequenceNumber)
                .FirstOrDefaultAsync(ct);
            var lastReporterMessage = await db.IntakeConversationMessages.AsNoTracking()
                .Where(x => x.ConversationId == conversation.Id && x.Role == IntakeMessageRole.Reporter)
                .OrderByDescending(x => x.SequenceNumber)
                .FirstOrDefaultAsync(ct);

            if (lastMessage is null || lastReporterMessage is null ||
                lastMessage.Id != assessment.AssistantMessageId ||
                lastMessage.Role != IntakeMessageRole.Assistant || lastMessage.AuthorUserId is not null ||
                lastReporterMessage.AuthorUserId != reporter.Id ||
                lastReporterMessage.SequenceNumber != assessment.BasedOnSequenceNumber ||
                lastMessage.SequenceNumber <= lastReporterMessage.SequenceNumber ||
                lastMessage.OperationId == Guid.Empty || lastMessage.OperationId != lastReporterMessage.OperationId)
                throw new InvalidOperationException("تغيرت المحادثة أو التقييم. حدّث المحادثة وراجع التقييم الأخير قبل التقديم.");
        }
        else
        {
            var stored = await db.IntakeConversationMessages.AsNoTracking()
                .Where(x => x.ConversationId == conversation.Id)
                .OrderBy(x => x.SequenceNumber)
                .Take(401)
                .ToListAsync(ct);
            if (stored.Count is 0 or > 400 || stored.Any(x =>
                    x.SequenceNumber <= 0 ||
                    x.Role is not (IntakeMessageRole.Reporter or IntakeMessageRole.Assistant) ||
                    (x.Role == IntakeMessageRole.Reporter && x.AuthorUserId != reporter.Id) ||
                    (x.Role == IntakeMessageRole.Assistant && x.AuthorUserId is not null)))
                throw new InvalidOperationException("تعذر التحقق من سجل المحادثة.");

            var history = stored.Select(x => new IntakeChatMessage(
                x.Role == IntakeMessageRole.Reporter ? IntakeChatRole.User : IntakeChatRole.Assistant,
                x.Content)).ToArray();
            extractedState = IntakeConversationState.Extract(history);
            requestedDraft = extractedState.BuildRequestedReportDraft();
            if (requestedDraft is null)
                throw new InvalidOperationException("لم تعد مسودة البلاغ متاحة. حدّث المحادثة وراجعها من جديد.");

            var lastMessage = stored[^1];
            var lastReporterMessage = stored.LastOrDefault(x => x.Role == IntakeMessageRole.Reporter);
            if (lastReporterMessage is null || lastMessage.Role != IntakeMessageRole.Assistant ||
                lastMessage.AuthorUserId is not null || lastMessage.SequenceNumber <= lastReporterMessage.SequenceNumber ||
                lastMessage.OperationId == Guid.Empty || lastMessage.OperationId != lastReporterMessage.OperationId)
                throw new InvalidOperationException("تغيرت المحادثة. حدّثها وراجع مسودة البلاغ الأخيرة قبل التقديم.");
        }

        var now = DateTime.UtcNow;

        var report = new CyberCase
        {
            Id = caseId,
            CaseNumber = caseNumber,
            ReporterId = reporter.Id,
            Title = validated?.Title ?? requestedDraft!.Title,
            Description = FormatSubmittedDescription(validated?.Summary ?? requestedDraft!.Summary),
            IncidentType = validated?.IncidentType ?? requestedDraft!.IncidentType,

            // لا ننشئ درجة خطورة رقمية للبلاغات التي طلبها المستخدم مباشرة، لكن نضبط مستوى الأولوية التشغيلي للموظفين.
            SeverityLevel = validated is not null
                ? (validated.RiskPercentage >= 90m ? SeverityLevel.Critical : SeverityLevel.High)
                : ResolveOperationalSeverity(extractedState),

            Status = CaseStatus.New,
            Path = CasePath.FormalReport,
            CreatedAtUtc = now,
            IsReporterIdentityDisclosed = false
        };

        db.CyberCases.Add(report);

        conversation.CyberCase = report;
        conversation.CyberCaseId = report.Id;
        conversation.FormalReportAssessmentId = assessment?.Id;
        conversation.FormalReportConsentAtUtc = now;
        conversation.Status =
            IntakeConversationStatus.AwaitingOfficer;
        conversation.UpdatedAtUtc = now;

        db.UserNotifications.Add(new UserNotification
        {
            RecipientUserId = reporter.Id,
            CyberCase = report,
            CyberCaseId = report.Id,
            Type = NotificationType.General,
            Title = "تم تقديم البلاغ",
            Message =
                $"تم تسجيل بلاغك رقم {report.CaseNumber} وهو بانتظار متابعة الموظف المختص.",
            IsRead = false,
            CreatedAtUtc = now
        });

        // إشعار الموظفين الفعّالين بوصول بلاغ جديد في طابور الاستلام دون كشف أي بيانات تعريفية للمشتكي.
        var officerRoleId = await db.Roles
            .AsNoTracking()
            .Where(r => r.Name == IdentityRoles.Officer)
            .Select(r => (Guid?)r.Id)
            .FirstOrDefaultAsync(ct);

        if (officerRoleId.HasValue)
        {
            var officerUserIds = await db.UserRoles
                .AsNoTracking()
                .Where(ur => ur.RoleId == officerRoleId.Value)
                .Select(ur => ur.UserId)
                .Distinct()
                .Take(200)
                .ToListAsync(ct);

            if (officerUserIds.Count > 0)
            {
                var officerAccounts = await db.Users
                    .AsNoTracking()
                    .Where(u => officerUserIds.Contains(u.Id) && u.IsActive)
                    .Select(u => new { u.Id, u.LockoutEnabled, u.LockoutEnd })
                    .ToListAsync(ct);

                var nowOffset = DateTimeOffset.UtcNow;
                foreach (var officerAccount in officerAccounts.Where(u =>
                             !u.LockoutEnabled || u.LockoutEnd is null || u.LockoutEnd <= nowOffset))
                {
                    db.UserNotifications.Add(new UserNotification
                    {
                        RecipientUserId = officerAccount.Id,
                        CyberCase = report,
                        CyberCaseId = report.Id,
                        Type = NotificationType.General,
                        Title = "بلاغ جديد بانتظار الاستلام",
                        Message = $"وصل بلاغ جديد رقم {report.CaseNumber} إلى لوحة الموظفين وهو بانتظار الاستلام.",
                        IsRead = false,
                        CreatedAtUtc = now
                    });
                }
            }
        }

        // حفظ البلاغ والموافقة والإشعارات أولاً ثم ختم سجل التدقيق عبر سلسلة الحيازة ضمن المعاملة نفسها.
        await db.SaveChangesAsync(ct);

        await auditService.WriteAsync(
            new AuditLogRequest
            {
                Action = AuditAction.CaseCreated,
                ActorUserId = null,
                ActorEmail = null,
                ActorRole = IdentityRoles.User,
                CyberCaseId = report.Id,
                EntityType = nameof(CyberCase),
                EntityId = report.Id,
                Description = assessment is null
                    ? $"تم إنشاء البلاغ {report.CaseNumber} بعد مراجعة المشتكي للمسودة وموافقته الصريحة."
                    : $"تم إنشاء البلاغ {report.CaseNumber} بموافقة المشتكي اعتمادًا على التقييم {assessment.Id:D}.",
                CorrelationId = conversation.Id.ToString("N"),
                IsSuccessful = true
            },
            ct);

        return ToInfo(
            conversation,
            report,
            false);
    }

    private async Task<ApplicationUser> RequireReporterAsync(
        AccpDbContext db,
        CancellationToken ct)
    {
        var actor =
            await _authorization.GetCurrentActorAsync(ct);

        if (actor is null ||
            !actor.HasRole(IdentityRoles.User))
        {
            throw NoAccess();
        }

        var account = await db.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(
                x => x.Id == actor.UserId,
                ct);

        var roles = await db.UserRoles
            .Where(x => x.UserId == actor.UserId)
            .Join(
                db.Roles,
                x => x.RoleId,
                x => x.Id,
                (_, role) => role.Name)
            .ToListAsync(ct);

        if (account is null ||
            !account.IsActive ||
            (account.LockoutEnabled &&
             account.LockoutEnd > DateTimeOffset.UtcNow) ||
            roles.Count != 1 ||
            roles[0] != IdentityRoles.User)
        {
            throw NoAccess();
        }

        var confirmed =
            await _authorization.GetCurrentActorAsync(ct);

        if (confirmed?.UserId != actor.UserId ||
            !confirmed.HasRole(IdentityRoles.User))
        {
            throw NoAccess();
        }

        return account;
    }

    private static IntakeFormalReportInfo ToInfo(
        IntakeConversation conversation,
        CyberCase report,
        bool alreadySubmitted)
    {
        return new IntakeFormalReportInfo(
            conversation.Id,
            report.Id,
            report.CaseNumber,
            conversation.FormalReportAssessmentId,
            conversation.FormalReportConsentAtUtc!.Value,
            alreadySubmitted);
    }

    private static bool IsRetryableConflict(
        Exception exception)
    {
        return exception is DbUpdateConcurrencyException ||
               exception is SqlException
               {
                   Number: 1205 or 2601 or 2627
               } ||
               exception is DbUpdateException
               {
                   InnerException: SqlException
                   {
                       Number: 1205 or 2601 or 2627
                   }
               };
    }

    private static SeverityLevel ResolveOperationalSeverity(IntakeConversationState? state)
    {
        if (state is null)
            return SeverityLevel.Medium;

        if (state.IsImmediatePhysicalDanger ||
            (state.IsMinor && (state.HasSexualImageThreat || state.HasIntimateImageMention || state.IsGeneralBlackmailContext)))
            return SeverityLevel.Critical;

        if (state.HasSexualImageThreat ||
            state.IsBankOtpFraudContext ||
            state.IsGeneralBlackmailContext ||
            state.IsHackingContext)
            return SeverityLevel.High;

        return SeverityLevel.Medium;
    }

    private static string FormatSubmittedDescription(string summary)
    {
        const string draftDisclaimer =
            "مسودة أولية أُعدّت من المعلومات التي ذكرها المبلّغ في هذه المحادثة، وتحتاج مراجعته وتصحيحه قبل التقديم.";

        if (!summary.StartsWith(draftDisclaimer, StringComparison.Ordinal))
        {
            return summary;
        }

        var body = summary[draftDisclaimer.Length..].TrimStart('\r', '\n', ' ');
        return string.IsNullOrWhiteSpace(body)
            ? "ملخص الواقعة المُقدَّم بعد مراجعة المبلّغ وموافقته الصريحة."
            : "ملخص الواقعة المُقدَّم بعد مراجعة المبلّغ وموافقته الصريحة:\n" + body;
    }

    private static UnauthorizedAccessException NoAccess()
    {
        return new UnauthorizedAccessException(
            "تعذر الوصول إلى المحادثة.");
    }
}
