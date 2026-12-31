using System.Text.RegularExpressions;
using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Security;

public sealed class AuthorizedAuditService : IAuditService
{
    private readonly CaseAuthorizationService _authorization;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly AuditService _writer;
    private readonly IPiiMaskingService _piiMasking;

    public AuthorizedAuditService(
        CaseAuthorizationService authorization,
        IServiceScopeFactory scopeFactory,
        AuditService writer,
        IPiiMaskingService? piiMasking = null)
    {
        _authorization = authorization;
        _scopeFactory = scopeFactory;
        _writer = writer;
        _piiMasking = piiMasking ?? new PiiMaskingService();
    }

    // تسجيل الأحداث يستخدم نطاق العملية الأصلية.
    // يشمل ذلك محاولات الدخول الفاشلة قبل تسجيل الدخول.
    public Task<AuditLog> WriteAsync(
        AuditLogRequest request,
        CancellationToken cancellationToken = default) =>
        _writer.WriteAsync(
            request,
            cancellationToken);

    public Task<IReadOnlyList<AuditLog>> GetLatestAsync(
        int take = 200,
        CancellationToken cancellationToken = default) =>
        ReadAsAdminAsync(
            service => service.GetLatestAsync(
                take,
                cancellationToken),
            cancellationToken);

    public Task<IReadOnlyList<AuditLog>> GetForCaseAsync(
        Guid cyberCaseId,
        int take = 200,
        CancellationToken cancellationToken = default) =>
        ReadAsAdminAsync(
            service => service.GetForCaseAsync(
                cyberCaseId,
                take,
                cancellationToken),
            cancellationToken);

    public Task<IReadOnlyList<AuditLog>> SearchAsync(
        string? searchTerm = null,
        AuditAction? action = null,
        bool? isSuccessful = null,
        int take = 500,
        CancellationToken cancellationToken = default) =>
        ReadAsAdminAsync(
            service => service.SearchAsync(
                searchTerm,
                action,
                isSuccessful,
                take,
                cancellationToken),
            cancellationToken,
            searchTerm);

    private async Task<IReadOnlyList<AuditLog>> ReadAsAdminAsync(
        Func<AuditService, Task<IReadOnlyList<AuditLog>>> operation,
        CancellationToken cancellationToken,
        string? searchTerm = null)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var actor = await _authorization.GetCurrentActorAsync(
            cancellationToken);

        if (actor is null ||
            !actor.IsAuthenticated ||
            !actor.IsActive ||
            actor.UserId == Guid.Empty ||
            !actor.HasRole(IdentityRoles.Admin))
        {
            throw new UnauthorizedAccessException(
                "قراءة سجل التدقيق متاحة للمدير فقط. " +
                "تأكد من صلاحية حسابك وسجّل الدخول مجددًا.");
        }

        await using var scope = _scopeFactory.CreateAsyncScope();

        var service = scope.ServiceProvider
            .GetRequiredService<AuditService>();
        var db = scope.ServiceProvider
            .GetRequiredService<AccpDbContext>();

        var logs = await operation(service);
        if (logs.Count == 0)
        {
            return logs;
        }

        await RedactReporterIdentityForStaffAsync(db, logs, cancellationToken);

        var cleanTerm = searchTerm?.Trim();
        if (string.IsNullOrWhiteSpace(cleanTerm))
        {
            return logs;
        }

        // Prevent search-oracle correlation against redacted historical PII in Description/FailureReason.
        var caseIds = logs
            .Where(l => l.CyberCaseId.HasValue)
            .Select(l => l.CyberCaseId!.Value)
            .Distinct()
            .ToList();

        var matchingCaseIds = caseIds.Count == 0
            ? new HashSet<Guid>()
            : (await db.CyberCases
                .AsNoTracking()
                .Where(c => caseIds.Contains(c.Id) && c.CaseNumber.Contains(cleanTerm))
                .Select(c => c.Id)
                .ToListAsync(cancellationToken))
                .ToHashSet();

        var parsedGuid = Guid.TryParse(cleanTerm, out var searchedGuid) ? searchedGuid : (Guid?)null;

        return logs.Where(log =>
            (parsedGuid.HasValue &&
             (log.ActorUserId == parsedGuid ||
              log.CyberCaseId == parsedGuid ||
              log.EntityId == parsedGuid)) ||
            (!string.IsNullOrEmpty(log.ActorEmail) &&
             log.ActorEmail.Contains(cleanTerm, StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrEmpty(log.ActorRole) &&
             log.ActorRole.Contains(cleanTerm, StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrEmpty(log.EntityType) &&
             log.EntityType.Contains(cleanTerm, StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrEmpty(log.Description) &&
             log.Description.Contains(cleanTerm, StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrEmpty(log.FailureReason) &&
             log.FailureReason.Contains(cleanTerm, StringComparison.OrdinalIgnoreCase)) ||
            (log.CyberCaseId.HasValue && matchingCaseIds.Contains(log.CyberCaseId.Value)))
            .ToList();
    }

    private async Task RedactReporterIdentityForStaffAsync(
        AccpDbContext db,
        IReadOnlyList<AuditLog> logs,
        CancellationToken cancellationToken)
    {
        // Identify accounts that hold the USER role independently of any staff role,
        // plus accounts that hold staff roles, so:
        //  - auth/logout/2FA events for ANY user holding USER (including dual-role USER+staff) are redacted
        //  - events on a case/entity owned by the actor are redacted (including CyberCaseId & EntityId)
        //  - normal staff actions on OTHER users' cases retain full staff accountability.
        // NEW-L-02: Resolve only the user IDs referenced by this log batch (direct actor/entity IDs
        // plus users matched by ActorEmail) instead of loading the entire UserRoles table into memory.
        var candidateEmails = logs
            .Where(log => !string.IsNullOrWhiteSpace(log.ActorEmail))
            .Select(log => log.ActorEmail!.Trim().ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var matchedUsersByEmail = candidateEmails.Count == 0
            ? []
            : await db.Users
                .AsNoTracking()
                .Where(u => u.NormalizedEmail != null && candidateEmails.Contains(u.NormalizedEmail))
                .Select(u => new { u.Id, Email = u.NormalizedEmail! })
                .ToListAsync(cancellationToken);

        var relevantUserIds = logs
            .SelectMany(log => new[]
            {
                log.ActorUserId,
                string.Equals(log.EntityType, nameof(ApplicationUser), StringComparison.OrdinalIgnoreCase)
                    ? log.EntityId
                    : null
            })
            .Where(id => id.HasValue && id.Value != Guid.Empty)
            .Select(id => id!.Value)
            .Concat(matchedUsersByEmail.Select(u => u.Id))
            .Distinct()
            .ToList();

        var relevantUserRoles = relevantUserIds.Count == 0
            ? []
            : await db.UserRoles
                .AsNoTracking()
                .Where(ur => relevantUserIds.Contains(ur.UserId))
                .Join(
                    db.Roles.AsNoTracking(),
                    ur => ur.RoleId,
                    r => r.Id,
                    (ur, r) => new { ur.UserId, r.Name })
                .Where(x =>
                    x.Name == IdentityRoles.User ||
                    x.Name == IdentityRoles.Admin ||
                    x.Name == IdentityRoles.Officer ||
                    x.Name == "SUPERVISOR")
                .ToListAsync(cancellationToken);

        var usersWithUserRoleIds = relevantUserRoles
            .Where(x => x.Name == IdentityRoles.User)
            .Select(x => x.UserId)
            .ToHashSet();

        var staffUserIds = relevantUserRoles
            .Where(x =>
                x.Name == IdentityRoles.Admin ||
                x.Name == IdentityRoles.Officer ||
                x.Name == "SUPERVISOR")
            .Select(x => x.UserId)
            .ToHashSet();

        var candidateUserIds = logs
            .SelectMany(log => new[]
            {
                log.ActorUserId,
                string.Equals(log.EntityType, nameof(ApplicationUser), StringComparison.OrdinalIgnoreCase)
                    ? log.EntityId
                    : null
            })
            .Where(id => id.HasValue && id.Value != Guid.Empty && !staffUserIds.Contains(id.Value))
            .Select(id => id!.Value)
            .Distinct()
            .ToList();

        var reporterOnlyIds = candidateUserIds.Count == 0
            ? new HashSet<Guid>()
            : (await db.Users
                .AsNoTracking()
                .Where(u => candidateUserIds.Contains(u.Id))
                .Select(u => u.Id)
                .ToListAsync(cancellationToken))
                .ToHashSet();

        var reporterOnlyNormalizedEmails = matchedUsersByEmail
            .Where(u => !staffUserIds.Contains(u.Id))
            .Select(u => u.Email)
            .ToHashSet(StringComparer.Ordinal);

        var usersWithUserRoleNormalizedEmails = matchedUsersByEmail
            .Where(u => usersWithUserRoleIds.Contains(u.Id))
            .Select(u => u.Email)
            .ToHashSet(StringComparer.Ordinal);

        // Resolve reporter ownership for every case/evidence/intake entity referenced by these logs
        // so dual-role accounts (USER + OFFICER/ADMIN/SUPERVISOR) acting on their own report are also redacted.
        var evidenceEntityIds = logs
            .Where(l => string.Equals(l.EntityType, nameof(Evidence), StringComparison.OrdinalIgnoreCase) &&
                        l.EntityId.HasValue && l.EntityId.Value != Guid.Empty)
            .Select(l => l.EntityId!.Value)
            .Distinct()
            .ToList();

        var evidenceCaseById = evidenceEntityIds.Count == 0
            ? new Dictionary<Guid, Guid>()
            : await db.EvidenceItems
                .AsNoTracking()
                .Where(e => evidenceEntityIds.Contains(e.Id))
                .Select(e => new { e.Id, e.CyberCaseId })
                .ToDictionaryAsync(e => e.Id, e => e.CyberCaseId, cancellationToken);

        var revisionEntityIds = logs
            .Where(l => string.Equals(l.EntityType, nameof(EvidenceRevision), StringComparison.OrdinalIgnoreCase) &&
                        l.EntityId.HasValue && l.EntityId.Value != Guid.Empty)
            .Select(l => l.EntityId!.Value)
            .Distinct()
            .ToList();

        var revisionCaseById = revisionEntityIds.Count == 0
            ? new Dictionary<Guid, Guid>()
            : await db.EvidenceRevisions
                .AsNoTracking()
                .Where(r => revisionEntityIds.Contains(r.Id))
                .Select(r => new { r.Id, r.Evidence.CyberCaseId })
                .ToDictionaryAsync(r => r.Id, r => r.CyberCaseId, cancellationToken);

        var attachmentEntityIds = logs
            .Where(l => string.Equals(l.EntityType, nameof(IntakeMessageAttachment), StringComparison.OrdinalIgnoreCase) &&
                        l.EntityId.HasValue && l.EntityId.Value != Guid.Empty)
            .Select(l => l.EntityId!.Value)
            .Distinct()
            .ToList();

        var attachmentReporterById = attachmentEntityIds.Count == 0
            ? new Dictionary<Guid, Guid>()
            : await db.IntakeMessageAttachments
                .AsNoTracking()
                .Where(a => attachmentEntityIds.Contains(a.Id))
                .Select(a => new { a.Id, a.Message.Conversation.ReporterId })
                .ToDictionaryAsync(a => a.Id, a => a.ReporterId, cancellationToken);

        var conversationEntityIds = logs
            .Where(l => string.Equals(l.EntityType, nameof(IntakeConversation), StringComparison.OrdinalIgnoreCase) &&
                        l.EntityId.HasValue && l.EntityId.Value != Guid.Empty)
            .Select(l => l.EntityId!.Value)
            .Distinct()
            .ToList();

        var conversationReporterById = conversationEntityIds.Count == 0
            ? new Dictionary<Guid, Guid>()
            : await db.IntakeConversations
                .AsNoTracking()
                .Where(c => conversationEntityIds.Contains(c.Id))
                .Select(c => new { c.Id, c.ReporterId })
                .ToDictionaryAsync(c => c.Id, c => c.ReporterId, cancellationToken);

        var referencedCaseIds = logs
            .SelectMany(log => new[]
            {
                log.CyberCaseId,
                string.Equals(log.EntityType, nameof(CyberCase), StringComparison.OrdinalIgnoreCase)
                    ? log.EntityId
                    : null
            })
            .Where(id => id.HasValue && id.Value != Guid.Empty)
            .Select(id => id!.Value)
            .Concat(evidenceCaseById.Values)
            .Concat(revisionCaseById.Values)
            .Distinct()
            .ToList();

        var caseReporterById = referencedCaseIds.Count == 0
            ? new Dictionary<Guid, Guid>()
            : await db.CyberCases
                .AsNoTracking()
                .Where(c => referencedCaseIds.Contains(c.Id) && c.ReporterId != null)
                .Select(c => new { c.Id, ReporterId = c.ReporterId!.Value })
                .ToDictionaryAsync(c => c.Id, c => c.ReporterId, cancellationToken);

        var targetReporterIds = caseReporterById.Values
            .Concat(attachmentReporterById.Values)
            .Concat(conversationReporterById.Values)
            .Distinct()
            .ToList();

        var targetUserEntityIds = logs
            .Where(l => string.Equals(l.EntityType, nameof(ApplicationUser), StringComparison.OrdinalIgnoreCase) &&
                        l.EntityId.HasValue && l.EntityId.Value != Guid.Empty)
            .Select(l => l.EntityId!.Value)
            .Distinct()
            .ToList();

        var targetUserLookupIds = targetReporterIds
            .Concat(targetUserEntityIds)
            .Distinct()
            .ToList();

        var targetUserInfoById = targetUserLookupIds.Count == 0
            ? new Dictionary<Guid, (string? NormalizedEmail, string? FullName)>()
            : await db.Users
                .AsNoTracking()
                .Where(u => targetUserLookupIds.Contains(u.Id))
                .Select(u => new { u.Id, u.NormalizedEmail, u.FullName })
                .ToDictionaryAsync(
                    u => u.Id,
                    u => (u.NormalizedEmail, FullName: (string?)u.FullName),
                    cancellationToken);

        foreach (var log in logs)
        {
            var originalEntityId = log.EntityId;
            var isReporterRole = string.Equals(log.ActorRole, IdentityRoles.User, StringComparison.OrdinalIgnoreCase);
            var isUnknownRole = string.Equals(log.ActorRole, "UNKNOWN", StringComparison.OrdinalIgnoreCase);
            var actorIsStaffRole = IsStaffRole(log.ActorRole);
            var hasActorIdentity = log.ActorUserId.HasValue || !string.IsNullOrWhiteSpace(log.ActorEmail);
            var actorIsReporter = log.ActorUserId.HasValue && reporterOnlyIds.Contains(log.ActorUserId.Value);
            var isUserEntity =
                string.Equals(log.EntityType, nameof(ApplicationUser), StringComparison.OrdinalIgnoreCase) &&
                originalEntityId.HasValue &&
                originalEntityId.Value != Guid.Empty;
            var entityIsReporter = isUserEntity && reporterOnlyIds.Contains(originalEntityId!.Value);
            var entityHasUserRole = isUserEntity && usersWithUserRoleIds.Contains(originalEntityId!.Value);
            var entityTargetsReporterOrUserRole = entityIsReporter || entityHasUserRole;
            var emailBelongsToReporter =
                !string.IsNullOrWhiteSpace(log.ActorEmail) &&
                reporterOnlyNormalizedEmails.Contains(log.ActorEmail.Trim().ToUpperInvariant());

            // Independently detect USER role membership for login, logout, and 2FA events
            // (including dual-role accounts that combine USER with ADMIN/OFFICER/SUPERVISOR).
            var actorHasUserRole = log.ActorUserId.HasValue && usersWithUserRoleIds.Contains(log.ActorUserId.Value);
            var emailHasUserRole =
                !string.IsNullOrWhiteSpace(log.ActorEmail) &&
                usersWithUserRoleNormalizedEmails.Contains(log.ActorEmail.Trim().ToUpperInvariant());
            var isUserRoleAuthEvent =
                IsAuthOrTwoFactorAction(log.Action) &&
                (actorHasUserRole || entityHasUserRole || emailHasUserRole);

            var actorIsSameUserAsEntity =
                isUserEntity &&
                ((log.ActorUserId.HasValue && log.ActorUserId.Value == originalEntityId!.Value) ||
                 (!string.IsNullOrWhiteSpace(log.ActorEmail) &&
                  targetUserInfoById.TryGetValue(originalEntityId!.Value, out var targetUserInfo) &&
                  !string.IsNullOrWhiteSpace(targetUserInfo.NormalizedEmail) &&
                  string.Equals(log.ActorEmail.Trim().ToUpperInvariant(), targetUserInfo.NormalizedEmail, StringComparison.Ordinal)));

            Guid? targetReporterId = ResolveTargetReporterId(
                log,
                caseReporterById,
                evidenceCaseById,
                revisionCaseById,
                attachmentReporterById,
                conversationReporterById);

            var actorIsTargetCaseReporter =
                targetReporterId.HasValue &&
                ((log.ActorUserId.HasValue && log.ActorUserId.Value == targetReporterId.Value) ||
                 (!string.IsNullOrWhiteSpace(log.ActorEmail) &&
                  targetUserInfoById.TryGetValue(targetReporterId.Value, out var targetReporterInfo) &&
                  !string.IsNullOrWhiteSpace(targetReporterInfo.NormalizedEmail) &&
                  string.Equals(log.ActorEmail.Trim().ToUpperInvariant(), targetReporterInfo.NormalizedEmail, StringComparison.Ordinal)));

            var isDistinctStaffActor =
                actorIsStaffRole &&
                hasActorIdentity &&
                !isReporterRole &&
                !isUnknownRole &&
                !actorIsReporter &&
                !emailBelongsToReporter &&
                !isUserRoleAuthEvent &&
                !actorIsTargetCaseReporter &&
                !actorIsSameUserAsEntity;

            var isDistinctStaffManagingUserTarget =
                entityTargetsReporterOrUserRole && isDistinctStaffActor;

            var isDistinctStaffReporterDisclosure =
                log.Action == AuditAction.ReporterIdentityDisclosed && isDistinctStaffActor;

            var isFullReporterRedaction = false;
            if (isDistinctStaffManagingUserTarget)
            {
                // Preserve the acting staff/admin accountability record while removing every identifier
                // that could correlate this account-management event with the target USER account.
                log.EntityId = null;
                log.CyberCaseId = null;
            }
            else if (isDistinctStaffReporterDisclosure)
            {
                // Preserve independent staff accountability on historical disclosure logs
                // while scrubbing reporter PII from Description/FailureReason below.
            }
            else if (isReporterRole ||
                actorIsReporter ||
                entityTargetsReporterOrUserRole ||
                emailBelongsToReporter ||
                isUserRoleAuthEvent ||
                actorIsTargetCaseReporter ||
                log.Action == AuditAction.ReporterIdentityDisclosed)
            {
                isFullReporterRedaction = true;
                log.ActorEmail = null;
                log.ActorUserId = null;
                log.IpAddress = null;
                log.UserAgent = null;
                log.CyberCaseId = null;
                log.EntityId = null;
                log.ActorRole = IdentityRoles.User;
            }
            else if (isUnknownRole)
            {
                // Avoid surfacing raw attempted email strings on anonymous failed login entries.
                log.ActorEmail = null;
            }

            Guid? scrubTargetUserId = entityTargetsReporterOrUserRole && originalEntityId.HasValue
                ? originalEntityId.Value
                : (isDistinctStaffReporterDisclosure || isFullReporterRedaction) && targetReporterId.HasValue
                    ? targetReporterId.Value
                    : null;

            (string? NormalizedEmail, string? FullName) scrubbedInfo = default;
            var hasResolvedTargetUser =
                scrubTargetUserId.HasValue &&
                targetUserInfoById.TryGetValue(scrubTargetUserId.Value, out scrubbedInfo);

            // Fail-closed for historical ReporterIdentityDisclosed records whose reporter identity
            // cannot be resolved from CyberCaseId, EntityId, or another trusted reference:
            // - If the actor holds the USER role (even alongside OFFICER/ADMIN/SUPERVISOR), we cannot prove
            //   they are independent of the target reporter, so apply full reporter redaction.
            // - If the actor is genuinely independent staff (no USER role), preserve staff accountability
            //   while replacing Description/FailureReason with generic non-identifying text.
            if (log.Action == AuditAction.ReporterIdentityDisclosed && !hasResolvedTargetUser)
            {
                if (actorHasUserRole || emailHasUserRole)
                {
                    log.ActorEmail = null;
                    log.ActorUserId = null;
                    log.IpAddress = null;
                    log.UserAgent = null;
                    log.ActorRole = IdentityRoles.User;
                }

                log.CyberCaseId = null;
                log.EntityId = null;
                log.Description = "تم إخفاء تفاصيل سجل الإفصاح التاريخي حمايةً لخصوصية المشتكي.";
                if (!string.IsNullOrEmpty(log.FailureReason))
                {
                    log.FailureReason = "تم إخفاء تفاصيل سبب الفشل حمايةً لخصوصية المشتكي.";
                }

                continue;
            }

            if (scrubTargetUserId.HasValue)
            {
                log.Description = ScrubTargetIdentifier(log.Description, scrubTargetUserId.Value);
                if (!string.IsNullOrEmpty(log.FailureReason))
                {
                    log.FailureReason = ScrubTargetIdentifier(log.FailureReason, scrubTargetUserId.Value);
                }
            }

            if (entityTargetsReporterOrUserRole || isFullReporterRedaction || isDistinctStaffReporterDisclosure)
            {
                string? knownTargetEmail = hasResolvedTargetUser ? scrubbedInfo.NormalizedEmail : null;
                string? knownTargetFullName = hasResolvedTargetUser ? scrubbedInfo.FullName : null;

                var preservedStaffEmail =
                    (isDistinctStaffManagingUserTarget || isDistinctStaffReporterDisclosure)
                        ? log.ActorEmail
                        : null;

                log.Description = ScrubTargetEmails(log.Description, knownTargetEmail, preservedStaffEmail);
                if (!string.IsNullOrEmpty(log.FailureReason))
                {
                    log.FailureReason = ScrubTargetEmails(log.FailureReason, knownTargetEmail, preservedStaffEmail);
                }

                if (!string.IsNullOrWhiteSpace(knownTargetFullName) &&
                    knownTargetFullName.Trim().Length >= 2)
                {
                    var cleanName = knownTargetFullName.Trim();
                    log.Description = log.Description.Replace(cleanName, "[REDACTED_NAME]", StringComparison.OrdinalIgnoreCase);
                    if (!string.IsNullOrEmpty(log.FailureReason))
                    {
                        log.FailureReason = log.FailureReason.Replace(cleanName, "[REDACTED_NAME]", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }

            if (!string.IsNullOrEmpty(log.Description))
            {
                log.Description = _piiMasking.MaskSensitiveText(log.Description);
            }
            if (!string.IsNullOrEmpty(log.FailureReason))
            {
                log.FailureReason = _piiMasking.MaskSensitiveText(log.FailureReason);
            }
        }
    }

    // Use ASCII alphanumeric lookahead (?![A-Za-z0-9]) instead of Unicode \b so emails
    // directly followed by Arabic letters (e.g. old.alias@victim-mail.testالمشتكي) or punctuation are scrubbed.
    private static readonly Regex EmailOrMaskedEmailRegex = new(
        @"(?i)(?<![A-Za-z0-9._%+\-*])[A-Za-z0-9._%+\-*]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(500));

    private string ScrubTargetEmails(string text, string? knownTargetEmail, string? preservedStaffEmail)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        var result = text;
        if (!string.IsNullOrWhiteSpace(knownTargetEmail))
        {
            result = result.Replace(knownTargetEmail, "[REDACTED_EMAIL]", StringComparison.OrdinalIgnoreCase);
            var maskedKnown = _piiMasking.MaskEmail(knownTargetEmail);
            if (!string.IsNullOrWhiteSpace(maskedKnown))
            {
                result = result.Replace(maskedKnown, "[REDACTED_EMAIL]", StringComparison.OrdinalIgnoreCase);
            }
        }

        return EmailOrMaskedEmailRegex.Replace(result, match =>
            !string.IsNullOrWhiteSpace(preservedStaffEmail) &&
            string.Equals(match.Value, preservedStaffEmail.Trim(), StringComparison.OrdinalIgnoreCase)
                ? match.Value
                : "[REDACTED_EMAIL]");
    }

    private static bool IsStaffRole(string? role) =>
        string.Equals(role, IdentityRoles.Admin, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(role, IdentityRoles.Officer, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(role, "SUPERVISOR", StringComparison.OrdinalIgnoreCase);

    private static string ScrubTargetIdentifier(string text, Guid targetId)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        var standard = targetId.ToString("D");
        var compact = targetId.ToString("N");
        var shortId = compact[..8];

        var result = text
            .Replace(standard, "[REDACTED_ID]", StringComparison.OrdinalIgnoreCase)
            .Replace(compact, "[REDACTED_ID]", StringComparison.OrdinalIgnoreCase);

        if (result.Contains(shortId, StringComparison.OrdinalIgnoreCase))
        {
            result = result.Replace(shortId, "[REDACTED_ID]", StringComparison.OrdinalIgnoreCase);
        }

        return result;
    }

    private static bool IsAuthOrTwoFactorAction(AuditAction action) =>
        action is
            AuditAction.UserLoggedIn or
            AuditAction.UserLoginFailed or
            AuditAction.UserLoggedOut or
            AuditAction.TwoFactorEnabled or
            AuditAction.TwoFactorRecoveryCodesRegenerated or
            AuditAction.TwoFactorDisabled;

    private static Guid? ResolveTargetReporterId(
        AuditLog log,
        Dictionary<Guid, Guid> caseReporterById,
        Dictionary<Guid, Guid> evidenceCaseById,
        Dictionary<Guid, Guid> revisionCaseById,
        Dictionary<Guid, Guid> attachmentReporterById,
        Dictionary<Guid, Guid> conversationReporterById)
    {
        if (log.CyberCaseId.HasValue &&
            caseReporterById.TryGetValue(log.CyberCaseId.Value, out var byCaseId))
        {
            return byCaseId;
        }

        if (!log.EntityId.HasValue || log.EntityId.Value == Guid.Empty)
        {
            return null;
        }

        var entityId = log.EntityId.Value;

        if (string.Equals(log.EntityType, nameof(CyberCase), StringComparison.OrdinalIgnoreCase) &&
            caseReporterById.TryGetValue(entityId, out var byCaseEntity))
        {
            return byCaseEntity;
        }

        if (string.Equals(log.EntityType, nameof(Evidence), StringComparison.OrdinalIgnoreCase) &&
            evidenceCaseById.TryGetValue(entityId, out var evidenceCaseId) &&
            caseReporterById.TryGetValue(evidenceCaseId, out var byEvidence))
        {
            return byEvidence;
        }

        if (string.Equals(log.EntityType, nameof(EvidenceRevision), StringComparison.OrdinalIgnoreCase) &&
            revisionCaseById.TryGetValue(entityId, out var revisionCaseId) &&
            caseReporterById.TryGetValue(revisionCaseId, out var byRevision))
        {
            return byRevision;
        }

        if (string.Equals(log.EntityType, nameof(IntakeMessageAttachment), StringComparison.OrdinalIgnoreCase) &&
            attachmentReporterById.TryGetValue(entityId, out var byAttachment))
        {
            return byAttachment;
        }

        if (string.Equals(log.EntityType, nameof(IntakeConversation), StringComparison.OrdinalIgnoreCase) &&
            conversationReporterById.TryGetValue(entityId, out var byConversation))
        {
            return byConversation;
        }

        return null;
    }
}