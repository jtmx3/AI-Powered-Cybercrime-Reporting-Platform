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
        // Identify accounts that hold any staff role so staff accountability remains intact
        // while pure reporter accounts (and historical reporter entries) are redacted in-memory.
        var staffUserIds = (await db.UserRoles
            .AsNoTracking()
            .Join(
                db.Roles.AsNoTracking(),
                ur => ur.RoleId,
                r => r.Id,
                (ur, r) => new { ur.UserId, r.Name })
            .Where(x =>
                x.Name == IdentityRoles.Admin ||
                x.Name == IdentityRoles.Officer ||
                x.Name == "SUPERVISOR")
            .Select(x => x.UserId)
            .Distinct()
            .ToListAsync(cancellationToken))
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

        var candidateEmails = logs
            .Where(log => !string.IsNullOrWhiteSpace(log.ActorEmail))
            .Select(log => log.ActorEmail!.Trim().ToUpperInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var reporterOnlyNormalizedEmails = candidateEmails.Count == 0
            ? new HashSet<string>(StringComparer.Ordinal)
            : (await db.Users
                .AsNoTracking()
                .Where(u => u.NormalizedEmail != null &&
                            candidateEmails.Contains(u.NormalizedEmail) &&
                            !staffUserIds.Contains(u.Id))
                .Select(u => u.NormalizedEmail!)
                .ToListAsync(cancellationToken))
                .ToHashSet(StringComparer.Ordinal);

        foreach (var log in logs)
        {
            var isReporterRole = string.Equals(log.ActorRole, IdentityRoles.User, StringComparison.OrdinalIgnoreCase);
            var isUnknownRole = string.Equals(log.ActorRole, "UNKNOWN", StringComparison.OrdinalIgnoreCase);
            var actorIsReporter = log.ActorUserId.HasValue && reporterOnlyIds.Contains(log.ActorUserId.Value);
            var entityIsReporter =
                string.Equals(log.EntityType, nameof(ApplicationUser), StringComparison.OrdinalIgnoreCase) &&
                log.EntityId.HasValue &&
                reporterOnlyIds.Contains(log.EntityId.Value);
            var emailBelongsToReporter =
                !string.IsNullOrWhiteSpace(log.ActorEmail) &&
                reporterOnlyNormalizedEmails.Contains(log.ActorEmail.Trim().ToUpperInvariant());

            if (isReporterRole ||
                actorIsReporter ||
                entityIsReporter ||
                emailBelongsToReporter ||
                log.Action == AuditAction.ReporterIdentityDisclosed)
            {
                log.ActorEmail = null;
                log.ActorUserId = null;
                if (string.Equals(log.EntityType, nameof(ApplicationUser), StringComparison.OrdinalIgnoreCase))
                {
                    log.EntityId = null;
                }
                if (isReporterRole || actorIsReporter || entityIsReporter)
                {
                    log.ActorRole = IdentityRoles.User;
                }
            }
            else if (isUnknownRole)
            {
                // Avoid surfacing raw attempted email strings on anonymous failed login entries.
                log.ActorEmail = null;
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
}