using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace ACCP.Infrastructure.Services;

public sealed class AuditService : IAuditService
{
    private const int MaximumResults = 1000;
    private const int MaximumSearchTermLength = 200;
    private static readonly SemaphoreSlim ChainWriteLock = new(1, 1);

    private readonly AccpDbContext _dbContext;
    private readonly IPiiMaskingService _piiMasking;
    private readonly ISecretKeyProvider? _keyProvider;

    public AuditService(
        AccpDbContext dbContext,
        IPiiMaskingService? piiMasking = null,
        ISecretKeyProvider? keyProvider = null)
    {
        _dbContext = dbContext;
        _piiMasking = piiMasking ?? new PiiMaskingService();
        _keyProvider = keyProvider;
    }

    public async Task<AuditLog> WriteAsync(
        AuditLogRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string entityType = CleanRequired(
            request.EntityType,
            100,
            nameof(request.EntityType));

        string description = CleanRequired(
            _piiMasking.MaskSensitiveText(request.Description),
            1000,
            nameof(request.Description));

        string actorRole =
            CleanOptional(request.ActorRole, 50)
            ?? "SYSTEM";

        // Protect reporter privacy: never persist reporter email, IP, or user agent in new audit entries.
        bool isReporterActor =
            string.Equals(actorRole, "USER", StringComparison.OrdinalIgnoreCase);

        string? actorEmail =
            isReporterActor
                ? null
                : CleanOptional(request.ActorEmail, 256);

        string? ipAddress =
            isReporterActor
                ? null
                : CleanOptional(request.IpAddress, 45);

        string? userAgent =
            isReporterActor
                ? null
                : CleanOptional(request.UserAgent, 500);

        Guid? actorUserId =
            request.ActorUserId is { } userId &&
            userId != Guid.Empty
                ? userId
                : null;

        Guid? cyberCaseId =
            request.CyberCaseId is { } caseId &&
            caseId != Guid.Empty
                ? caseId
                : null;

        Guid? entityId =
            request.EntityId is { } targetId &&
            targetId != Guid.Empty
                ? targetId
                : null;

        var originalCorrelationId = CleanOptional(
            request.CorrelationId,
            100);

        if (_keyProvider is null)
        {
            var unsealedLog = new AuditLog
            {
                Action = request.Action,
                ActorUserId = actorUserId,
                ActorEmail = actorEmail,
                ActorRole = actorRole,
                CyberCaseId = cyberCaseId,
                EntityType = entityType,
                EntityId = entityId,
                Description = description,
                IsSuccessful = request.IsSuccessful,
                FailureReason = CleanOptional(
                    request.FailureReason is null
                        ? null
                        : _piiMasking.MaskSensitiveText(request.FailureReason),
                    500),
                IpAddress = ipAddress,
                UserAgent = userAgent,
                CorrelationId = originalCorrelationId,
                CreatedAtUtc = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow)
            };

            _dbContext.AuditLogs.Add(unsealedLog);
            await _dbContext.SaveChangesAsync(cancellationToken);
            return unsealedLog;
        }

        // تسلسل كتابة السجلات المختومة لضمان عدم تضارب رابط السجل السابق (prevHash) والزمن التصاعدي.
        await ChainWriteLock.WaitAsync(cancellationToken);
        try
        {
            var latestTimestamp = await _dbContext.AuditLogs
                .AsNoTracking()
                .OrderByDescending(x => x.CreatedAtUtc)
                .Select(x => (DateTime?)x.CreatedAtUtc)
                .FirstOrDefaultAsync(cancellationToken);

            var latestSealedCorrelation = await _dbContext.AuditLogs
                .AsNoTracking()
                .Where(x => x.CorrelationId != null &&
                            x.CorrelationId.StartsWith(AuditHashChain.SealPrefix))
                .OrderByDescending(x => x.CreatedAtUtc)
                .ThenByDescending(x => x.Id)
                .Select(x => x.CorrelationId)
                .FirstOrDefaultAsync(cancellationToken);

            var previousHash = AuditHashChain.TryParseSeal(
                latestSealedCorrelation,
                out var parsedPrevHash,
                out _)
                ? parsedPrevHash
                : AuditHashChain.GenesisHash;

            var nowUtc = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow);
            if (latestTimestamp.HasValue)
            {
                var normalizedLatest = AuditHashChain.NormalizeTimestampUtc(latestTimestamp.Value);
                if (nowUtc <= normalizedLatest)
                {
                    nowUtc = normalizedLatest.AddMilliseconds(1);
                }
            }

            var cleanOriginalSuffix = AuditHashChain.NormalizeOriginalCorrelationId(originalCorrelationId);

            var auditLog = new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = request.Action,
                ActorUserId = actorUserId,
                ActorEmail = actorEmail,
                ActorRole = actorRole,
                CyberCaseId = cyberCaseId,
                EntityType = entityType,
                EntityId = entityId,
                Description = description,
                IsSuccessful = request.IsSuccessful,
                FailureReason = CleanOptional(
                    request.FailureReason is null
                        ? null
                        : _piiMasking.MaskSensitiveText(request.FailureReason),
                    500),
                IpAddress = ipAddress,
                UserAgent = userAgent,
                CreatedAtUtc = nowUtc
            };

            var sealHex = AuditHashChain.ComputeSealHex(
                auditLog,
                cleanOriginalSuffix,
                previousHash,
                _keyProvider);

            auditLog.CorrelationId = AuditHashChain.FormatSealedCorrelationId(
                sealHex,
                cleanOriginalSuffix);

            _dbContext.AuditLogs.Add(auditLog);
            await _dbContext.SaveChangesAsync(cancellationToken);
            return auditLog;
        }
        finally
        {
            ChainWriteLock.Release();
        }
    }

    public async Task<IReadOnlyList<AuditLog>>
        GetLatestAsync(
            int take = 200,
            CancellationToken cancellationToken = default)
    {
        int safeTake = NormalizeTake(take);

        return await _dbContext.AuditLogs
            .AsNoTracking()
            .OrderByDescending(auditLog =>
                auditLog.CreatedAtUtc)
            .Take(safeTake)
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<AuditLog>>
        GetForCaseAsync(
            Guid cyberCaseId,
            int take = 200,
            CancellationToken cancellationToken = default)
    {
        if (cyberCaseId == Guid.Empty)
        {
            return [];
        }

        int safeTake = NormalizeTake(take);

        return await _dbContext.AuditLogs
            .AsNoTracking()
            .Where(auditLog =>
                auditLog.CyberCaseId == cyberCaseId)
            .OrderByDescending(auditLog =>
                auditLog.CreatedAtUtc)
            .Take(safeTake)
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<AuditLog>> SearchAsync(
        string? searchTerm = null,
        AuditAction? action = null,
        bool? isSuccessful = null,
        int take = 500,
        CancellationToken cancellationToken = default)
    {
        int safeTake = NormalizeTake(take);

        IQueryable<AuditLog> query =
            _dbContext.AuditLogs
                .AsNoTracking();

        if (action.HasValue)
        {
            query = query.Where(auditLog =>
                auditLog.Action == action.Value);
        }

        if (isSuccessful.HasValue)
        {
            query = query.Where(auditLog =>
                auditLog.IsSuccessful ==
                    isSuccessful.Value);
        }

        string? cleanSearchTerm =
            CleanOptional(
                searchTerm,
                MaximumSearchTermLength);

        if (cleanSearchTerm is not null)
        {
            IQueryable<Guid> matchingCaseIds =
                _dbContext.CyberCases
                    .AsNoTracking()
                    .Where(cyberCase =>
                        cyberCase.CaseNumber.Contains(
                            cleanSearchTerm))
                    .Select(cyberCase => cyberCase.Id);

            // Only staff roles (ADMIN/OFFICER/SUPERVISOR) are searchable by actor identity,
            // never on cases owned by that actor as the reporter, and never on auth/2FA/logout
            // events for accounts that also hold the USER role.
            IQueryable<Guid> staffUserIds =
                _dbContext.UserRoles
                    .Join(
                        _dbContext.Roles,
                        ur => ur.RoleId,
                        r => r.Id,
                        (ur, r) => new { ur.UserId, r.Name })
                    .Where(x =>
                        x.Name == "ADMIN" ||
                        x.Name == "OFFICER" ||
                        x.Name == "SUPERVISOR")
                    .Select(x => x.UserId);

            IQueryable<Guid> usersWithUserRoleIds =
                _dbContext.UserRoles
                    .Join(
                        _dbContext.Roles,
                        ur => ur.RoleId,
                        r => r.Id,
                        (ur, r) => new { ur.UserId, r.Name })
                    .Where(x => x.Name == "USER")
                    .Select(x => x.UserId);

            if (Guid.TryParse(
                    cleanSearchTerm,
                    out Guid searchedId))
            {
                query = query.Where(auditLog =>
                    (auditLog.ActorRole != "USER" &&
                     auditLog.ActorUserId == searchedId &&
                     staffUserIds.Contains(searchedId) &&
                     !((auditLog.Action == AuditAction.UserLoggedIn ||
                        auditLog.Action == AuditAction.UserLoginFailed ||
                        auditLog.Action == AuditAction.UserLoggedOut ||
                        auditLog.Action == AuditAction.TwoFactorEnabled ||
                        auditLog.Action == AuditAction.TwoFactorRecoveryCodesRegenerated ||
                        auditLog.Action == AuditAction.TwoFactorDisabled) &&
                       usersWithUserRoleIds.Contains(searchedId)) &&
                     !(auditLog.CyberCaseId.HasValue &&
                       _dbContext.CyberCases.Any(c =>
                           c.Id == auditLog.CyberCaseId.Value &&
                           c.ReporterId == auditLog.ActorUserId))) ||
                    auditLog.CyberCaseId == searchedId ||
                    (auditLog.EntityId == searchedId &&
                     (auditLog.EntityType != "ApplicationUser" ||
                      (staffUserIds.Contains(searchedId) &&
                       !((auditLog.Action == AuditAction.UserLoggedIn ||
                          auditLog.Action == AuditAction.UserLoginFailed ||
                          auditLog.Action == AuditAction.UserLoggedOut ||
                          auditLog.Action == AuditAction.TwoFactorEnabled ||
                          auditLog.Action == AuditAction.TwoFactorRecoveryCodesRegenerated ||
                          auditLog.Action == AuditAction.TwoFactorDisabled) &&
                         usersWithUserRoleIds.Contains(searchedId))))) ||
                    (auditLog.ActorRole != "USER" &&
                     auditLog.ActorRole != "UNKNOWN" &&
                     auditLog.ActorEmail != null &&
                     auditLog.ActorEmail.Contains(
                         cleanSearchTerm) &&
                     !((auditLog.Action == AuditAction.UserLoggedIn ||
                        auditLog.Action == AuditAction.UserLoginFailed ||
                        auditLog.Action == AuditAction.UserLoggedOut ||
                        auditLog.Action == AuditAction.TwoFactorEnabled ||
                        auditLog.Action == AuditAction.TwoFactorRecoveryCodesRegenerated ||
                        auditLog.Action == AuditAction.TwoFactorDisabled) &&
                       auditLog.ActorUserId.HasValue &&
                       usersWithUserRoleIds.Contains(auditLog.ActorUserId.Value)) &&
                     !(auditLog.CyberCaseId.HasValue &&
                       auditLog.ActorUserId.HasValue &&
                       _dbContext.CyberCases.Any(c =>
                           c.Id == auditLog.CyberCaseId.Value &&
                           c.ReporterId == auditLog.ActorUserId))) ||
                    auditLog.ActorRole.Contains(
                        cleanSearchTerm) ||
                    auditLog.EntityType.Contains(
                        cleanSearchTerm) ||
                    auditLog.Description.Contains(
                        cleanSearchTerm) ||
                    (auditLog.FailureReason != null &&
                     auditLog.FailureReason.Contains(
                         cleanSearchTerm)) ||
                    (auditLog.CyberCaseId.HasValue &&
                     matchingCaseIds.Contains(
                         auditLog.CyberCaseId.Value)));
            }
            else
            {
                query = query.Where(auditLog =>
                    (auditLog.ActorRole != "USER" &&
                     auditLog.ActorRole != "UNKNOWN" &&
                     auditLog.ActorEmail != null &&
                     auditLog.ActorEmail.Contains(
                         cleanSearchTerm) &&
                     !((auditLog.Action == AuditAction.UserLoggedIn ||
                        auditLog.Action == AuditAction.UserLoginFailed ||
                        auditLog.Action == AuditAction.UserLoggedOut ||
                        auditLog.Action == AuditAction.TwoFactorEnabled ||
                        auditLog.Action == AuditAction.TwoFactorRecoveryCodesRegenerated ||
                        auditLog.Action == AuditAction.TwoFactorDisabled) &&
                       auditLog.ActorUserId.HasValue &&
                       usersWithUserRoleIds.Contains(auditLog.ActorUserId.Value)) &&
                     !(auditLog.CyberCaseId.HasValue &&
                       auditLog.ActorUserId.HasValue &&
                       _dbContext.CyberCases.Any(c =>
                           c.Id == auditLog.CyberCaseId.Value &&
                           c.ReporterId == auditLog.ActorUserId))) ||
                    auditLog.ActorRole.Contains(
                        cleanSearchTerm) ||
                    auditLog.EntityType.Contains(
                        cleanSearchTerm) ||
                    auditLog.Description.Contains(
                        cleanSearchTerm) ||
                    (auditLog.FailureReason != null &&
                     auditLog.FailureReason.Contains(
                         cleanSearchTerm)) ||
                    (auditLog.CyberCaseId.HasValue &&
                     matchingCaseIds.Contains(
                         auditLog.CyberCaseId.Value)));
            }
        }

        return await query
            .OrderByDescending(auditLog =>
                auditLog.CreatedAtUtc)
            .Take(safeTake)
            .ToListAsync(cancellationToken);
    }

    private static int NormalizeTake(int take)
    {
        return Math.Clamp(
            take,
            1,
            MaximumResults);
    }

    private static string CleanRequired(
        string? value,
        int maximumLength,
        string parameterName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException(
                "القيمة المطلوبة فارغة.",
                parameterName);
        }

        string cleanValue = value.Trim();

        return cleanValue.Length <= maximumLength
            ? cleanValue
            : cleanValue[..maximumLength];
    }

    private static string? CleanOptional(
        string? value,
        int maximumLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string cleanValue = value.Trim();

        return cleanValue.Length <= maximumLength
            ? cleanValue
            : cleanValue[..maximumLength];
    }
}
