using System.Data;
using System.Globalization;
using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace ACCP.Infrastructure.Services;

public sealed class AuditService : IAuditService
{
    public const string SqlServerAppLockResource = "ACCP_AuditHashChain_Write";
    public const int SqlServerAppLockTimeoutMs = 10_000;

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

        var failureReason = CleanOptional(
            request.FailureReason is null
                ? null
                : _piiMasking.MaskSensitiveText(request.FailureReason),
            500);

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
                FailureReason = failureReason,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                CorrelationId = originalCorrelationId,
                CreatedAtUtc = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow)
            };

            _dbContext.AuditLogs.Add(unsealedLog);
            await _dbContext.SaveChangesAsync(cancellationToken);
            return unsealedLog;
        }

        // على SQL Server: تسلسل كتابة السجلات المختومة عبر قفل تطبيق على مستوى المعاملة (sp_getapplock)
        // لتجنب تفرع سلسلة التجزئة بين النسخ المتعددة أو حجز SemaphoreSlim أثناء انتظار أقفال SQL Server.
        if (_dbContext.Database.IsSqlServer())
        {
            if (_dbContext.Database.CurrentTransaction is not null)
            {
                await AcquireSqlServerAppLockAsync(_dbContext, cancellationToken);
                return await WriteSealedEntryCoreAsync(
                    request.Action,
                    actorUserId,
                    actorEmail,
                    actorRole,
                    cyberCaseId,
                    entityType,
                    entityId,
                    description,
                    request.IsSuccessful,
                    failureReason,
                    ipAddress,
                    userAgent,
                    originalCorrelationId,
                    cancellationToken);
            }

            var strategy = _dbContext.Database.CreateExecutionStrategy();
            return await strategy.ExecuteAsync(async () =>
            {
                await using var transaction = await _dbContext.Database
                    .BeginTransactionAsync(cancellationToken);

                await AcquireSqlServerAppLockAsync(_dbContext, cancellationToken);

                var auditLog = await WriteSealedEntryCoreAsync(
                    request.Action,
                    actorUserId,
                    actorEmail,
                    actorRole,
                    cyberCaseId,
                    entityType,
                    entityId,
                    description,
                    request.IsSuccessful,
                    failureReason,
                    ipAddress,
                    userAgent,
                    originalCorrelationId,
                    cancellationToken);

                await transaction.CommitAsync(cancellationToken);
                return auditLog;
            });
        }

        // بديل محلي لغير SQL Server فقط (مثل اختبارات SQLite في الذاكرة).
        await ChainWriteLock.WaitAsync(cancellationToken);
        try
        {
            return await WriteSealedEntryCoreAsync(
                request.Action,
                actorUserId,
                actorEmail,
                actorRole,
                cyberCaseId,
                entityType,
                entityId,
                description,
                request.IsSuccessful,
                failureReason,
                ipAddress,
                userAgent,
                originalCorrelationId,
                cancellationToken);
        }
        finally
        {
            ChainWriteLock.Release();
        }
    }

    private async Task<AuditLog> WriteSealedEntryCoreAsync(
        AuditAction action,
        Guid? actorUserId,
        string? actorEmail,
        string actorRole,
        Guid? cyberCaseId,
        string entityType,
        Guid? entityId,
        string description,
        bool isSuccessful,
        string? failureReason,
        string? ipAddress,
        string? userAgent,
        string? originalCorrelationId,
        CancellationToken cancellationToken)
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
            Action = action,
            ActorUserId = actorUserId,
            ActorEmail = actorEmail,
            ActorRole = actorRole,
            CyberCaseId = cyberCaseId,
            EntityType = entityType,
            EntityId = entityId,
            Description = description,
            IsSuccessful = isSuccessful,
            FailureReason = failureReason,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            CreatedAtUtc = nowUtc
        };

        var sealHex = AuditHashChain.ComputeSealHex(
            auditLog,
            cleanOriginalSuffix,
            previousHash,
            _keyProvider!);

        auditLog.CorrelationId = AuditHashChain.FormatSealedCorrelationId(
            sealHex,
            cleanOriginalSuffix);

        _dbContext.AuditLogs.Add(auditLog);
        await _dbContext.SaveChangesAsync(cancellationToken);
        return auditLog;
    }

    private static async Task AcquireSqlServerAppLockAsync(
        AccpDbContext dbContext,
        CancellationToken cancellationToken)
    {
        var currentTransaction = dbContext.Database.CurrentTransaction
            ?? throw new InvalidOperationException(
                "An active transaction is required before acquiring the SQL Server audit hash-chain application lock.");

        var connection = dbContext.Database.GetDbConnection();
        if (connection.State != ConnectionState.Open)
        {
            await dbContext.Database.OpenConnectionAsync(cancellationToken);
        }

        await using var command = connection.CreateCommand();
        command.Transaction = currentTransaction.GetDbTransaction();
        command.CommandType = CommandType.Text;
        command.CommandText = """
            DECLARE @result int;
            EXEC @result = sp_getapplock
                @Resource = @resource,
                @LockMode = 'Exclusive',
                @LockOwner = 'Transaction',
                @LockTimeout = @timeoutMs;
            SELECT @result;
            """;

        var resourceParam = command.CreateParameter();
        resourceParam.ParameterName = "@resource";
        resourceParam.Value = SqlServerAppLockResource;
        command.Parameters.Add(resourceParam);

        var timeoutParam = command.CreateParameter();
        timeoutParam.ParameterName = "@timeoutMs";
        timeoutParam.Value = SqlServerAppLockTimeoutMs;
        command.Parameters.Add(timeoutParam);

        var scalar = await command.ExecuteScalarAsync(cancellationToken);
        var resultCode = scalar is null || scalar is DBNull
            ? int.MinValue
            : Convert.ToInt32(scalar, CultureInfo.InvariantCulture);

        ValidateSqlServerAppLockResult(resultCode);
    }

    public static void ValidateSqlServerAppLockResult(int resultCode)
    {
        if (resultCode >= 0)
        {
            return;
        }

        var reason = resultCode switch
        {
            -1 => "timed out",
            -2 => "was canceled",
            -3 => "was chosen as a deadlock victim",
            -999 => "failed parameter validation or call precondition",
            _ => "returned an unexpected error"
        };

        throw new InvalidOperationException(
            $"Failed to acquire SQL Server audit hash-chain application lock '{SqlServerAppLockResource}' ({reason}, code {resultCode}).");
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
                       !usersWithUserRoleIds.Contains(searchedId)))) ||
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
        var sanitized = AuditHashChain.SanitizeCanonicalField(value).Trim();
        if (string.IsNullOrWhiteSpace(sanitized))
        {
            throw new ArgumentException(
                "القيمة المطلوبة فارغة.",
                parameterName);
        }

        return sanitized.Length <= maximumLength
            ? sanitized
            : sanitized[..maximumLength];
    }

    private static string? CleanOptional(
        string? value,
        int maximumLength)
    {
        var sanitized = AuditHashChain.SanitizeCanonicalField(value).Trim();
        if (string.IsNullOrWhiteSpace(sanitized))
        {
            return null;
        }

        return sanitized.Length <= maximumLength
            ? sanitized
            : sanitized[..maximumLength];
    }
}
