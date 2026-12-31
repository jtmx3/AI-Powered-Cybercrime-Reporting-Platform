using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace ACCP.Infrastructure.Services;

/// <summary>
/// Walks all AuditLogs in chronological order and verifies the HMAC-SHA256 hash chain.
/// Detects direct SQL UPDATE, DELETE, or forged INSERT tampering even if SQL triggers are disabled.
/// </summary>
public sealed class AuditIntegrityService : IAuditIntegrityService
{
    private readonly AccpDbContext _dbContext;
    private readonly ISecretKeyProvider _keyProvider;

    public AuditIntegrityService(
        AccpDbContext dbContext,
        ISecretKeyProvider keyProvider)
    {
        _dbContext = dbContext ?? throw new ArgumentNullException(nameof(dbContext));
        _keyProvider = keyProvider ?? throw new ArgumentNullException(nameof(keyProvider));
    }

    public async Task<AuditIntegrityReport> VerifyChainAsync(
        CancellationToken cancellationToken = default)
    {
        // NEW-L-02: Stream AuditLogs sequentially with AsAsyncEnumerable() so verification
        // runs in O(1) memory instead of materializing the entire AuditLogs table into RAM.
        var entries = _dbContext.AuditLogs
            .AsNoTracking()
            .OrderBy(entry => entry.CreatedAtUtc)
            .ThenBy(entry => entry.Id)
            .AsAsyncEnumerable();

        var checkedAtUtc = DateTime.UtcNow;
        var legacyCount = 0;
        var verifiedCount = 0;
        var seenSealed = false;
        var previousHash = AuditHashChain.GenesisHash;

        await foreach (var entry in entries.WithCancellation(cancellationToken))
        {
            var hasSealPrefix = !string.IsNullOrWhiteSpace(entry.CorrelationId) &&
                                entry.CorrelationId.StartsWith(AuditHashChain.SealPrefix, StringComparison.Ordinal);

            if (!hasSealPrefix)
            {
                if (!seenSealed)
                {
                    // Legacy pre-chain rows written before hash-chain activation are allowed before the first sealed entry.
                    legacyCount++;
                    continue;
                }

                return new AuditIntegrityReport(
                    IsIntact: false,
                    VerifiedSealedCount: verifiedCount,
                    LegacyUnsealedCount: legacyCount,
                    TamperedEntryId: entry.Id,
                    TamperedAtUtc: entry.CreatedAtUtc,
                    FailureReason: "تم اكتشاف سجل غير مختوم أُضيف بعد تفعيل سلسلة الحيازة الجنائية.",
                    LatestChainHash: previousHash,
                    CheckedAtUtc: checkedAtUtc);
            }

            seenSealed = true;

            if (!AuditHashChain.VerifyEntry(entry, previousHash, _keyProvider, out var currentSealHex))
            {
                return new AuditIntegrityReport(
                    IsIntact: false,
                    VerifiedSealedCount: verifiedCount,
                    LegacyUnsealedCount: legacyCount,
                    TamperedEntryId: entry.Id,
                    TamperedAtUtc: entry.CreatedAtUtc,
                    FailureReason: "انكسار سلسلة التجزئة المشفّرة (تعديل محتوى سجل أو حذف سجل سابق أو حقن سجل مزوّر).",
                    LatestChainHash: previousHash,
                    CheckedAtUtc: checkedAtUtc);
            }

            previousHash = currentSealHex;
            verifiedCount++;
        }

        return new AuditIntegrityReport(
            IsIntact: true,
            VerifiedSealedCount: verifiedCount,
            LegacyUnsealedCount: legacyCount,
            TamperedEntryId: null,
            TamperedAtUtc: null,
            FailureReason: null,
            LatestChainHash: verifiedCount > 0 ? previousHash : null,
            CheckedAtUtc: checkedAtUtc);
    }
}
