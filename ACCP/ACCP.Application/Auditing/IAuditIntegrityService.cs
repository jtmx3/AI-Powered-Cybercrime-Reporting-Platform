namespace ACCP.Application.Auditing;

/// <summary>
/// Forensic Chain-of-Custody verifier for the AuditLogs table.
/// Independently verifies cryptographic HMAC-SHA256 links across sealed entries
/// to detect unauthorized SQL UPDATE, DELETE, or forged INSERT tampering.
/// </summary>
public interface IAuditIntegrityService
{
    Task<AuditIntegrityReport> VerifyChainAsync(CancellationToken cancellationToken = default);
}

public sealed record AuditIntegrityReport(
    bool IsIntact,
    int VerifiedSealedCount,
    int LegacyUnsealedCount,
    Guid? TamperedEntryId,
    DateTime? TamperedAtUtc,
    string? FailureReason,
    string? LatestChainHash,
    DateTime CheckedAtUtc);
