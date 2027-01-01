using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ACCP.Application.Security;
using ACCP.Domain.Entities;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Cryptographic HMAC-SHA256 forensic hash-chain engine for AuditLogs.
/// Binds every security-relevant field of an AuditLog entry to its predecessor's seal
/// using a KMS-derived 256-bit key, and stores the compact seal in CorrelationId (<= 100 chars)
/// with zero database schema changes.
/// </summary>
public static class AuditHashChain
{
    public const string KeyDerivationPurpose = "audit-log-hash-chain";
    public const string SealPrefix = "hc1:";
    public const string GenesisHash =
        "0000000000000000000000000000000000000000000000000000000000000000";

    private const int SealHexLength = 64;
    private const int MaxCorrelationIdLength = 100;
    private const int MaxOriginalSuffixLength = MaxCorrelationIdLength - 4 - SealHexLength - 1; // 31 chars

    public static DateTime NormalizeTimestampUtc(DateTime utcTimestamp)
    {
        var utc = utcTimestamp.Kind == DateTimeKind.Utc
            ? utcTimestamp
            : DateTime.SpecifyKind(utcTimestamp, DateTimeKind.Utc);
        return new DateTime(utc.Ticks - (utc.Ticks % TimeSpan.TicksPerMillisecond), DateTimeKind.Utc);
    }

    public static string? NormalizeOriginalCorrelationId(string? correlationId)
    {
        if (string.IsNullOrWhiteSpace(correlationId))
        {
            return null;
        }

        // Prevent callers from spoofing a seal prefix or injecting delimiter characters.
        var clean = correlationId.Trim().Replace('|', '_');
        if (clean.StartsWith(SealPrefix, StringComparison.OrdinalIgnoreCase))
        {
            clean = clean[SealPrefix.Length..];
        }

        if (string.IsNullOrWhiteSpace(clean))
        {
            return null;
        }

        return clean.Length <= MaxOriginalSuffixLength
            ? clean
            : clean[..MaxOriginalSuffixLength];
    }

    public static bool TryParseSeal(
        string? correlationId,
        out string sealHex,
        out string? originalCorrelationId)
    {
        sealHex = string.Empty;
        originalCorrelationId = null;

        if (string.IsNullOrWhiteSpace(correlationId) ||
            !correlationId.StartsWith(SealPrefix, StringComparison.Ordinal) ||
            correlationId.Length < SealPrefix.Length + SealHexLength)
        {
            return false;
        }

        var candidateHex = correlationId.Substring(SealPrefix.Length, SealHexLength);
        if (!IsLowercaseHex(candidateHex))
        {
            return false;
        }

        var remainderStart = SealPrefix.Length + SealHexLength;
        if (correlationId.Length > remainderStart)
        {
            if (correlationId[remainderStart] != '|')
            {
                return false;
            }

            var suffix = correlationId[(remainderStart + 1)..];
            originalCorrelationId = string.IsNullOrWhiteSpace(suffix) ? null : suffix;
        }

        sealHex = candidateHex;
        return true;
    }

    public static string FormatSealedCorrelationId(string sealHex, string? originalCorrelationId)
    {
        var cleanOriginal = NormalizeOriginalCorrelationId(originalCorrelationId);
        return string.IsNullOrEmpty(cleanOriginal)
            ? $"{SealPrefix}{sealHex}"
            : $"{SealPrefix}{sealHex}|{cleanOriginal}";
    }

    public static string ComputeSealHex(
        AuditLog entry,
        string? originalCorrelationId,
        string previousHash,
        ISecretKeyProvider keyProvider)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(keyProvider);

        var canonical = BuildCanonicalPayload(entry, originalCorrelationId, previousHash);
        var key = keyProvider.DeriveKey(KeyDerivationPurpose, 32);
        try
        {
            var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(canonical));
            return Convert.ToHexString(mac).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static bool VerifyEntry(
        AuditLog entry,
        string previousHash,
        ISecretKeyProvider keyProvider,
        out string storedSealHex)
    {
        if (!TryParseSeal(entry.CorrelationId, out storedSealHex, out var originalCorrelationId))
        {
            return false;
        }

        var expectedHex = ComputeSealHex(entry, originalCorrelationId, previousHash, keyProvider);
        var expectedBytes = Encoding.ASCII.GetBytes(expectedHex);
        var storedBytes = Encoding.ASCII.GetBytes(storedSealHex);

        return expectedBytes.Length == storedBytes.Length &&
               CryptographicOperations.FixedTimeEquals(expectedBytes, storedBytes);
    }

    private static string BuildCanonicalPayload(
        AuditLog entry,
        string? originalCorrelationId,
        string previousHash)
    {
        var timestamp = NormalizeTimestampUtc(entry.CreatedAtUtc)
            .ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

        return string.Join(
            '\u001F',
            "v1",
            entry.Id.ToString("N"),
            ((int)entry.Action).ToString(CultureInfo.InvariantCulture),
            entry.ActorUserId?.ToString("N") ?? string.Empty,
            SanitizeCanonicalField(entry.ActorEmail),
            SanitizeCanonicalField(entry.ActorRole),
            entry.CyberCaseId?.ToString("N") ?? string.Empty,
            SanitizeCanonicalField(entry.EntityType),
            entry.EntityId?.ToString("N") ?? string.Empty,
            SanitizeCanonicalField(entry.Description),
            entry.IsSuccessful ? "1" : "0",
            SanitizeCanonicalField(entry.FailureReason),
            SanitizeCanonicalField(entry.IpAddress),
            SanitizeCanonicalField(entry.UserAgent),
            SanitizeCanonicalField(originalCorrelationId),
            timestamp,
            previousHash);
    }

    public static string SanitizeCanonicalField(string? value) =>
        string.IsNullOrEmpty(value)
            ? string.Empty
            : value.Replace("\u001F", string.Empty, StringComparison.Ordinal);

    private static bool IsLowercaseHex(string value)
    {
        foreach (var ch in value)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            {
                return false;
            }
        }

        return true;
    }
}
