using System.Security.Cryptography;
using System.Text;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// The single HKDF-SHA256 derivation shared by every key provider, so the same master key
/// always yields the same purpose keys. Changing the salt or info format makes existing
/// ciphertext and audit hashes unverifiable.
/// </summary>
internal static class HkdfKeyDerivation
{
    private static readonly byte[] Salt = Encoding.UTF8.GetBytes("WATHIQ.ACCP.KMS.HKDF.V1");

    public static byte[] DeriveKey(byte[] masterKey, string purpose, int lengthBytes) =>
        HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            lengthBytes,
            Salt,
            Encoding.UTF8.GetBytes(purpose.Trim()));
}
