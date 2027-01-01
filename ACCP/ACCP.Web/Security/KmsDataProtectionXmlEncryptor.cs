using System.Security.Cryptography;
using System.Xml.Linq;
using ACCP.Application.Security;
using ACCP.Infrastructure.Security;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Security;

/// <summary>
/// Encrypts ASP.NET Core DataProtection key XML elements at rest using the platform's
/// configured KMS key provider (<see cref="ISecretKeyProvider"/>) via AES-256-GCM
/// with a dedicated HKDF domain-separation purpose so Linux containers and Windows
/// hosts never store plaintext &lt;masterKey&gt; XML on disk.
/// </summary>
public sealed class KmsDataProtectionXmlEncryptor : IXmlEncryptor
{
    public const string KeyDerivationPurpose = "dataprotection-xml-key-at-rest";

    private readonly AesGcmDataEncryptionService _encryption;

    public KmsDataProtectionXmlEncryptor(ISecretKeyProvider keyProvider)
    {
        ArgumentNullException.ThrowIfNull(keyProvider);
        _encryption = new AesGcmDataEncryptionService(keyProvider, allowLegacyPlaintextRead: false);
    }

    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        ArgumentNullException.ThrowIfNull(plaintextElement);

        var plaintextXml = plaintextElement.ToString(SaveOptions.DisableFormatting);
        var ciphertext = _encryption.EncryptString(plaintextXml, KeyDerivationPurpose);

        var encryptedElement = new XElement(
            "encryptedKey",
            new XComment(" This key is encrypted at rest using WATHIQ KMS (AES-256-GCM). "),
            new XElement("value", ciphertext));

        return new EncryptedXmlInfo(encryptedElement, typeof(KmsDataProtectionXmlDecryptor));
    }
}

/// <summary>
/// Companion <see cref="IXmlDecryptor"/> invoked by ASP.NET Core DataProtection's
/// activator with the application's <see cref="IServiceProvider"/> to decrypt KMS-protected keys.
/// </summary>
public sealed class KmsDataProtectionXmlDecryptor : IXmlDecryptor
{
    private readonly AesGcmDataEncryptionService _encryption;

    public KmsDataProtectionXmlDecryptor(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        var keyProvider = services.GetRequiredService<ISecretKeyProvider>();
        _encryption = new AesGcmDataEncryptionService(keyProvider, allowLegacyPlaintextRead: false);
    }

    public XElement Decrypt(XElement encryptedElement)
    {
        ArgumentNullException.ThrowIfNull(encryptedElement);

        var ciphertext = encryptedElement.Element("value")?.Value;
        if (string.IsNullOrWhiteSpace(ciphertext))
        {
            throw new CryptographicException(
                "Encrypted DataProtection key element is missing the ciphertext value.");
        }

        var plaintextXml = _encryption.DecryptString(
            ciphertext,
            KmsDataProtectionXmlEncryptor.KeyDerivationPurpose);

        return XElement.Parse(plaintextXml);
    }
}
