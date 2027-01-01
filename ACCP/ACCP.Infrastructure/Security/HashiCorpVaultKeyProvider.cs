using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ACCP.Application.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Phase 2 (KMS): Production Key Management Service provider backed by HashiCorp Vault (KV v2).
/// Fetches the 256-bit master encryption key over Vault's HTTPS API using an authentication token
/// supplied outside source control, keeps it strictly in memory, and derives purpose-isolated
/// subkeys via HKDF-SHA256. Strictly fail-closed if Vault is unavailable or misconfigured.
/// </summary>
public sealed class HashiCorpVaultKeyProvider : ISecretKeyProvider, IDisposable
{
    public const string VaultAddressEnvVar = "VAULT_ADDR";
    public const string VaultTokenEnvVar = "VAULT_TOKEN";

    private readonly byte[] _masterKey;
    private int _disposed;

    public string KeyVersion { get; }
    public bool IsProductionKeyConfigured => true;

    public HashiCorpVaultKeyProvider(
        IConfiguration configuration,
        ILogger<HashiCorpVaultKeyProvider> logger,
        HttpMessageHandler? httpHandler = null)
    {
        var section = configuration.GetSection("Security:KeyManagement:Vault");

        var address = (Environment.GetEnvironmentVariable(VaultAddressEnvVar)
            ?? section["Address"]
            ?? string.Empty).Trim().TrimEnd('/');

        var token = (Environment.GetEnvironmentVariable(VaultTokenEnvVar)
            ?? section["Token"]
            ?? string.Empty).Trim();

        var mount = (section["Mount"] ?? "secret").Trim().Trim('/');
        var secretPath = (section["SecretPath"] ?? "wathiq/kms").Trim().Trim('/');
        var keyField = (section["KeyField"] ?? "master_key_base64").Trim();
        var timeoutSeconds = Math.Clamp(section.GetValue<int?>("TimeoutSeconds") ?? 5, 1, 30);

        if (string.IsNullOrWhiteSpace(address) ||
            !Uri.TryCreate(address, UriKind.Absolute, out var baseUri) ||
            baseUri.Scheme != Uri.UriSchemeHttps ||
            !string.IsNullOrEmpty(baseUri.UserInfo) ||
            !string.IsNullOrEmpty(baseUri.Query) ||
            !string.IsNullOrEmpty(baseUri.Fragment))
        {
            throw new InvalidOperationException(
                "HashiCorp Vault KMS requires a valid HTTPS Security:KeyManagement:Vault:Address or VAULT_ADDR.");
        }

        ValidateVaultPath(mount, "Security:KeyManagement:Vault:Mount");
        ValidateVaultPath(secretPath, "Security:KeyManagement:Vault:SecretPath");

        if (string.IsNullOrWhiteSpace(keyField))
        {
            throw new InvalidOperationException(
                "HashiCorp Vault KMS requires a non-empty Security:KeyManagement:Vault:KeyField.");
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException(
                "HashiCorp Vault KMS requires a non-empty VAULT_TOKEN or Security:KeyManagement:Vault:Token.");
        }

        var secretUri = new Uri(baseUri, $"/v1/{mount}/data/{secretPath}");

        // Disable automatic redirects so custom X-Vault-Token headers can never be forwarded
        // across 3xx redirects or downgraded to plaintext HTTP / non-Vault hosts (NEW-H-02).
        using var defaultHandler = httpHandler is null
            ? new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                SslOptions =
                {
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }
            }
            : null;
        using var client = httpHandler is null
            ? new HttpClient(defaultHandler!, disposeHandler: false)
            : new HttpClient(httpHandler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(timeoutSeconds);

        using var request = new HttpRequestMessage(HttpMethod.Get, secretUri);
        request.Headers.Add("X-Vault-Token", token);

        HttpResponseMessage response;
        try
        {
            response = client.Send(request);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Failed to contact HashiCorp Vault KMS at '{baseUri.Host}': {ex.GetType().Name}.",
                ex);
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException(
                    $"HashiCorp Vault KMS rejected key retrieval with HTTP {(int)response.StatusCode}.");
            }

            var json = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            (_masterKey, KeyVersion) = ParseVaultKv2Payload(json, keyField);
        }

        logger.LogInformation(
            "ACCP KMS: Successfully loaded 256-bit master key from HashiCorp Vault ({KeyVersion}).",
            KeyVersion);
    }

    public byte[] DeriveKey(string purpose, int lengthBytes = 32)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Key derivation purpose must be specified.", nameof(purpose));
        }

        if (lengthBytes is < 16 or > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(lengthBytes), "Key length must be between 16 and 64 bytes.");
        }

        return HkdfKeyDerivation.DeriveKey(_masterKey, purpose, lengthBytes);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_masterKey);
        }
    }

    private static void ValidateVaultPath(string value, string settingName)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Contains("..", StringComparison.Ordinal) ||
            value.IndexOfAny(['?', '#', '\\', '%']) >= 0 ||
            value.Any(ch => char.IsWhiteSpace(ch) || char.IsControl(ch)) ||
            value.Split('/').Any(segment => segment.Length == 0 || segment == "."))
        {
            throw new InvalidOperationException(
                $"HashiCorp Vault KMS rejected invalid {settingName} value.");
        }
    }

    internal static (byte[] MasterKey, string Version) ParseVaultKv2Payload(string json, string keyField)
    {
        using var doc = JsonDocument.Parse(json);

        if (!doc.RootElement.TryGetProperty("data", out var outerData) ||
            outerData.ValueKind != JsonValueKind.Object ||
            !outerData.TryGetProperty("data", out var secretData) ||
            secretData.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidOperationException("HashiCorp Vault KV v2 response is missing the data.data object.");
        }

        if (!secretData.TryGetProperty(keyField, out var keyElement) ||
            keyElement.ValueKind != JsonValueKind.String)
        {
            throw new InvalidOperationException(
                $"HashiCorp Vault secret does not contain string field '{keyField}'.");
        }

        var base64 = keyElement.GetString()?.Trim();
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(base64 ?? string.Empty);
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException("HashiCorp Vault master key is not valid Base64.", ex);
        }

        if (decoded.Length < 32)
        {
            CryptographicOperations.ZeroMemory(decoded);
            throw new InvalidOperationException(
                "HashiCorp Vault master key must be at least 256 bits (32 bytes).");
        }

        var versionLabel = "vault-v1";
        if (outerData.TryGetProperty("metadata", out var metadata) &&
            metadata.ValueKind == JsonValueKind.Object &&
            metadata.TryGetProperty("version", out var versionProp) &&
            versionProp.ValueKind == JsonValueKind.Number &&
            versionProp.TryGetInt32(out var versionNumber))
        {
            versionLabel = $"vault-v{versionNumber}";
        }

        return (decoded, versionLabel);
    }
}
