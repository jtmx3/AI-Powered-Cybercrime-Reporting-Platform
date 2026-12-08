using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ACCP.Application.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Phase 2 (KMS): Production Key Management Service provider backed by HashiCorp Vault (KV v2).
/// Fetches the 256-bit master encryption key over Vault's HTTP API using an authentication token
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
            (baseUri.Scheme != Uri.UriSchemeHttps && baseUri.Scheme != Uri.UriSchemeHttp))
        {
            throw new InvalidOperationException(
                "HashiCorp Vault KMS requires a valid Security:KeyManagement:Vault:Address or VAULT_ADDR.");
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException(
                "HashiCorp Vault KMS requires a non-empty VAULT_TOKEN or Security:KeyManagement:Vault:Token.");
        }

        var secretUri = new Uri(baseUri, $"/v1/{mount}/data/{secretPath}");

        using var client = httpHandler is null
            ? new HttpClient()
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

        var info = Encoding.UTF8.GetBytes($"ACCP:v1:{purpose.Trim()}");
        var salt = Encoding.UTF8.GetBytes("ACCP.KMS.HKDF.Salt.v1");
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, _masterKey, lengthBytes, salt, info);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_masterKey);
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
