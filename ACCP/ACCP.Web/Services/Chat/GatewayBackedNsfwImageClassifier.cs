using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ACCP.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace ACCP.Web.Services.Chat;

/// <summary>
/// Sensitive-media NSFW classifier that uses the local in-process Falconsai ONNX model whenever
/// present on the host, and delegates to the authenticated, self-hosted ACCP.OllamaGateway
/// (<c>POST /api/screen-image</c>) when running on memory/architecture-constrained hosts
/// (e.g., 32-bit 256 MB shared IIS) that cannot load the 83 MB 64-bit ONNX session in-process.
///
/// Security invariants:
/// - Never calls any third-party external API.
/// - Reuses the exact same HTTPS + AllowedRemoteHosts + 32+ char Bearer token validation and
///   <c>AllowAutoRedirect = false</c> / TLS 1.2+ handler as text/vision chat.
/// - Fails closed (throws so <see cref="OnnxIntakeSensitiveMediaGate"/> withholds the image)
///   if the gateway is unreachable, returns non-200, or reports screening unavailable.
/// </summary>
public sealed class GatewayBackedNsfwImageClassifier : ILocalNsfwImageClassifier
{
    public const string HttpClientName = "OllamaImageScreening";
    private const int MaximumResponseBytes = 4 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly ILocalNsfwImageClassifier _localClassifier;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly OllamaAssistantOptions _ollamaOptions;
    private readonly ILogger<GatewayBackedNsfwImageClassifier> _logger;

    public GatewayBackedNsfwImageClassifier(
        ILocalNsfwImageClassifier localClassifier,
        IHttpClientFactory httpClientFactory,
        IOptions<OllamaAssistantOptions> ollamaOptions,
        ILogger<GatewayBackedNsfwImageClassifier> logger)
    {
        _localClassifier = localClassifier ?? throw new ArgumentNullException(nameof(localClassifier));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _ollamaOptions = ollamaOptions?.Value ?? throw new ArgumentNullException(nameof(ollamaOptions));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public bool IsAvailable =>
        _localClassifier.IsAvailable ||
        (_ollamaOptions.Enabled && _ollamaOptions.HasSecureRemoteEndpoint);

    public NsfwClassificationScore Classify(ReadOnlySpan<byte> imageBytes)
    {
        if (_localClassifier.IsAvailable)
        {
            return _localClassifier.Classify(imageBytes);
        }

        if (!_ollamaOptions.Enabled || !_ollamaOptions.HasSecureRemoteEndpoint)
        {
            throw new InvalidOperationException("Sensitive-media classifier is not available on this host or gateway.");
        }

        if (imageBytes.IsEmpty)
        {
            throw new InvalidDataException("Image payload is empty.");
        }

        var endpoint = _ollamaOptions.GetValidatedEndpoint();
        var requestUri = new Uri(endpoint, "api/screen-image");
        var payloadJson = JsonSerializer.Serialize(new ImageScreenRequest(Convert.ToBase64String(imageBytes)));

        using var request = new HttpRequestMessage(HttpMethod.Post, requestUri)
        {
            Content = new StringContent(payloadJson, Encoding.UTF8, "application/json")
        };

        if (!string.IsNullOrWhiteSpace(_ollamaOptions.ApiKey))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _ollamaOptions.ApiKey.Trim());
        }

        var client = _httpClientFactory.CreateClient(HttpClientName);

        // Execute synchronously without capturing Blazor SyncContext to avoid deadlocks.
        return Task.Run(async () =>
        {
            using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Gateway ONNX sensitive-media screening failed closed with HTTP {StatusCode}.",
                    (int)response.StatusCode);
                throw new InvalidOperationException(
                    $"Gateway image screening returned HTTP {(int)response.StatusCode}.");
            }

            if (response.Content.Headers.ContentLength is > MaximumResponseBytes)
            {
                throw new InvalidOperationException("Gateway image screening response exceeded size limit.");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false);
            using var buffer = new MemoryStream();
            var chunk = new byte[1024];
            while (true)
            {
                var read = await stream.ReadAsync(chunk, timeoutCts.Token).ConfigureAwait(false);
                if (read == 0)
                    break;
                if (buffer.Length + read > MaximumResponseBytes)
                    throw new InvalidOperationException("Gateway image screening response exceeded size limit.");
                buffer.Write(chunk, 0, read);
            }

            var body = JsonSerializer.Deserialize<ImageScreenResponse>(buffer.ToArray(), JsonOptions);
            if (body is null ||
                !body.Available ||
                !float.IsFinite(body.NormalProbability) ||
                !float.IsFinite(body.NsfwProbability) ||
                body.NormalProbability is < 0f or > 1f ||
                body.NsfwProbability is < 0f or > 1f)
            {
                throw new InvalidOperationException("Gateway image screening returned an invalid classification payload.");
            }

            return new NsfwClassificationScore(body.NormalProbability, body.NsfwProbability);
        }).GetAwaiter().GetResult();
    }

    private sealed record ImageScreenRequest(
        [property: JsonPropertyName("imageBase64")] string ImageBase64);

    private sealed class ImageScreenResponse
    {
        [JsonPropertyName("available")]
        public bool Available { get; set; }

        [JsonPropertyName("normalProbability")]
        public float NormalProbability { get; set; }

        [JsonPropertyName("nsfwProbability")]
        public float NsfwProbability { get; set; }
    }
}
