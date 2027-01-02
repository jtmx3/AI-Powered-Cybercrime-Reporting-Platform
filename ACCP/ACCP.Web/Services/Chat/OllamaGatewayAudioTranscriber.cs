using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ACCP.Application.Chat;
using ACCP.Application.Security;
using ACCP.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace ACCP.Web.Services.Chat;

public interface IIntakeAudioTranscriber
{
    Task<string?> TranscribeAsync(
        IReadOnlyList<IntakeAudioAttachment> audioClips,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Sends reporter-provided audio clips to the self-hosted ACCP.OllamaGateway
/// (<c>POST /api/transcribe-audio</c>) backed by local faster-whisper Arabic STT.
/// Never calls any third-party external cloud API; reuses the exact same HTTPS,
/// AllowedRemoteHosts, 32+ char Bearer token, AllowAutoRedirect=false, and TLS 1.2+
/// enforcement as text chat and image screening.
/// </summary>
public sealed class OllamaGatewayAudioTranscriber : IIntakeAudioTranscriber
{
    public const string HttpClientName = "OllamaAudioTranscription";
    private const int MaximumTranscriptionSeconds = 45;
    private const int MaximumResponseBytes = 16 * 1024;
    private const int MaximumTranscriptCharacters = 2_000;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly OllamaAssistantOptions _options;
    private readonly ILogger<OllamaGatewayAudioTranscriber> _logger;
    private readonly IPiiMaskingService _piiMasking;

    public OllamaGatewayAudioTranscriber(
        IHttpClientFactory httpClientFactory,
        IOptions<OllamaAssistantOptions> options,
        ILogger<OllamaGatewayAudioTranscriber> logger,
        IPiiMaskingService? piiMasking = null)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _piiMasking = piiMasking ?? new PiiMaskingService();
    }

    public async Task<string?> TranscribeAsync(
        IReadOnlyList<IntakeAudioAttachment> audioClips,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(audioClips);
        cancellationToken.ThrowIfCancellationRequested();

        if (!_options.Enabled || audioClips.Count == 0)
            return null;

        if (audioClips.Count > IntakeAudioLimits.MaximumAudioClips)
            throw new InvalidOperationException("تجاوزت الرسالة الحد الأقصى للملفات الصوتية المسموح تفريغها.");

        Uri endpoint;
        try
        {
            endpoint = _options.GetValidatedEndpoint();
        }
        catch (InvalidOperationException)
        {
            return null;
        }

        // Raw local Ollama (:11434) does not expose /api/transcribe-audio; only ACCP.OllamaGateway does.
        var requestUri = new Uri(endpoint, "api/transcribe-audio");
        var client = _httpClientFactory.CreateClient(HttpClientName);
        var parts = new List<string>(audioClips.Count);

        foreach (var clip in audioClips)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (clip.Data is null || clip.Data.Length == 0 || clip.Data.Length > IntakeAudioLimits.MaximumTotalBytes)
                continue;

            var extension = ResolveSafeAudioExtension(clip.ContentType, clip.OriginalFileName);
            if (string.IsNullOrEmpty(extension))
                continue;

            var payloadJson = JsonSerializer.Serialize(new AudioTranscribeRequest(
                Convert.ToBase64String(clip.Data),
                extension));

            for (var attempt = 0; attempt < 2; attempt++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, requestUri)
                {
                    Content = new StringContent(payloadJson, Encoding.UTF8, "application/json")
                };

                if (!endpoint.IsLoopback || OllamaAssistantOptions.IsStrongApiKey(_options.ApiKey))
                {
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _options.ApiKey.Trim());
                }

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(MaximumTranscriptionSeconds));

                try
                {
                    using var response = await client.SendAsync(
                        request,
                        HttpCompletionOption.ResponseHeadersRead,
                        timeoutCts.Token).ConfigureAwait(false);

                    if (!response.IsSuccessStatusCode)
                    {
                        _logger.LogWarning(
                            "Gateway audio transcription returned HTTP {StatusCode} (attempt {Attempt}).",
                            (int)response.StatusCode,
                            attempt + 1);

                        if ((int)response.StatusCode == 503 && attempt == 0)
                        {
                            await Task.Delay(300, cancellationToken).ConfigureAwait(false);
                            continue;
                        }

                        break;
                    }

                    if (response.Content.Headers.ContentLength is > MaximumResponseBytes)
                        break;

                    var bodyBytes = await ReadBoundedBytesAsync(response.Content, timeoutCts.Token).ConfigureAwait(false);
                    var parsed = JsonSerializer.Deserialize<AudioTranscribeResponse>(bodyBytes, JsonOptions);
                    if (parsed is null || !parsed.Available || string.IsNullOrWhiteSpace(parsed.Transcript))
                        break;

                    var cleaned = IntakePromptGuard.NeutralizeUntrustedAudioTranscript(parsed.Transcript, _piiMasking);
                    if (!string.IsNullOrWhiteSpace(cleaned))
                        parts.Add(cleaned);
                    break;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    _logger.LogWarning("Gateway audio transcription timed out.");
                    break;
                }
                catch (HttpRequestException ex)
                {
                    _logger.LogWarning(
                        "Could not reach gateway audio transcription endpoint. Error type: {ErrorType}.",
                        ex.GetType().Name);
                    break;
                }
                catch (JsonException)
                {
                    _logger.LogWarning("Gateway audio transcription returned invalid JSON.");
                    break;
                }
            }
        }

        if (parts.Count == 0)
            return null;

        var combined = string.Join(" ", parts).Trim();
        return combined.Length <= MaximumTranscriptCharacters
            ? combined
            : combined[..MaximumTranscriptCharacters].TrimEnd();
    }

    private static string ResolveSafeAudioExtension(string contentType, string fileName)
    {
        var ext = Path.GetExtension(fileName ?? string.Empty).ToLowerInvariant();
        if (ext is ".wav" or ".mp3" or ".ogg" or ".oga" or ".webm" or ".m4a")
            return ext;

        return (contentType ?? string.Empty).ToLowerInvariant() switch
        {
            "audio/wav" => ".wav",
            "audio/mpeg" => ".mp3",
            "audio/ogg" => ".ogg",
            "audio/webm" => ".webm",
            "audio/mp4" => ".m4a",
            _ => string.Empty
        };
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpContent content, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[2048];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (read == 0)
                break;
            if (buffer.Length + read > MaximumResponseBytes)
                throw new InvalidDataException("Audio transcription response exceeded size limit.");
            buffer.Write(chunk, 0, read);
        }
        return buffer.ToArray();
    }

    private sealed record AudioTranscribeRequest(
        [property: JsonPropertyName("audioBase64")] string AudioBase64,
        [property: JsonPropertyName("extension")] string Extension);

    private sealed class AudioTranscribeResponse
    {
        [JsonPropertyName("available")]
        public bool Available { get; set; }

        [JsonPropertyName("transcript")]
        public string? Transcript { get; set; }
    }
}
