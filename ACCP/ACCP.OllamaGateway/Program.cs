using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ACCP.Infrastructure.Security;
using ACCP.OllamaGateway;

const int maxRequestBytes = OllamaGatewayRequestValidator.MaxVisionRequestBytes;
const int maxResponseBytes = 256 * 1024;
const int maxRequestsPerMinute = 30;
const string listenUrl = "http://127.0.0.1:11435";

var gatewayToken = Environment.GetEnvironmentVariable("ACCP_OLLAMA_GATEWAY_TOKEN");
if (!IsStrongToken(gatewayToken))
{
    throw new InvalidOperationException(
        "Set ACCP_OLLAMA_GATEWAY_TOKEN to a random secret of at least 32 characters before starting the gateway.");
}

var model = Environment.GetEnvironmentVariable("ACCP_OLLAMA_MODEL") ?? "qwen3.5:4b-q4_K_M";
if (string.IsNullOrWhiteSpace(model) || model.Length > 128 || model.Any(char.IsControl))
    throw new InvalidOperationException("ACCP_OLLAMA_MODEL is invalid.");

var visionModel = Environment.GetEnvironmentVariable("ACCP_OLLAMA_VISION_MODEL");
if (string.IsNullOrWhiteSpace(visionModel))
    visionModel = model;
if (visionModel.Length > 128 || visionModel.Any(char.IsControl))
    throw new InvalidOperationException("ACCP_OLLAMA_VISION_MODEL is invalid.");

var keepAlive = Environment.GetEnvironmentVariable("ACCP_OLLAMA_KEEP_ALIVE");
if (!string.IsNullOrWhiteSpace(keepAlive) && (keepAlive.Length > 16 || keepAlive.Any(char.IsControl)))
    throw new InvalidOperationException("ACCP_OLLAMA_KEEP_ALIVE is invalid.");

var numCtx = 2048;
var numCtxRaw = Environment.GetEnvironmentVariable("ACCP_OLLAMA_NUM_CTX");
if (!string.IsNullOrWhiteSpace(numCtxRaw))
{
    if (!int.TryParse(numCtxRaw, out var parsedCtx) || parsedCtx is < 1024 or > 8192)
        throw new InvalidOperationException("ACCP_OLLAMA_NUM_CTX must be an integer between 1024 and 8192.");
    numCtx = parsedCtx;
}

var enableWarmup = string.Equals(
    Environment.GetEnvironmentVariable("ACCP_OLLAMA_WARMUP"),
    "true",
    StringComparison.OrdinalIgnoreCase);

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(listenUrl);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = maxRequestBytes);
builder.Services.AddHttpClient("Ollama", client =>
{
    client.BaseAddress = new Uri("http://127.0.0.1:11434/");
    client.Timeout = TimeSpan.FromSeconds(65);
});

builder.Services.Configure<OnnxSensitiveMediaOptions>(options =>
{
    builder.Configuration.GetSection(OnnxSensitiveMediaOptions.SectionName).Bind(options);
    options.ContentRootPath = builder.Environment.ContentRootPath;
});
builder.Services.AddSingleton<FalconsaiOnnxNsfwClassifier>();
builder.Services.AddSingleton(sp =>
    new LocalWhisperAudioTranscriber(builder.Environment.ContentRootPath));

var app = builder.Build();
var inferenceGate = new SemaphoreSlim(1, 1);
var requestTimes = new Queue<DateTimeOffset>();
var rateLimitLock = new object();
var nsfwClassifier = app.Services.GetRequiredService<FalconsaiOnnxNsfwClassifier>();
var audioTranscriber = app.Services.GetRequiredService<LocalWhisperAudioTranscriber>();

app.MapGet("/healthz", () => Results.Ok(new
{
    status = "ready",
    imageScreening = nsfwClassifier.IsAvailable,
    audioTranscription = audioTranscriber.IsAvailable
}));

app.MapPost("/api/transcribe-audio", async (HttpContext context) =>
{
    if (!HasValidBearerToken(context.Request.Headers.Authorization, gatewayToken!))
        return Results.Unauthorized();

    if (!string.Equals(context.Request.ContentType?.Split(';')[0].Trim(),
            "application/json", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

    if (context.Request.ContentLength is > maxRequestBytes)
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

    byte[] payload;
    try
    {
        payload = await ReadBoundedBodyAsync(context.Request.Body, maxRequestBytes, context.RequestAborted);
    }
    catch (InvalidDataException)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    if (!OllamaGatewayRequestValidator.TryExtractAudioTranscribePayload(payload, out var audioBytes, out var extension))
        return Results.BadRequest(new { error = "Unsupported audio transcription request." });

    try
    {
        var now = DateTimeOffset.UtcNow;
        lock (rateLimitLock)
        {
            while (requestTimes.TryPeek(out var oldest) && now - oldest >= TimeSpan.FromMinutes(1))
                requestTimes.Dequeue();

            if (requestTimes.Count >= maxRequestsPerMinute)
            {
                context.Response.Headers.RetryAfter = "60";
                return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            }

            requestTimes.Enqueue(now);
        }

        var transcript = await audioTranscriber.TranscribeAsync(audioBytes, extension, context.RequestAborted);
        if (transcript is null)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

        return Results.Ok(new
        {
            available = true,
            transcript
        });
    }
    catch (InvalidDataException)
    {
        return Results.BadRequest(new { error = "Invalid audio payload." });
    }
    catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
    {
        return Results.StatusCode(StatusCodes.Status504GatewayTimeout);
    }
    catch (Exception)
    {
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(audioBytes);
        CryptographicOperations.ZeroMemory(payload);
    }
});

app.MapPost("/api/screen-image", async (HttpContext context) =>
{
    if (!HasValidBearerToken(context.Request.Headers.Authorization, gatewayToken!))
        return Results.Unauthorized();

    if (!string.Equals(context.Request.ContentType?.Split(';')[0].Trim(),
            "application/json", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

    if (context.Request.ContentLength is > maxRequestBytes)
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

    byte[] payload;
    try
    {
        payload = await ReadBoundedBodyAsync(context.Request.Body, maxRequestBytes, context.RequestAborted);
    }
    catch (InvalidDataException)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    if (!OllamaGatewayRequestValidator.TryExtractImageScreenPayload(payload, out var imageBytes))
        return Results.BadRequest(new { error = "Unsupported image screening request." });

    try
    {
        var now = DateTimeOffset.UtcNow;
        lock (rateLimitLock)
        {
            while (requestTimes.TryPeek(out var oldest) && now - oldest >= TimeSpan.FromMinutes(1))
                requestTimes.Dequeue();

            if (requestTimes.Count >= maxRequestsPerMinute)
            {
                context.Response.Headers.RetryAfter = "60";
                return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            }

            requestTimes.Enqueue(now);
        }

        if (!nsfwClassifier.IsAvailable)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

        var score = await Task.Run(() => nsfwClassifier.Classify(imageBytes), context.RequestAborted);
        return Results.Ok(new
        {
            available = true,
            normalProbability = score.NormalProbability,
            nsfwProbability = score.NsfwProbability
        });
    }
    catch (InvalidDataException)
    {
        return Results.BadRequest(new { error = "Invalid image payload." });
    }
    catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
    {
        return Results.StatusCode(StatusCodes.Status504GatewayTimeout);
    }
    catch (Exception)
    {
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(imageBytes);
        CryptographicOperations.ZeroMemory(payload);
    }
});

app.MapPost("/api/chat", async (HttpContext context, IHttpClientFactory clients) =>
{
    if (!HasValidBearerToken(context.Request.Headers.Authorization, gatewayToken!))
        return Results.Unauthorized();

    if (!string.Equals(context.Request.ContentType?.Split(';')[0].Trim(),
            "application/json", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

    if (context.Request.ContentLength is > maxRequestBytes)
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

    byte[] payload;
    try
    {
        payload = await ReadBoundedBodyAsync(context.Request.Body, maxRequestBytes, context.RequestAborted);
    }
    catch (InvalidDataException)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    if (!IsAllowedChatRequest(payload, model, visionModel))
        return Results.BadRequest(new { error = "Unsupported chat request." });

    var forwardPayload = ApplyServerOptions(payload, keepAlive, numCtx);

    var now = DateTimeOffset.UtcNow;
    lock (rateLimitLock)
    {
        while (requestTimes.TryPeek(out var oldest) && now - oldest >= TimeSpan.FromMinutes(1))
            requestTimes.Dequeue();

        if (requestTimes.Count >= maxRequestsPerMinute)
        {
            context.Response.Headers.RetryAfter = "60";
            return Results.StatusCode(StatusCodes.Status429TooManyRequests);
        }

        requestTimes.Enqueue(now);
    }

    if (!await inferenceGate.WaitAsync(TimeSpan.FromSeconds(5), context.RequestAborted))
        return Results.StatusCode(StatusCodes.Status429TooManyRequests);

    try
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "api/chat")
        {
            Content = new ByteArrayContent(forwardPayload)
        };
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");

        using var response = await clients.CreateClient("Ollama").SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            context.RequestAborted);

        if (response.Content.Headers.ContentLength is > maxResponseBytes)
            return Results.StatusCode(StatusCodes.Status502BadGateway);

        var responseBytes = await ReadBoundedBodyAsync(
            await response.Content.ReadAsStreamAsync(context.RequestAborted),
            maxResponseBytes,
            context.RequestAborted);

        context.Response.StatusCode = (int)response.StatusCode;
        context.Response.ContentType = "application/json; charset=utf-8";
        await context.Response.Body.WriteAsync(responseBytes, context.RequestAborted);
        return Results.Empty;
    }
    catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
    {
        return Results.StatusCode(StatusCodes.Status504GatewayTimeout);
    }
    catch (HttpRequestException)
    {
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
    }
    catch (InvalidDataException)
    {
        return Results.StatusCode(StatusCodes.Status502BadGateway);
    }
    finally
    {
        inferenceGate.Release();
    }
});

if (enableWarmup)
{
    app.Lifetime.ApplicationStarted.Register(() =>
    {
        _ = Task.Run(async () =>
        {
            if (!await inferenceGate.WaitAsync(TimeSpan.FromSeconds(2)))
                return;
            try
            {
                var warmupBody = JsonSerializer.Serialize(new
                {
                    model,
                    stream = false,
                    think = false,
                    keep_alive = string.IsNullOrWhiteSpace(keepAlive) ? "15m" : keepAlive,
                    messages = new[] { new { role = "user", content = "مرحبا" } },
                    options = new { num_ctx = numCtx, num_predict = 1, temperature = 0.0 }
                });
                using var warmupReq = new HttpRequestMessage(HttpMethod.Post, "api/chat")
                {
                    Content = new StringContent(warmupBody, Encoding.UTF8, "application/json")
                };
                var client = app.Services.GetRequiredService<IHttpClientFactory>().CreateClient("Ollama");
                using var resp = await client.SendAsync(warmupReq, app.Lifetime.ApplicationStopping);
            }
            catch
            {
                // Best-effort warm-up only; never crash the gateway on startup.
            }
            finally
            {
                inferenceGate.Release();
            }
        });
    });
}

app.Run();

static bool IsStrongToken(string? value) =>
    !string.IsNullOrWhiteSpace(value) && value.Length >= 32 && !value.Any(char.IsControl);

static bool HasValidBearerToken(string? authorizationHeader, string expected)
{
    const string prefix = "Bearer ";
    if (authorizationHeader is null ||
        !authorizationHeader.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        return false;

    var supplied = Encoding.UTF8.GetBytes(authorizationHeader[prefix.Length..].Trim());
    var expectedBytes = Encoding.UTF8.GetBytes(expected);
    return supplied.Length == expectedBytes.Length &&
           CryptographicOperations.FixedTimeEquals(supplied, expectedBytes);
}

static bool IsAllowedChatRequest(byte[] payload, string expectedModel, string expectedVisionModel)
{
    return OllamaGatewayRequestValidator.IsAllowedChatRequest(payload, expectedModel, expectedVisionModel);
}

static byte[] ApplyServerOptions(byte[] payload, string? keepAliveValue, int serverNumCtx)
{
    var node = JsonNode.Parse(payload) as JsonObject;
    if (node is null)
        return payload;

    if (!string.IsNullOrWhiteSpace(keepAliveValue))
        node["keep_alive"] = keepAliveValue;

    if (node["options"] is JsonObject options)
        options["num_ctx"] = serverNumCtx;

    return Encoding.UTF8.GetBytes(node.ToJsonString());
}

static async Task<byte[]> ReadBoundedBodyAsync(Stream stream, int maxBytes, CancellationToken cancellationToken)
{
    await using var buffer = new MemoryStream();
    var chunk = new byte[8192];
    while (true)
    {
        var read = await stream.ReadAsync(chunk, cancellationToken);
        if (read == 0)
            break;
        if (buffer.Length + read > maxBytes)
            throw new InvalidDataException("Body exceeds the configured limit.");
        await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
    }

    return buffer.ToArray();
}
