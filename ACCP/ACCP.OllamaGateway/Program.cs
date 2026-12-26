using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

const int maxRequestBytes = 384 * 1024;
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

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(listenUrl);
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = maxRequestBytes);
builder.Services.AddHttpClient("Ollama", client =>
{
    client.BaseAddress = new Uri("http://127.0.0.1:11434/");
    client.Timeout = TimeSpan.FromSeconds(65);
});

var app = builder.Build();
var inferenceGate = new SemaphoreSlim(1, 1);
var requestTimes = new Queue<DateTimeOffset>();
var rateLimitLock = new object();

app.MapGet("/healthz", () => Results.Ok(new { status = "ready" }));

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

    if (!IsAllowedChatRequest(payload, model))
        return Results.BadRequest(new { error = "Unsupported chat request." });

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
            Content = new ByteArrayContent(payload)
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

static bool IsAllowedChatRequest(byte[] payload, string expectedModel)
{
    try
    {
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object ||
            root.EnumerateObject().Any(property =>
                property.Name is not ("model" or "stream" or "format" or "messages" or "options")) ||
            !root.TryGetProperty("model", out var modelElement) ||
            modelElement.ValueKind != JsonValueKind.String ||
            !string.Equals(modelElement.GetString(), expectedModel, StringComparison.Ordinal) ||
            !root.TryGetProperty("stream", out var streamElement) ||
            streamElement.ValueKind != JsonValueKind.False ||
            !root.TryGetProperty("format", out var formatElement) ||
            formatElement.ValueKind != JsonValueKind.String ||
            !string.Equals(formatElement.GetString(), "json", StringComparison.OrdinalIgnoreCase) ||
            !root.TryGetProperty("messages", out var messages) ||
            messages.ValueKind != JsonValueKind.Array ||
            messages.GetArrayLength() is < 1 or > 25)
            return false;

        var totalCharacters = 0;
        foreach (var message in messages.EnumerateArray())
        {
            if (message.ValueKind != JsonValueKind.Object ||
                !message.TryGetProperty("role", out var role) ||
                role.ValueKind != JsonValueKind.String ||
                role.GetString() is not ("system" or "user" or "assistant") ||
                !message.TryGetProperty("content", out var content) ||
                content.ValueKind != JsonValueKind.String)
                return false;

            totalCharacters += content.GetString()?.Length ?? 0;
            if (totalCharacters > 100_000)
                return false;
        }

        if (!root.TryGetProperty("options", out var options) ||
            options.ValueKind != JsonValueKind.Object ||
            options.EnumerateObject().Any(property =>
                property.Name is not ("num_predict" or "temperature")) ||
            !options.TryGetProperty("num_predict", out var numPredict) ||
            !numPredict.TryGetInt32(out var tokenLimit) ||
            tokenLimit is <= 0 or > 768 ||
            !options.TryGetProperty("temperature", out var temperature) ||
            !temperature.TryGetDouble(out var temperatureValue))
            return false;

        return temperatureValue is >= 0 and <= 1;
    }
    catch (JsonException)
    {
        return false;
    }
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
