using System.Net;
using System.Text;
using System.Text.Json;
using ACCP.Application.Chat;
using ACCP.OllamaGateway;
using ACCP.Web.Services.Chat;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

public sealed class OllamaIntakeImageAnalyzerTests
{
    [Fact]
    public async Task AnalyzeAsync_SendsVisionModelPromptAndBase64ImagesToOllamaChat()
    {
        const string expectedAnalysis = "تظهر رسالة بتاريخ 12/12 ومبلغ 25 ديناراً.";
        string? requestJson = null;
        string? requestUri = null;
        string? authorization = null;
        var bytes = new byte[] { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02 };
        using var client = CreateClient(request =>
        {
            requestJson = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            requestUri = request.RequestUri?.ToString();
            authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(JsonResponse($"{{\"message\":{{\"content\":{JsonSerializer.Serialize(expectedAnalysis)}}}}}"));
        });
        var analyzer = CreateAnalyzer(client);

        var result = await analyzer.AnalyzeAsync([new IntakeVisionImage("image/png", bytes)]);

        Assert.Equal(expectedAnalysis, result);
        Assert.Equal("http://127.0.0.1:11434/api/chat", requestUri);
        Assert.Null(authorization);
        Assert.NotNull(requestJson);
        using var request = JsonDocument.Parse(requestJson!);
        var root = request.RootElement;
        Assert.Equal("qwen3.5:4b-q4_K_M", root.GetProperty("model").GetString());
        Assert.False(root.GetProperty("stream").GetBoolean());
        Assert.False(root.GetProperty("think").GetBoolean());
        var message = root.GetProperty("messages")[0];
        Assert.Equal("user", message.GetProperty("role").GetString());
        Assert.Contains("النص المرئي بوضوح", message.GetProperty("content").GetString());
        Assert.Contains("لا تستنتج هوية", message.GetProperty("content").GetString());
        Assert.Contains("OTP", message.GetProperty("content").GetString());
        Assert.Equal(Convert.ToBase64String(bytes), message.GetProperty("images")[0].GetString());
    }

    [Fact]
    public async Task AnalyzeAsync_UsesBearerTokenForAuthorizedCloudflareTlsEndpoint()
    {
        const string apiKey = "test-key-with-at-least-thirty-two-characters";
        string? authorization = null;
        string? requestUri = null;
        using var client = CreateClient(request =>
        {
            authorization = request.Headers.Authorization?.ToString();
            requestUri = request.RequestUri?.ToString();
            return Task.FromResult(JsonResponse("{\"message\":{\"content\":\"نص ظاهر\"}}"));
        });
        var analyzer = CreateAnalyzer(client, new OllamaAssistantOptions
        {
            Enabled = true,
            Endpoint = "https://accp-demo.trycloudflare.com/",
            AllowedRemoteHosts = ["accp-demo.trycloudflare.com"],
            ApiKey = apiKey
        });

        var result = await analyzer.AnalyzeAsync([new IntakeVisionImage("image/jpeg", [0xff, 0xd8, 0xff])]);

        Assert.Equal("نص ظاهر", result);
        Assert.Equal($"Bearer {apiKey}", authorization);
        Assert.Equal("https://accp-demo.trycloudflare.com/api/chat", requestUri);
    }

    [Fact]
    public async Task AnalyzeAsync_RejectsUnsafeRemoteEndpointBeforeSendingImage()
    {
        var sent = false;
        using var client = CreateClient(_ =>
        {
            sent = true;
            return Task.FromResult(JsonResponse("{}"));
        });
        var analyzer = CreateAnalyzer(client, new OllamaAssistantOptions
        {
            Enabled = true,
            Endpoint = "http://untrusted.example:11434"
        });

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            analyzer.AnalyzeAsync([new IntakeVisionImage("image/png", [1, 2, 3]) ]));

        Assert.False(sent);
    }

    [Fact]
    public async Task AnalyzeAsync_ReturnsNullForEmptyModelContent()
    {
        using var client = CreateClient(_ =>
            Task.FromResult(JsonResponse("{\"message\":{\"content\":\"  \"}}")));
        var analyzer = CreateAnalyzer(client);

        var result = await analyzer.AnalyzeAsync([new IntakeVisionImage("image/png", [1, 2, 3])]);

        Assert.Null(result);
    }

    [Fact]
    public async Task AnalyzeAsync_FailsSafelyOnEndpointErrorWithoutLoggingImageData()
    {
        var sent = false;
        using var client = CreateClient(_ =>
        {
            sent = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        });
        var analyzer = CreateAnalyzer(client);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            analyzer.AnalyzeAsync([new IntakeVisionImage("image/png", [0xde, 0xad, 0xbe, 0xef])]));

        Assert.True(sent);
        Assert.Contains("تعذر تحليل الصورة", exception.Message);
        Assert.DoesNotContain("deadbeef", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AnalyzeAsync_RejectsImageCountAndAggregateByteLimitsBeforeSending()
    {
        var sent = false;
        using var client = CreateClient(_ =>
        {
            sent = true;
            return Task.FromResult(JsonResponse("{\"message\":{\"content\":\"ok\"}}"));
        });
        var analyzer = CreateAnalyzer(client);

        await Assert.ThrowsAsync<InvalidOperationException>(() => analyzer.AnalyzeAsync(
        [
            new IntakeVisionImage("image/png", [1]),
            new IntakeVisionImage("image/png", [2]),
            new IntakeVisionImage("image/png", [3])
        ]));
        await Assert.ThrowsAsync<InvalidOperationException>(() => analyzer.AnalyzeAsync(
        [new IntakeVisionImage(
            "image/png",
            new byte[IntakeVisionImageLimits.MaximumTotalBytes + 1]) ]));

        Assert.False(sent);
    }

    [Fact]
    public async Task AnalyzeAsync_RedactsOtpCodesAndPayloadPassesGatewayValidator()
    {
        byte[]? capturedPayload = null;
        var bytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02 };
        using var client = CreateClient(request =>
        {
            capturedPayload = request.Content!.ReadAsByteArrayAsync().GetAwaiter().GetResult();
            const string noisyVisionOutput =
                "يظهر في المحادثة طلب رمز التحقق OTP 482910 والمستخدم أرسل الرمز 739104 بالخطأ مع رمز PIN مخفي (8841) وإشعار تحويل بمبلغ 1500 دينار بتاريخ 2026-12-27.";
            return Task.FromResult(JsonResponse(
                $"{{\"message\":{{\"content\":{JsonSerializer.Serialize(noisyVisionOutput)}}},\"done_reason\":\"stop\"}}"));
        });
        var analyzer = CreateAnalyzer(client);

        var result = await analyzer.AnalyzeAsync([new IntakeVisionImage("image/png", bytes)]);

        Assert.NotNull(capturedPayload);
        Assert.True(OllamaGatewayRequestValidator.IsAllowedChatRequest(capturedPayload!, "qwen3.5:4b-q4_K_M"));
        Assert.NotNull(result);
        Assert.DoesNotContain("482910", result!);
        Assert.DoesNotContain("739104", result!);
        Assert.DoesNotContain("8841", result!);
        Assert.Contains("1500 دينار", result!);
        Assert.Contains("2026-12-27", result!);
    }

    [Theory]
    [InlineData("accp-wathiq-1.5b-qlora:latest")]
    [InlineData("accp-wathiq-1.5b-qlora-v2:latest")]
    public async Task AnalyzeAsync_RejectsTextOnlyModelConfiguredAsVisionModel(string textOnlyModel)
    {
        var sent = false;
        using var client = CreateClient(_ =>
        {
            sent = true;
            return Task.FromResult(JsonResponse("{\"message\":{\"content\":\"ok\"}}"));
        });
        var analyzer = CreateAnalyzer(client, new OllamaAssistantOptions
        {
            Enabled = true,
            VisionModel = textOnlyModel
        });

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            analyzer.AnalyzeAsync([new IntakeVisionImage("image/png", [0x89, 0x50, 0x4E, 0x47])]));

        Assert.False(sent);
    }

    private static OllamaIntakeImageAnalyzer CreateAnalyzer(
        HttpClient client,
        OllamaAssistantOptions? options = null) =>
        new(
            client,
            Options.Create(options ?? new OllamaAssistantOptions { Enabled = true }),
            NullLogger<OllamaIntakeImageAnalyzer>.Instance);

    private static HttpClient CreateClient(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) =>
        new(new StubHttpMessageHandler(handler));

    private static HttpResponseMessage JsonResponse(string json) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) => handler(request);
    }
}
