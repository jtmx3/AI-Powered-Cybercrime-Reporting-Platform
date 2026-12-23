using System.Net;
using System.Text;
using System.Text.Json;
using ACCP.Application.Chat;
using ACCP.Web.Services.Chat;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

public sealed class OllamaCaseIntakeAssistantTests
{
    [Fact]
    public async Task ReplyAsync_SendsLocalModelPromptAndParsesQuestionWithoutAssessment()
    {
        string? requestJson = null;
        using var client = CreateClient(async request =>
        {
            requestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"على أي منصة حدث هذا؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
        [
            new IntakeChatMessage(IntakeChatRole.User, "تعرضت لمحاولة احتيال")
        ]);

        Assert.Equal("على أي منصة حدث هذا؟", reply.Message);
        Assert.Null(reply.Assessment);
        Assert.NotNull(requestJson);
        using var sent = JsonDocument.Parse(requestJson!);
        Assert.Equal("accp-jais:latest", sent.RootElement.GetProperty("model").GetString());
        Assert.False(sent.RootElement.GetProperty("stream").GetBoolean());
        Assert.Equal("json", sent.RootElement.GetProperty("format").GetString());
        Assert.False(sent.RootElement.GetProperty("think").GetBoolean());
        Assert.Equal("system", sent.RootElement.GetProperty("messages")[0].GetProperty("role").GetString());
        Assert.Equal(700, sent.RootElement.GetProperty("options").GetProperty("num_predict").GetInt32());
    }

    [Fact]
    public async Task ReplyAsync_RejectsEmptyMessageContent()
    {
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(OllamaResponse(""))));
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));
    }

    [Fact]
    public async Task ReplyAsync_ParsesSupportedAssessmentWithoutInventingExtraFields()
    {
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(OllamaResponse(
            """{"message":"جهزت ملخصاً أولياً للمراجعة.","assessment":{"title":"محاولة احتيال","summary":"ذكر المستخدم أنه تلقى رسالة تطلب تحويل مال.","incidentType":"Fraud","riskPercentage":45,"riskExplanation":"ورد طلب تحويل مالي عبر رسالة."}}"""))));
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
        [
            new IntakeChatMessage(IntakeChatRole.User, "وصلتني رسالة تطلب مني تحويل مبلغ")
        ]);

        Assert.NotNull(reply.Assessment);
        Assert.Equal("Fraud", reply.Assessment!.IncidentType);
        Assert.Equal(45m, reply.Assessment.RiskPercentage);
        Assert.False(reply.Assessment.ShouldOfferFormalReport);
    }

    [Fact]
    public async Task ReplyAsync_RejectsMalformedOrUnsupportedAssessment()
    {
        using var malformedClient = CreateClient(_ => Task.FromResult(JsonResponse(
            OllamaResponse("هذه إجابة نصية وليست JSON."))));
        var malformedAssistant = CreateAssistant(malformedClient);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            malformedAssistant.ReplyAsync(
                [new IntakeChatMessage(IntakeChatRole.User, "تعرضت للاحتيال")]));

        using var invalidTypeClient = CreateClient(_ => Task.FromResult(JsonResponse(OllamaResponse(
            """{"message":"تم إعداد الملخص","assessment":{"title":"حالة","summary":"وصف كافٍ للحالة.","incidentType":"Unknown","riskPercentage":40,"riskExplanation":"سبب التقدير."}}"""))));
        var invalidTypeAssistant = CreateAssistant(invalidTypeClient);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            invalidTypeAssistant.ReplyAsync(
                [new IntakeChatMessage(IntakeChatRole.User, "تعرضت لمشكلة")]));
    }

    [Fact]
    public async Task ReplyAsync_RejectsNonLocalOllamaEndpointBeforeSendingRequest()
    {
        var sent = false;
        using var client = CreateClient(_ =>
        {
            sent = true;
            return Task.FromResult(JsonResponse("{}"));
        });
        var assistant = new OllamaCaseIntakeAssistant(
            client,
            Options.Create(new OllamaAssistantOptions
            {
                Endpoint = "http://example.org:11434",
                Model = "accp-jais:latest"
            }),
            NullLogger<OllamaCaseIntakeAssistant>.Instance);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            assistant.ReplyAsync(
                [new IntakeChatMessage(IntakeChatRole.User, "تعرضت لمشكلة")]));
        Assert.False(sent);
    }

    private static OllamaCaseIntakeAssistant CreateAssistant(HttpClient client) =>
        new(
            client,
            Options.Create(new OllamaAssistantOptions()),
            NullLogger<OllamaCaseIntakeAssistant>.Instance);

    private static HttpClient CreateClient(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) =>
        new(new StubHttpMessageHandler(handler))
        {
            BaseAddress = new Uri("http://127.0.0.1:11434/")
        };

    private static string OllamaResponse(string content) =>
        JsonSerializer.Serialize(new { message = new { content } });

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
