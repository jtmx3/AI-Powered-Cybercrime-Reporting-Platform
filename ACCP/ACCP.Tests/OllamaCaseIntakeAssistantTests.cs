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
        Assert.Equal(512, sent.RootElement.GetProperty("options").GetProperty("num_predict").GetInt32());
    }

    [Fact]
    public async Task ReplyAsync_RejectsEmptyMessageContent()
    {
        var calls = 0;
        using var client = CreateClient(_ =>
        {
            calls++;
            return Task.FromResult(JsonResponse(OllamaResponse("")));
        });
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));

        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task ReplyAsync_RetriesEmptyContentWithLargerOutputBudget()
    {
        var calls = 0;
        string? fallbackRequestJson = null;
        using var client = CreateClient(async request =>
        {
            calls++;
            var requestJson = await request.Content!.ReadAsStringAsync();
            if (calls == 1)
                return JsonResponse(OllamaResponse(""));

            fallbackRequestJson = requestJson;
            return JsonResponse(OllamaResponse(
                """{"message":"أهلاً، احكِ لي ماذا حدث؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]);

        Assert.Equal("أهلاً، احكِ لي ماذا حدث؟", reply.Message);
        Assert.Equal(2, calls);
        Assert.NotNull(fallbackRequestJson);
        using var fallback = JsonDocument.Parse(fallbackRequestJson!);
        Assert.Equal("json", fallback.RootElement.GetProperty("format").GetString());
        Assert.False(fallback.RootElement.GetProperty("think").GetBoolean());
        Assert.Equal(768, fallback.RootElement.GetProperty("options").GetProperty("num_predict").GetInt32());
    }

    [Fact]
    public async Task ReplyAsync_RetriesOnceWhenOllamaStopsAtTokenLimit()
    {
        var calls = 0;
        string? fallbackRequestJson = null;
        using var client = CreateClient(async request =>
        {
            calls++;
            if (calls == 1)
                return JsonResponse(OllamaResponse("{\"message\":\"تهديد وطلب مال", "length"));

            fallbackRequestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"هل ما زال التهديد مستمراً؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "هددني وطلب مالاً")]);

        Assert.Equal("هل ما زال التهديد مستمراً؟", reply.Message);
        Assert.Equal(2, calls);
        Assert.NotNull(fallbackRequestJson);
        using var fallback = JsonDocument.Parse(fallbackRequestJson!);
        Assert.Equal("json", fallback.RootElement.GetProperty("format").GetString());
        Assert.False(fallback.RootElement.GetProperty("think").GetBoolean());
        Assert.Equal(768, fallback.RootElement.GetProperty("options").GetProperty("num_predict").GetInt32());
    }

    [Fact]
    public async Task ReplyAsync_RetriesWhenOllamaContentHasUnexpectedJsonType()
    {
        var calls = 0;
        using var client = CreateClient(_ =>
        {
            calls++;
            var body = calls == 1
                ? """{"message":{"content":42}}"""
                : OllamaResponse("""{"message":"تم الاستماع إليك.","assessment":null}""");
            return Task.FromResult(JsonResponse(body));
        });
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]);

        Assert.Equal("تم الاستماع إليك.", reply.Message);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task ReplyAsync_UsesPlainTextWhenModelDoesNotReturnJson()
    {
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(
            OllamaResponse("أهلاً، احكِ لي ماذا حدث؟"))));
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]);

        Assert.Equal("أهلاً، احكِ لي ماذا حدث؟", reply.Message);
        Assert.Null(reply.Assessment);
    }

    [Fact]
    public async Task ReplyAsync_PreservesRecentUserAndAssistantTurnsInRequest()
    {
        string? requestJson = null;
        using var client = CreateClient(async request =>
        {
            requestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"متى بدأ ذلك؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        await assistant.ReplyAsync(
        [
            new IntakeChatMessage(IntakeChatRole.User, "تم اختراق حسابي"),
            new IntakeChatMessage(IntakeChatRole.Assistant, "أي حساب تأثر؟"),
            new IntakeChatMessage(IntakeChatRole.User, "حساب البريد الإلكتروني")
        ]);

        Assert.NotNull(requestJson);
        using var sent = JsonDocument.Parse(requestJson!);
        var messages = sent.RootElement.GetProperty("messages");
        Assert.Equal(4, messages.GetArrayLength());
        Assert.Equal("تم اختراق حسابي", messages[1].GetProperty("content").GetString());
        Assert.Equal("assistant", messages[2].GetProperty("role").GetString());
        Assert.Equal("أي حساب تأثر؟", messages[2].GetProperty("content").GetString());
        Assert.Equal("حساب البريد الإلكتروني", messages[3].GetProperty("content").GetString());
    }

    [Fact]
    public async Task ReplyAsync_ConvertsHttpTimeoutIntoActionableError()
    {
        using var client = CreateClient(_ => Task.FromException<HttpResponseMessage>(
            new OperationCanceledException("simulated timeout")));
        var assistant = CreateAssistant(client);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            assistant.ReplyAsync(
                [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));

        Assert.Contains("تأخر رد خدمة النموذج", exception.Message);
    }

    [Fact]
    public async Task ReplyAsync_RejectsOversizedHttpResponse()
    {
        using var client = CreateClient(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                new string('x', 256 * 1024 + 1),
                Encoding.UTF8,
                "application/json")
        }));
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));
    }

    [Fact]
    public async Task ReplyAsync_DropsInvalidOptionalAssessmentAndKeepsChatReply()
    {
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(OllamaResponse(
            """{"message":"تم إعداد الملخص","assessment":{"title":"حالة","summary":"وصف كافٍ للحالة.","incidentType":"Unknown","riskPercentage":40,"riskExplanation":"سبب التقدير."}}"""))));
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "تعرضت لمشكلة")]);

        Assert.Equal("تم إعداد الملخص", reply.Message);
        Assert.Null(reply.Assessment);
    }

    [Fact]
    public async Task ReplyAsync_DropsAssessmentWithWrongFieldTypeAndKeepsChatReply()
    {
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(OllamaResponse(
            """{"message":"هل ما زال يهددك؟","assessment":{"title":"ابتزاز","summary":"ذكر المستخدم وجود تهديد وطلب مال.","incidentType":"Blackmail","riskPercentage":"مرتفع","riskExplanation":"ورد تهديد وطلب مال."}}"""))));
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "هددني وطلب مالاً")]);

        Assert.Equal("هل ما زال يهددك؟", reply.Message);
        Assert.Null(reply.Assessment);
    }

    [Fact]
    public async Task ReplyAsync_RetriesMalformedJsonOnceAndReturnsParsedReply()
    {
        var calls = 0;
        string? fallbackRequestJson = null;
        using var client = CreateClient(async request =>
        {
            calls++;
            if (calls == 1)
                return JsonResponse(OllamaResponse("{"));

            fallbackRequestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"ما الذي حدث؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]);

        Assert.Equal("ما الذي حدث؟", reply.Message);
        Assert.Equal(2, calls);
        Assert.NotNull(fallbackRequestJson);
        using var fallback = JsonDocument.Parse(fallbackRequestJson!);
        Assert.False(fallback.RootElement.GetProperty("think").GetBoolean());
        Assert.Equal(768, fallback.RootElement.GetProperty("options").GetProperty("num_predict").GetInt32());
    }

    [Fact]
    public async Task ReplyAsync_StopsAfterOneRetryWhenModelKeepsReturningMalformedJson()
    {
        var calls = 0;
        using var client = CreateClient(_ =>
        {
            calls++;
            return Task.FromResult(JsonResponse(OllamaResponse("{")));
        });
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));

        Assert.Equal(2, calls);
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

    [Fact]
    public async Task ReplyAsync_UsesBearerTokenForAuthenticatedRemoteGateway()
    {
        const string apiKey = "test-key-with-at-least-thirty-two-characters";
        string? authorization = null;
        string? requestUri = null;
        using var client = CreateClient(request =>
        {
            authorization = request.Headers.Authorization?.ToString();
            requestUri = request.RequestUri?.ToString();
            return Task.FromResult(JsonResponse(OllamaResponse(
                """{"message":"ما الذي حدث؟","assessment":null}""")));
        });
        var assistant = CreateAssistant(client, new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com/",
            ApiKey = apiKey
        });

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]);

        Assert.Equal("ما الذي حدث؟", reply.Message);
        Assert.Equal($"Bearer {apiKey}", authorization);
        Assert.Equal("https://accp-demo.trycloudflare.com/api/chat", requestUri);
    }

    [Fact]
    public void Options_RejectRemoteHttpAndWeakOrMissingKeys()
    {
        Assert.False(new OllamaAssistantOptions
        {
            Endpoint = "http://inference.example/",
            ApiKey = "this-key-is-long-enough-to-pass-the-minimum"
        }.HasSecureEndpoint);

        Assert.False(new OllamaAssistantOptions
        {
            Endpoint = "https://inference.example/",
            ApiKey = "this-key-is-long-enough-to-pass-the-minimum"
        }.HasSecureEndpoint);

        Assert.False(new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com/",
            ApiKey = "short"
        }.HasSecureEndpoint);

        Assert.False(new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com:8443/",
            ApiKey = "this-key-is-long-enough-to-pass-the-minimum"
        }.HasSecureEndpoint);

        Assert.True(new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com/",
            ApiKey = "this-key-is-long-enough-to-pass-the-minimum"
        }.HasSecureRemoteEndpoint);

        Assert.True(new OllamaAssistantOptions
        {
            Endpoint = "http://127.0.0.1:11434"
        }.HasSecureLocalEndpoint);
    }

    private static OllamaCaseIntakeAssistant CreateAssistant(
        HttpClient client,
        OllamaAssistantOptions? options = null) =>
        new(
            client,
            Options.Create(options ?? new OllamaAssistantOptions()),
            NullLogger<OllamaCaseIntakeAssistant>.Instance);

    private static HttpClient CreateClient(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> handler) =>
        new(new StubHttpMessageHandler(handler))
        {
            BaseAddress = new Uri("http://127.0.0.1:11434/")
        };

    private static string OllamaResponse(string content, string? doneReason = null) =>
        JsonSerializer.Serialize(new { message = new { content }, done_reason = doneReason });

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
