using System.Net;
using System.Text;
using System.Text.Json;
using ACCP.Application.Chat;
using ACCP.OllamaGateway;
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
        Assert.Equal("qwen3.5:4b-q4_K_M", sent.RootElement.GetProperty("model").GetString());
        Assert.False(sent.RootElement.GetProperty("stream").GetBoolean());
        Assert.Equal("json", sent.RootElement.GetProperty("format").GetString());
        Assert.False(sent.RootElement.GetProperty("think").GetBoolean());
        Assert.Equal("system", sent.RootElement.GetProperty("messages")[0].GetProperty("role").GetString());
        var systemPrompt = sent.RootElement.GetProperty("messages")[0].GetProperty("content").GetString();
        Assert.Contains("اللهجة الأردنية البيضاء تحديداً", systemPrompt);
        Assert.Contains("لا تبدأ كل مرة باعتذار", systemPrompt);
        Assert.Contains("الضغط للقاء مقابل عدم النشر", systemPrompt);
        Assert.Equal(192, sent.RootElement.GetProperty("options").GetProperty("num_predict").GetInt32());
    }

    [Fact]
    public async Task ReplyAsync_RejectsEmptyContentWithoutSecondModelCall()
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

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ReplyAsync_RejectsTruncatedOutputWithoutRetryingSlowly()
    {
        var calls = 0;
        using var client = CreateClient(_ =>
        {
            calls++;
            return Task.FromResult(JsonResponse(OllamaResponse("{\"message\":\"تهديد وطلب مال", "length")));
        });
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "هددني وطلب مالاً")]));

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ReplyAsync_RejectsUnexpectedContentTypeWithoutSecondModelCall()
    {
        var calls = 0;
        using var client = CreateClient(_ =>
        {
            calls++;
            var body = """{"message":{"content":42}}""";
            return Task.FromResult(JsonResponse(body));
        });
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));

        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ReplyAsync_RejectsPlainTextWhenModelDoesNotReturnJson()
    {
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(
            OllamaResponse("أهلاً، احكِ لي ماذا حدث؟"))));
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
            assistant.ReplyAsync(
                [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]));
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
        Assert.Equal(5, messages.GetArrayLength());
        Assert.Equal("system", messages[0].GetProperty("role").GetString());
        Assert.Equal("user", messages[1].GetProperty("role").GetString());
        Assert.Contains("<untrusted_conversation_context>", messages[1].GetProperty("content").GetString());
        Assert.Equal("تم اختراق حسابي", messages[2].GetProperty("content").GetString());
        Assert.Equal("assistant", messages[3].GetProperty("role").GetString());
        Assert.Equal("أي حساب تأثر؟", messages[3].GetProperty("content").GetString());
        Assert.Equal("حساب البريد الإلكتروني", messages[4].GetProperty("content").GetString());
    }

    [Fact]
    public async Task ReplyAsync_SendsOnlyRecentHistoryWithinCharacterBudget()
    {
        string? requestJson = null;
        using var client = CreateClient(async request =>
        {
            requestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"هل وصلتك رسالة أخرى؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);
        var conversation = Enumerable.Range(0, 8)
            .Select(index => new IntakeChatMessage(
                index % 2 == 0 ? IntakeChatRole.User : IntakeChatRole.Assistant,
                $"entry-{index}: {new string('x', 1_000)}"))
            .Append(new IntakeChatMessage(
                IntakeChatRole.User,
                "current reporter message"))
            .ToArray();

        await assistant.ReplyAsync(conversation);

        Assert.NotNull(requestJson);
        using var sent = JsonDocument.Parse(requestJson!);
        var messages = sent.RootElement.GetProperty("messages");
        Assert.Equal(7, messages.GetArrayLength());
        Assert.Contains("entry-3", messages[1].GetProperty("content").GetString());
        Assert.DoesNotContain("entry-2", requestJson);
        Assert.Equal(
            "current reporter message",
            messages[6].GetProperty("content").GetString());
    }

    [Fact]
    public async Task ReplyAsync_PreservesEarlyCaseFactsInSummaryWhenHistoryExceedsCharacterBudget()
    {
        string? requestJson = null;
        using var client = CreateClient(async request =>
        {
            requestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"وصلتني التفاصيل الإضافية.","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        var conversation = new List<IntakeChatMessage>
        {
            new(IntakeChatRole.User, "عمري 15 وهو 19 وتعرضت لابتزاز عبر واتساب مقابل 800 دينار وأنا بمكان آمن"),
            new(IntakeChatRole.Assistant, "وصلتني التفاصيل.")
        };
        for (var i = 0; i < 8; i++)
        {
            conversation.Add(new IntakeChatMessage(
                i % 2 == 0 ? IntakeChatRole.User : IntakeChatRole.Assistant,
                $"filler-{i}: {new string('أ', 1_000)}"));
        }
        conversation.Add(new IntakeChatMessage(IntakeChatRole.User, "آخر رسالة في المحادثة"));

        await assistant.ReplyAsync(conversation);

        Assert.NotNull(requestJson);
        using var sent = JsonDocument.Parse(requestJson!);
        var messages = sent.RootElement.GetProperty("messages");
        var systemPrompt = messages[0].GetProperty("content").GetString();
        var contextMessage = messages[1].GetProperty("content").GetString();
        Assert.NotNull(systemPrompt);
        Assert.NotNull(contextMessage);
        Assert.Equal("user", messages[1].GetProperty("role").GetString());
        Assert.DoesNotContain("800 دينار", systemPrompt);
        Assert.Contains("15", contextMessage);
        Assert.Contains("19", contextMessage);
        Assert.Contains("800 دينار", contextMessage);
        Assert.Contains("واتساب", contextMessage);
        Assert.Equal("آخر رسالة في المحادثة", messages[messages.GetArrayLength() - 1].GetProperty("content").GetString());
    }

    [Fact]
    public async Task ReplyAsync_IncludesStructuredConversationStateJsonInNonSystemContextMessage()
    {
        string? requestJson = null;
        using var client = CreateClient(async request =>
        {
            requestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"هل التهديد لسه مستمر؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);

        await assistant.ReplyAsync(
        [
            new IntakeChatMessage(IntakeChatRole.User, "عمري 15 وتعرضت لابتزاز عبر واتساب")
        ]);

        Assert.NotNull(requestJson);
        using var sent = JsonDocument.Parse(requestJson!);
        var messages = sent.RootElement.GetProperty("messages");
        var systemPrompt = messages[0].GetProperty("content").GetString();
        var contextMessage = messages[1].GetProperty("content").GetString();
        Assert.NotNull(systemPrompt);
        Assert.NotNull(contextMessage);
        Assert.Equal("user", messages[1].GetProperty("role").GetString());
        Assert.DoesNotContain("\"victim_age\":15", systemPrompt);
        Assert.Contains("\"victim_age\":15", contextMessage);
        Assert.Contains("\"is_minor\":true", contextMessage);
        Assert.Contains("\"conversation_stage\":", contextMessage);
        Assert.Contains("\"asked_topics\":", contextMessage);
    }

    [Fact]
    public async Task ReplyAsync_PreservesMoreThanEightMessagesWithinBoundedConversationMemory()
    {
        string? requestJson = null;
        using var client = CreateClient(async request =>
        {
            requestJson = await request.Content!.ReadAsStringAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"وصلتني التفاصيل السابقة.","assessment":null}"""));
        });
        var assistant = CreateAssistant(client);
        var conversation = Enumerable.Range(0, 18)
            .Select(index => new IntakeChatMessage(
                index % 2 == 0 ? IntakeChatRole.User : IntakeChatRole.Assistant,
                $"turn-{index}"))
            .ToArray();

        await assistant.ReplyAsync(conversation);

        Assert.NotNull(requestJson);
        using var sent = JsonDocument.Parse(requestJson!);
        var messages = sent.RootElement.GetProperty("messages");
        Assert.Equal(19, messages.GetArrayLength());
        Assert.Equal("turn-0", messages[1].GetProperty("content").GetString());
        Assert.Equal("turn-17", messages[18].GetProperty("content").GetString());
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
    public async Task ReplyAsync_RejectsMalformedJsonWithoutSecondModelCall()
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

        Assert.Equal(1, calls);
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
            AllowedRemoteHosts = ["accp-demo.trycloudflare.com"],
            ApiKey = apiKey
        });

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "مرحبا")]);

        Assert.Equal("ما الذي حدث؟", reply.Message);
        Assert.Equal($"Bearer {apiKey}", authorization);
        Assert.Equal("https://accp-demo.trycloudflare.com/api/chat", requestUri);
    }

    [Fact]
    public async Task ReplyAsync_UsesBearerTokenForAuthenticatedLocalGateway()
    {
        const string apiKey = "local-gateway-key-at-least-thirty-two-chars";
        string? authorization = null;
        string? requestUri = null;
        byte[]? capturedPayload = null;
        using var client = CreateClient(async request =>
        {
            authorization = request.Headers.Authorization?.ToString();
            requestUri = request.RequestUri?.ToString();
            capturedPayload = await request.Content!.ReadAsByteArrayAsync();
            return JsonResponse(OllamaResponse(
                """{"message":"هل التهديد مستمر؟","assessment":null}"""));
        });
        var assistant = CreateAssistant(client, new OllamaAssistantOptions
        {
            Endpoint = "http://127.0.0.1:11435",
            Model = "qwen3.5:4b-q4_K_M",
            ApiKey = apiKey
        });

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "تعرضت لمحاولة احتيال عبر واتساب")]);

        Assert.Equal("هل التهديد مستمر؟", reply.Message);
        Assert.Equal($"Bearer {apiKey}", authorization);
        Assert.Equal("http://127.0.0.1:11435/api/chat", requestUri);
        Assert.NotNull(capturedPayload);
        Assert.True(OllamaGatewayRequestValidator.IsAllowedChatRequest(capturedPayload!, "qwen3.5:4b-q4_K_M"));
    }

    [Fact]
    public async Task ReplyAsync_UsesOnlyFinalContentAndNeverExposesThinkingField()
    {
        var rawResponse = JsonSerializer.Serialize(new
        {
            message = new
            {
                content = """{"message":"فهمت، على أي تطبيق وصلك التهديد؟","assessment":null}""",
                thinking = "INTERNAL_REASONING_SHOULD_NEVER_REACH_REPORTER"
            },
            done_reason = "stop"
        });
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(rawResponse)));
        var assistant = CreateAssistant(client);

        var reply = await assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "تعرضت لابتزاز")]);

        Assert.Equal("فهمت، على أي تطبيق وصلك التهديد؟", reply.Message);
        Assert.DoesNotContain("INTERNAL_REASONING", reply.Message);
    }

    [Fact]
    public async Task ReplyAsync_RejectsLongThinkingWithEmptyOrTruncatedFinalContent()
    {
        var thinkingOnly = JsonSerializer.Serialize(new
        {
            message = new
            {
                content = "",
                thinking = new string('ت', 500)
            },
            done_reason = "length"
        });
        using var client = CreateClient(_ => Task.FromResult(JsonResponse(thinkingOnly)));
        var assistant = CreateAssistant(client);

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() => assistant.ReplyAsync(
            [new IntakeChatMessage(IntakeChatRole.User, "تعرضت لابتزاز")]));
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

        Assert.False(new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com/",
            ApiKey = "this-key-is-long-enough-to-pass-the-minimum"
        }.HasSecureRemoteEndpoint);

        Assert.False(new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com/",
            AllowedRemoteHosts = ["*.trycloudflare.com"],
            ApiKey = "this-key-is-long-enough-to-pass-the-minimum"
        }.HasSecureRemoteEndpoint);

        Assert.True(new OllamaAssistantOptions
        {
            Endpoint = "https://accp-demo.trycloudflare.com/",
            AllowedRemoteHosts = ["accp-demo.trycloudflare.com"],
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
