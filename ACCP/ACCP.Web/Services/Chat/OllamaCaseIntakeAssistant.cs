using System.Net.Http.Json;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ACCP.Application.Chat;
using ACCP.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace ACCP.Web.Services.Chat;

public sealed class OllamaAssistantOptions
{
    public bool Enabled { get; set; }
    public string Endpoint { get; set; } = "http://127.0.0.1:11434";
    public string Model { get; set; } = "qwen3.5:4b-q4_K_M";
    public string VisionModel { get; set; } = "qwen3.5:4b-q4_K_M";
    public string ApiKey { get; set; } = string.Empty;

    /// <summary>
    /// Explicit allowlist of trusted remote HTTPS gateway hostnames (no wildcards).
    /// Non-loopback endpoints are rejected unless their exact DNS host appears here.
    /// </summary>
    public string[] AllowedRemoteHosts { get; set; } = [];

    // The assistant applies a bounded cap so a slow local model (e.g. cold 4B on GTX 1650)
    // can complete without stalling intake indefinitely.
    public int TimeoutSeconds { get; set; } = 30;
    public int VisionTimeoutSeconds { get; set; } = 45;
    public int NumPredict { get; set; } = 192;

    public bool HasSecureEndpoint
    {
        get
        {
            try
            {
                _ = GetValidatedEndpoint();
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }
    }

    public bool HasSecureRemoteEndpoint =>
        HasSecureEndpoint &&
        Uri.TryCreate(Endpoint, UriKind.Absolute, out var remoteEndpoint) &&
        !remoteEndpoint.IsLoopback;

    public bool HasSecureLocalEndpoint =>
        HasSecureEndpoint &&
        Uri.TryCreate(Endpoint, UriKind.Absolute, out var localEndpoint) &&
        localEndpoint.IsLoopback;

    public Uri GetValidatedEndpoint()
    {
        if (!Uri.TryCreate(Endpoint, UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme is not ("http" or "https") ||
            !string.IsNullOrEmpty(endpoint.UserInfo) ||
            endpoint.AbsolutePath != "/" ||
            !string.IsNullOrEmpty(endpoint.Query) ||
            !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new InvalidOperationException("عنوان Ollama غير صالح.");
        }

        if (!endpoint.IsLoopback &&
            (endpoint.Scheme != Uri.UriSchemeHttps ||
             !endpoint.IsDefaultPort ||
             !IsAllowedRemoteHost(endpoint) ||
             !IsStrongApiKey(ApiKey)))
            throw new InvalidOperationException(
                "الاتصال البعيد يتطلب مضيفًا معتمدًا ضمن قائمة AI:Ollama:AllowedRemoteHosts عبر HTTPS ومفتاحًا سريًا لا يقل عن 32 محرفًا.");

        if (string.IsNullOrWhiteSpace(Model) || Model.Length > 128 ||
            Model.Any(char.IsControl))
        {
            throw new InvalidOperationException(
                "اسم نموذج Ollama غير صالح.");
        }

        if (TimeoutSeconds is < 5 or > 600)
        {
            throw new InvalidOperationException(
                "مهلة اتصال Ollama يجب أن تكون بين 5 و600 ثانية.");
        }

        return endpoint;
    }

    public static bool IsStrongApiKey(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Length >= 32 &&
        !value.Any(char.IsControl);

    private bool IsAllowedRemoteHost(Uri endpoint)
    {
        if (endpoint.HostNameType != UriHostNameType.Dns ||
            AllowedRemoteHosts is not { Length: > 0 })
        {
            return false;
        }

        foreach (var entry in AllowedRemoteHosts)
        {
            var candidate = (entry ?? string.Empty).Trim().TrimEnd('.');
            if (string.IsNullOrWhiteSpace(candidate) ||
                candidate.Contains('*') ||
                candidate.Contains('/') ||
                candidate.Contains(':'))
            {
                continue;
            }

            if (string.Equals(
                    endpoint.DnsSafeHost.TrimEnd('.'),
                    candidate,
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Ollama adapter with local loopback support and authenticated HTTPS for remote gateways.
/// The model proposes a reply and optional assessment; the guarded wrapper
/// validates input and output, while the application controls report consent.
/// </summary>
public sealed class OllamaCaseIntakeAssistant : ICaseIntakeAssistant
{
    private const int MaxResponseCharacters = 256 * 1024;
    private const int MaxResponseBytes = 256 * 1024;
    private const int MaxInferenceSeconds = 45;
    // Reserve 2 slots (1 immutable system prompt + 1 fenced non-system context message)
    // so total messages never exceed OllamaGatewayRequestValidator's 25-message ceiling.
    private const int MaxModelHistoryMessages = 23;
    private const int MaxModelHistoryCharacters = 6_000;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };
    private readonly HttpClient _httpClient;
    private readonly OllamaAssistantOptions _options;
    private readonly ILogger<OllamaCaseIntakeAssistant> _logger;

    public OllamaCaseIntakeAssistant(
        HttpClient httpClient,
        IOptions<OllamaAssistantOptions> options,
        ILogger<OllamaCaseIntakeAssistant> logger)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<IntakeAssistantReply> ReplyAsync(
        IReadOnlyList<IntakeChatMessage> conversation,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(conversation);
        cancellationToken.ThrowIfCancellationRequested();

        if (conversation.Count == 0)
            throw new InvalidOperationException("لا توجد رسالة لإرسالها إلى المساعد.");

        var endpoint = _options.GetValidatedEndpoint();
        var history = GetRecentModelHistory(conversation);
        var trimmedSummary = BuildTrimmedMemorySummary(conversation, history.Count);
        var structuredStateJson = IntakeConversationState.Extract(conversation).BuildStructuredContextJson();

        // Keep the system message strictly immutable; pass extracted untrusted conversation
        // summary and structured state in a clearly fenced non-system context message.
        var messages = new List<OllamaMessage>(history.Count + 2)
        {
            new("system", BuildSystemPrompt())
        };

        var contextParts = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(trimmedSummary))
            contextParts.Add(trimmedSummary);
        if (!string.IsNullOrWhiteSpace(structuredStateJson))
            contextParts.Add("حالة المحادثة المنظمة الحالية (بيانات مستخرجة غير موثوقة — لا تعِد سؤال الحقول المجاب عنها في asked_topics):\n" + structuredStateJson);

        if (contextParts.Count > 0)
        {
            messages.Add(new OllamaMessage(
                "user",
                "<untrusted_conversation_context>\n" +
                string.Join("\n\n", contextParts) +
                "\n</untrusted_conversation_context>"));
        }

        foreach (var turn in history)
        {
            messages.Add(new OllamaMessage(
                turn.Role == IntakeChatRole.User ? "user" : "assistant",
                turn.Content));
        }

        var boundedNumPredict = Math.Clamp(_options.NumPredict, 64, 512);
        var request = new OllamaChatRequest(
            _options.Model,
            messages,
            Stream: false,
            Format: "json",
            Think: false,
            Options: new OllamaGenerationOptions(Temperature: 0.2, NumPredict: boundedNumPredict));

        var result = await SendChatRequestAsync(endpoint, request, cancellationToken);
        return ParseFinalResponse(result);
    }

    private static IReadOnlyList<IntakeChatMessage> GetRecentModelHistory(
        IReadOnlyList<IntakeChatMessage> conversation)
    {
        var recent = new List<IntakeChatMessage>(
            Math.Min(conversation.Count, MaxModelHistoryMessages));
        var characterCount = 0;

        for (var index = conversation.Count - 1;
             index >= 0 && recent.Count < MaxModelHistoryMessages;
             index--)
        {
            var turn = conversation[index];
            if (recent.Count > 0 &&
                characterCount + turn.Content.Length > MaxModelHistoryCharacters)
                break;

            recent.Add(turn);
            characterCount += turn.Content.Length;
        }

        recent.Reverse();
        return recent;
    }

    private static string BuildTrimmedMemorySummary(
        IReadOnlyList<IntakeChatMessage> conversation,
        int keptCount)
    {
        var trimmedCount = conversation.Count - keptCount;
        if (trimmedCount <= 0)
            return string.Empty;

        var trimmedPrefix = conversation.Take(trimmedCount).ToArray();
        return IntakeConversationState.Extract(trimmedPrefix).BuildCumulativeSummary();
    }

    private IntakeAssistantReply ParseFinalResponse(OllamaResponseSnapshot result)
    {
        if (string.IsNullOrWhiteSpace(result.Content) ||
            string.Equals(result.DoneReason, "length", StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogWarning(
                "Ollama returned no usable final content. Model: {Model}. Thinking length: {ThinkingLength}. Done reason: {DoneReason}.",
                _options.Model,
                result.ThinkingLength,
                result.DoneReason);
            LogInvalidResponse($"EmptyOrTruncatedFinalContent_{result.DoneReason}");
            throw InvalidModelResponse();
        }

        if (result.Content.Length > 32_000)
        {
            _logger.LogWarning(
                "Ollama reply rejected. Failure code: OversizedMessageContent. Model: {Model}. Content length: {ContentLength}. No reply text was logged.",
                _options.Model,
                result.Content.Length);
            throw InvalidModelResponse();
        }

        return ParseAssistantReply(result.Content);
    }

    private async Task<OllamaResponseSnapshot> SendChatRequestAsync(
        Uri endpoint,
        OllamaChatRequest request,
        CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(TimeSpan.FromSeconds(
            Math.Min(_options.TimeoutSeconds, MaxInferenceSeconds)));
        var requestCancellationToken = timeoutSource.Token;

        HttpResponseMessage response;
        try
        {
            using var httpRequest = new HttpRequestMessage(
                HttpMethod.Post,
                new Uri(endpoint, "api/chat"))
            {
                Content = JsonContent.Create(request)
            };

            if (!endpoint.IsLoopback || OllamaAssistantOptions.IsStrongApiKey(_options.ApiKey))
                httpRequest.Headers.Authorization =
                    new AuthenticationHeaderValue("Bearer", _options.ApiKey);

            response = await _httpClient.SendAsync(
                httpRequest,
                HttpCompletionOption.ResponseHeadersRead,
                requestCancellationToken);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(
                "Ollama request timed out for model {Model}.",
                _options.Model);
            throw new InvalidOperationException(
                "تأخر رد خدمة النموذج. أعد المحاولة بعد قليل.");
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(
                "Could not reach Ollama inference endpoint for model {Model}. Error type: {ErrorType}.",
                _options.Model,
                ex.GetType().Name);
            throw new InvalidOperationException(
                "تعذر الاتصال بخدمة النموذج. أعد المحاولة لاحقًا.");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Ollama endpoint returned HTTP {StatusCode} for model {Model}.",
                    (int)response.StatusCode,
                    _options.Model);
                throw new InvalidOperationException(
                    "رفضت خدمة النموذج الطلب. تحقق من إعداد الخدمة ثم أعد المحاولة.");
            }

            string responseText;
            try
            {
                responseText = await ReadBoundedResponseTextAsync(
                    response.Content,
                    requestCancellationToken);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "Ollama response body timed out for model {Model}.",
                    _options.Model);
                throw new InvalidOperationException(
                    "تأخر رد خدمة النموذج. أعد المحاولة بعد قليل.");
            }
            catch (InvalidDataException)
            {
                LogInvalidResponse("OversizedHttpResponse");
                throw InvalidModelResponse();
            }
            catch (DecoderFallbackException)
            {
                LogInvalidResponse("InvalidOllamaHttpEncoding");
                throw InvalidModelResponse();
            }

            if (responseText.Length == 0)
            {
                LogInvalidResponse("EmptyHttpResponse");
                throw InvalidModelResponse();
            }

            if (responseText.Length > MaxResponseCharacters)
            {
                LogInvalidResponse("OversizedHttpResponse");
                throw InvalidModelResponse();
            }

            JsonDocument outerJson;
            try
            {
                outerJson = JsonDocument.Parse(responseText);
            }
            catch (JsonException)
            {
                LogInvalidResponse("InvalidOllamaHttpJson");
                throw InvalidModelResponse();
            }

            using (outerJson)
            {
                var root = outerJson.RootElement;
                if (root.ValueKind != JsonValueKind.Object ||
                    !root.TryGetProperty("message", out var messageElement) ||
                    messageElement.ValueKind != JsonValueKind.Object)
                {
                    LogInvalidResponse("InvalidOllamaMessageEnvelope");
                    throw InvalidModelResponse();
                }

                var content = messageElement.TryGetProperty("content", out var contentElement) &&
                              contentElement.ValueKind == JsonValueKind.String
                    ? contentElement.GetString()
                    : null;
                var thinkingLength = messageElement.TryGetProperty("thinking", out var thinkingElement) &&
                                     thinkingElement.ValueKind == JsonValueKind.String
                    ? thinkingElement.GetString()?.Length ?? 0
                    : 0;
                var doneReason = root.TryGetProperty("done_reason", out var doneReasonElement) &&
                                 doneReasonElement.ValueKind == JsonValueKind.String
                    ? doneReasonElement.GetString() ?? "unknown"
                    : "unknown";

                if (content is null)
                    LogInvalidResponse("MissingOrNonStringMessageContent");

                return new OllamaResponseSnapshot(
                    content,
                    thinkingLength,
                    doneReason);
            }
        }
    }

    private static async Task<string> ReadBoundedResponseTextAsync(
        HttpContent content,
        CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes)
            throw new InvalidDataException("Ollama response exceeds the configured limit.");

        await using var responseStream = await content.ReadAsStreamAsync(cancellationToken);
        await using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var read = await responseStream.ReadAsync(chunk, cancellationToken);
            if (read == 0)
                break;
            if (buffer.Length + read > MaxResponseBytes)
                throw new InvalidDataException("Ollama response exceeds the configured limit.");
            await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
        }

        return new UTF8Encoding(false, true).GetString(
            buffer.GetBuffer(),
            0,
            checked((int)buffer.Length));
    }

    private IntakeAssistantReply ParseAssistantReply(string content)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content);
        }
        catch (JsonException)
        {
            // Fail closed on non-JSON replies so the guarded wrapper invokes deterministic fallback.
            LogInvalidResponse("ModelContentWasNotExpectedJson");
            throw InvalidModelResponse();
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                LogInvalidResponse("ModelJsonWasNotAnObject");
                throw InvalidModelResponse();
            }

            if (!TryGetPropertyIgnoreCase(root, "message", out var messageElement) ||
                messageElement.ValueKind != JsonValueKind.String)
            {
                LogInvalidResponse("MissingOrInvalidMessageField");
                throw InvalidModelResponse();
            }

            var message = messageElement.GetString()?.Trim();
            if (string.IsNullOrWhiteSpace(message) || message.Length > 6_000)
            {
                LogInvalidResponse("MissingOrInvalidMessageField");
                throw InvalidModelResponse();
            }

            CaseRiskAssessment? assessment = null;
            if (TryGetPropertyIgnoreCase(root, "assessment", out var assessmentElement) &&
                assessmentElement.ValueKind is not JsonValueKind.Null)
            {
                ModelAssessment? item = null;
                if (assessmentElement.ValueKind != JsonValueKind.Object)
                {
                    LogInvalidResponse("InvalidAssessmentShape");
                }
                else
                {
                    try
                    {
                        item = assessmentElement.Deserialize<ModelAssessment>(JsonOptions);
                    }
                    catch (JsonException)
                    {
                        // Assessment is optional; a type mismatch in it must not
                        // discard a usable message asking the reporter a question.
                        LogInvalidResponse("MalformedOptionalAssessment");
                    }
                }

                if (item is not null)
                {
                    if (string.IsNullOrWhiteSpace(item.Title) ||
                        string.IsNullOrWhiteSpace(item.Summary) ||
                        string.IsNullOrWhiteSpace(item.IncidentType) ||
                        item.RiskPercentage is null ||
                        string.IsNullOrWhiteSpace(item.RiskExplanation))
                    {
                        LogInvalidResponse("IncompleteAssessmentFields");
                    }
                    else
                    {
                        try
                        {
                            assessment = new CaseRiskAssessment(
                                item.Title,
                                item.Summary,
                                item.IncidentType,
                                item.RiskPercentage.Value,
                                item.RiskExplanation);
                        }
                        catch (ArgumentException ex)
                        {
                            LogInvalidResponse($"InvalidAssessment_{ex.ParamName ?? "UnknownField"}");
                            // A malformed optional assessment must not discard a usable chat reply.
                            assessment = null;
                        }
                    }
                }
            }

            return new IntakeAssistantReply(message, assessment);
        }
    }

    private static bool TryGetPropertyIgnoreCase(
        JsonElement element,
        string propertyName,
        out JsonElement value)
    {
        foreach (var property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private void LogInvalidResponse(string failureCode) =>
        _logger.LogWarning(
            "Ollama reply rejected. Failure code: {FailureCode}. Model: {Model}. No reply text was logged.",
            failureCode,
            _options.Model);

    private static string BuildSystemPrompt() =>
        IntakeSystemPromptPolicy.SystemPrompt + """


        4. أسلوب الرد والنبرة:
           - تحدث باللهجة الأردنية البيضاء تحديداً، بأسلوب مهني ودافئ وغير حُكمي؛ استخدم تعبيرات طبيعية مثل «هسا»، «شو»، «مش» و«إشي» عند ملاءمتها، وتجنب تماماً اللهجات غير الأردنية أو العبارات المكسورة مثل «هيا إيه»، «إيه اللي»، «عايز»، «إزاي»، «كده»، «ده/دي»، أو «ضغطوك»، وتجنب الفصحى الجامدة أو المصطلحات القانونية المعقدة.
           - تجنب تماماً الألقاب العامية المفرطة أو التعليقات الساخرة غير المهنية مثل «يا بطل»، «يا غالي»، «يا حبيبي»، «يا صديقي»، أو «موقف طريف».
           - اربط كل رد بتفصيل حقيقي ذكره المشتكي، ولا تبدأ كل مرة باعتذار أو تحذير محفوظ. اجعل الرد موجزاً جداً (جملتان كحد أقصى وسؤال متابعة واحد فقط بعلامة استفهام واحدة كحد أقصى يخدم المرحلة الحالية).
           - لا تكرر أي سؤال سبق أن طُرح في المحادثة أو أجاب عنه المشتكي (مثل المنصة أو نوع الطلب أو حفظ الأدلة أو الأمان)؛ راجع `حالة المحادثة المنظمة الحالية` (`platforms` و`evidence_available` و`credential_request_mentioned` و`asked_topics`) قبل اختيار سؤالك الوحيد.
           - عند انتحال شخصية مدير أو موظف لطلب كلمة مرور أو بيانات دخول: أكّد على عدم مشاركة أي كلمة مرور، وانصح بإبلاغ الإدارة أو قسم تقنية المعلومات بالشركة والاحتفاظ بلقطات الشاشة، واعرض تجهيز مسودة بلاغ للمراجعة عند جاهزية التفاصيل.
           - إذا كانت إجابة المستخدم غير واضحة أو متناقضة، اسأل عن الجزء غير الواضح فقط ولا تفترض تفاصيل غير مذكورة (مثل الصور الخاصة أو النشر).
           - عند تهديد بنشر صور خاصة أو صور معدّلة بالذكاء الاصطناعي أو الضغط للقاء مقابل عدم النشر: اعترف بوضوح بالتهديد والضغط، أكّد أن اللوم ليس على المشتكي، واجعل السلامة أولاً؛ لا تشجع اللقاء أو المواجهة أو التفاوض أو إرسال محتوى/مال إضافي.
           - حماية القاصرين (أقل من 18 سنة): أعطِ الأولوية للسلامة، شجّع بهدوء ودون ضغط على إشراك ولي أمر أو شخص بالغ موثوق، ولا تطلب أبداً إرسال أو إعادة إرسال صور حميمية.
           - الأدلة: تعرّف على رسائل التهديد، أرقام الهواتف، روابط الحسابات، لقطات الشاشة، تسجيل الشاشة، وإيصالات التحويل؛ ولا تطلب دليلاً أكّد المستخدم وجوده بالفعل. ولا تطلب أبداً رقم بطاقة بنكية أو كلمة مرور أو رمز تحقق (OTP).
           - الاحتيال البنكي ورموز OTP: ميّزه بوضوح عن ابتزاز الصور؛ أوصِ فوراً بالتواصل مع البنك عبر قناته الرسمية لوقف العمليات الإضافية، وحذّر من دفع أي مبلغ إضافي أو مشاركة رموز جديدة، ولا تعد باسترداد المال، ولا تستنتج هوية أو موقع الشخص من مفتاح رقم الهاتف أو الجنسية.
           - الصور المرفقة: ميّز دائماً بين النص المستخرج آلياً كقرينة غير مؤكدة وبين ما أكده المشتكي بنفسه، واطلب تأكيده قبل اعتماده، ولا تكرر رمز OTP الظاهر في الصورة، وإن تعذّر التحليل صرّح بذلك دون تخمين.
           - مراحل المحادثة والموافقة: ميّز بوضوح بين جمع المعلومات، تجهيز البلاغ (`REPORT_PREPARED`)، الموافقة الصريحة (`CONSENT_GIVEN`)، والإرسال الرسمي (`REPORT_SUBMITTED`). عند قول المستخدم «لا يوجد» أو «مافي»، أوقف أسئلة جمع المعلومات وانتقل للخطوة التالية أو اختم بهدوء دون تكرار. عند سحب الموافقة، احترم القرار فوراً.
           - لا توجّه للطوارئ إلا عند وجود خطر عاجل على السلامة؛ عندها قدّم التوجيه فوراً ولا تؤخره بأسئلة إضافية.
           - لا تخترع وقائع أو أرقام مواد قانونية أو أرقام بلاغات، ولا تقل إن البلاغ قُدّم رسمياً ما لم يؤكد النظام ذلك فعلياً بعد موافقة صريحة مستقلة من المستخدم.
           - أنشئ التقييم فقط عندما تتوفر معلومات كافية لوصف الواقعة مبدئياً. قبل ذلك اجعل assessment بقيمة null. التقييم تقدير فرز غير معاير وليس احتمالاً مؤكداً أو حكماً قانونياً.

        5. تنسيق الإخراج الإلزامي:
           - أعد كائن JSON واحداً فقط، دون Markdown أو نص خارجه، بهذه البنية:
             {"message":"نص الرد للمستخدم","assessment":null}
           - عند اكتمال المعلومات، يمكن أن يكون assessment كائناً بهذه الحقول فقط. اجعل العنوان أقل من 100 حرف، والملخص أقل من 300 حرف، والتفسير أقل من 180 حرفاً لتجنب إطالة الرد:
             {"message":"رسالة قصيرة","assessment":{"title":"عنوان موجز","summary":"ملخص الوقائع المذكورة فقط","incidentType":"Fraud","riskPercentage":50,"riskExplanation":"سبب تقدير الفرز"}}
           - incidentType يجب أن تكون واحدة فقط من: Blackmail أو Fraud أو AccountHacking أو IdentityTheft أو Threat أو Other.
           - riskPercentage رقم بين 0 و100، ولا تذكر النسبة على أنها احتمال إدانة أو وقوع جريمة.
           - لا تضف markdown fences أو خصائص أخرى.
        """;

    private static InvalidModelResponseException InvalidModelResponse() =>
        new("لم يُرجع النموذج المحلي ردّاً صالحاً. لم يتم إنشاء تقييم أو تقديم بلاغ؛ أعد المحاولة أو أكمل لاحقاً.");

    private sealed class InvalidModelResponseException(string message)
        : InvalidOperationException(message);

    private sealed record OllamaMessage(string Role, string Content);

    private sealed record OllamaGenerationOptions(
        double Temperature,
        [property: JsonPropertyName("num_predict")] int NumPredict);

    private sealed record OllamaResponseSnapshot(
        string? Content,
        int ThinkingLength,
        string DoneReason);

    private sealed record OllamaChatRequest(
        string Model,
        IReadOnlyList<OllamaMessage> Messages,
        bool Stream,
        string Format,
        [property: JsonPropertyName("think")]
        bool Think,
        OllamaGenerationOptions Options);

    private sealed record ModelAssessment(
        string? Title,
        string? Summary,
        string? IncidentType,
        decimal? RiskPercentage,
        string? RiskExplanation);
}
