using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using ACCP.Application.Chat;
using Microsoft.Extensions.Options;

namespace ACCP.Web.Services.Chat;

public sealed class OllamaAssistantOptions
{
    public bool Enabled { get; set; }
    public string Endpoint { get; set; } = "http://127.0.0.1:11434";
    public string Model { get; set; } = "accp-jais:latest";
    // Leave time for a cold local model load without allowing multi-minute hangs.
    public int TimeoutSeconds { get; set; } = 120;

    public Uri GetValidatedEndpoint()
    {
        if (!Uri.TryCreate(Endpoint, UriKind.Absolute, out var endpoint) ||
            endpoint.Scheme is not ("http" or "https") ||
            !endpoint.IsLoopback ||
            !string.IsNullOrEmpty(endpoint.UserInfo) ||
            endpoint.AbsolutePath != "/" ||
            !string.IsNullOrEmpty(endpoint.Query) ||
            !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new InvalidOperationException(
                "عنوان Ollama يجب أن يكون عنوانًا محليًا على نفس الجهاز.");
        }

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
}

/// <summary>
/// Local-only Ollama adapter for the cybercrime intake assistant.
/// The model proposes a reply and optional assessment; the guarded wrapper
/// validates input and output, while the application controls report consent.
/// </summary>
public sealed class OllamaCaseIntakeAssistant : ICaseIntakeAssistant
{
    private const int MaxResponseCharacters = 256 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };
    private static readonly JsonElement ResponseSchema = JsonDocument.Parse("""
        {
          "type": "object",
          "properties": {
            "message": { "type": "string", "maxLength": 500 },
            "assessment": {
              "anyOf": [
                { "type": "null" },
                {
                  "type": "object",
                  "properties": {
                    "title": { "type": "string", "maxLength": 200 },
                    "summary": { "type": "string", "maxLength": 1200 },
                    "incidentType": {
                      "type": "string",
                      "enum": ["Blackmail", "Fraud", "AccountHacking", "IdentityTheft", "Threat", "Other"]
                    },
                    "riskPercentage": { "type": "number", "minimum": 0, "maximum": 100 },
                    "riskExplanation": { "type": "string", "maxLength": 500 }
                  },
                  "required": ["title", "summary", "incidentType", "riskPercentage", "riskExplanation"],
                  "additionalProperties": false
                }
              ]
            }
          },
          "required": ["message", "assessment"],
          "additionalProperties": false
        }
        """).RootElement.Clone();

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
        var messages = new List<OllamaMessage>(conversation.Count + 1)
        {
            new("system", BuildSystemPrompt())
        };

        foreach (var turn in conversation)
        {
            messages.Add(new OllamaMessage(
                turn.Role == IntakeChatRole.User ? "user" : "assistant",
                turn.Content));
        }

        var request = new OllamaChatRequest(
            _options.Model,
            messages,
            Stream: false,
            Format: ResponseSchema,
            Think: false,
            Options: new OllamaGenerationOptions(Temperature: 0.2, NumPredict: 512));

        var result = await SendChatRequestAsync(endpoint, request, cancellationToken);
        if (string.IsNullOrWhiteSpace(result.Content) ||
            string.Equals(result.DoneReason, "length", StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogWarning(
                "Ollama returned empty or truncated final content. Retrying once with thinking disabled and a larger output budget. Model: {Model}. Thinking length: {ThinkingLength}. Done reason: {DoneReason}.",
                _options.Model,
                result.ThinkingLength,
                result.DoneReason);

            // Keep thinking disabled: when generation stops at the token limit,
            // removing this setting can spend the larger retry budget on reasoning
            // again instead of producing the final message.
            var fallbackRequest = request with
            {
                Think = false,
                Options = new OllamaGenerationOptions(
                    Temperature: 0.2,
                    NumPredict: 768)
            };
            result = await SendChatRequestAsync(
                endpoint,
                fallbackRequest,
                cancellationToken);
        }

        if (string.IsNullOrWhiteSpace(result.Content))
        {
            _logger.LogWarning(
                "Ollama returned no final content after the bounded retry. Model: {Model}. Thinking length: {ThinkingLength}. Done reason: {DoneReason}.",
                _options.Model,
                result.ThinkingLength,
                result.DoneReason);
            LogInvalidResponse(
                $"EmptyMessageContentAfterFallback_{result.DoneReason}");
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
        HttpResponseMessage response;
        try
        {
            response = await _httpClient.PostAsJsonAsync(
                new Uri(endpoint, "api/chat"),
                request,
                cancellationToken);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(
                "Local Ollama request timed out for model {Model}.",
                _options.Model);
            throw new InvalidOperationException(
                "تأخر رد النموذج المحلي. تأكد أن Ollama يعمل ثم أعد المحاولة.");
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(
                "Could not reach local Ollama for model {Model}. Error type: {ErrorType}.",
                _options.Model,
                ex.GetType().Name);
            throw new InvalidOperationException(
                "تعذر الاتصال بـOllama على هذا الجهاز. شغّل Ollama وتأكد أن النموذج متاح، ثم أعد المحاولة.");
        }

        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Ollama returned HTTP {StatusCode} for model {Model}.",
                    (int)response.StatusCode,
                    _options.Model);
                throw new InvalidOperationException(
                    "رفض Ollama الطلب. تأكد أن اسم النموذج accp-jais:latest موجود في Ollama.");
            }

            var responseText = await response.Content.ReadAsStringAsync(cancellationToken);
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

    private IntakeAssistantReply ParseAssistantReply(string content)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content);
        }
        catch (JsonException)
        {
            LogInvalidResponse("ModelContentWasNotExpectedJson");
            var plainText = content.Trim();
            if (plainText.Length is > 0 and <= 6_000 && !LooksLikeJson(plainText))
                return new IntakeAssistantReply(plainText, null);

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

    private static bool LooksLikeJson(string value) =>
        value.StartsWith('{') || value.StartsWith('[') ||
        value.StartsWith('"') || value is "null" or "true" or "false";

    private void LogInvalidResponse(string failureCode) =>
        _logger.LogWarning(
            "Ollama reply rejected. Failure code: {FailureCode}. Model: {Model}. No reply text was logged.",
            failureCode,
            _options.Model);

    private static string BuildSystemPrompt() =>
        IntakeSystemPromptPolicy.SystemPrompt + """


        4. أسلوب جمع المعلومات:
           - تحدث بالعربية الواضحة القريبة من لهجة المستخدم، وكن هادئاً ومختصراً وغير حُكمي. اجعل الرسالة جملة أو جملتين قصيرتين (حد أقصى 500 حرف).
           - اسأل سؤالاً واحداً فقط في كل رد، ولا تكرر سؤالاً أجاب عنه المستخدم أو قال إنه لا يعرفه.
           - اختر أسئلة المتابعة وفق نوع الواقعة: الاحتيال المالي (طريقة التواصل والتحويل ووقوع الخسارة)، اختراق الحساب (الحساب المتأثر واستمرار الوصول غير المصرح)، انتحال الشخصية (الحساب أو الهوية المنتحلة والمنصة والاستخدام)، الابتزاز (وجود تهديد أو طلب مستمر)، التهديد (طبيعته واستمراره). إذا لم يتضح النوع، اسأل المستخدم سؤالاً قصيراً لتحديده.
           - لا تطلب كلمات مرور أو رموز تحقق أو بيانات دفع سرية، ولا تطلب وصفاً جنسياً تفصيلياً أو صوراً حميمية. إذا ذكر المستخدم احتمال أن شخصاً قاصراً متورط، لا تطلب منه إرسال أو إعادة نشر أي محتوى حميم.
           - إذا كان هناك خطر عاجل، أعطِ توجيهاً عاماً للتواصل مع جهة الطوارئ المحلية أو الجهة المعنية، ولا تؤخره بأسئلة إضافية.
           - لا تخترع وقائع أو تفاصيل ناقصة. اقبل أن المستخدم لا يعرف إجابة سؤال، ولا تجعل التفاصيل الاختيارية شرطاً للتوثيق.
           - أنشئ التقييم فقط عندما تتوفر معلومات كافية لوصف الواقعة مبدئياً. قبل ذلك اجعل assessment بقيمة null واطرح سؤال المتابعة التالي. التقييم تقدير فرز غير معاير وليس احتمالاً مؤكداً أو حكماً قانونياً.
           - لا تقل إن البلاغ قُدّم أو إن الأدلة شُوركت؛ التطبيق وحده ينفذ ذلك بعد موافقة صريحة مستقلة من المستخدم.

        5. تنسيق الإخراج الإلزامي:
           - أعد كائن JSON واحداً فقط، دون Markdown أو نص خارجه، بهذه البنية:
             {"message":"نص الرد للمستخدم","assessment":null}
           - عند اكتمال المعلومات، يمكن أن يكون assessment كائناً بهذه الحقول فقط. اجعل الملخص موجزاً (1200 حرف كحد أقصى) والتفسير موجزاً (500 حرف كحد أقصى):
             {"message":"رسالة قصيرة","assessment":{"title":"عنوان موجز","summary":"ملخص الوقائع المذكورة فقط","incidentType":"Fraud","riskPercentage":50,"riskExplanation":"سبب تقدير الفرز"}}
           - incidentType يجب أن تكون واحدة فقط من: Blackmail أو Fraud أو AccountHacking أو IdentityTheft أو Threat أو Other.
           - riskPercentage رقم بين 0 و100، ولا تذكر النسبة على أنها احتمال إدانة أو وقوع جريمة.
           - لا تضف markdown fences أو خصائص أخرى.
        """;

    private static InvalidOperationException InvalidModelResponse() =>
        new("لم يُرجع النموذج المحلي ردّاً صالحاً. لم يتم إنشاء تقييم أو تقديم بلاغ؛ أعد المحاولة أو أكمل لاحقاً.");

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
        JsonElement Format,
        [property: JsonPropertyName("think")]
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        bool? Think,
        OllamaGenerationOptions Options);

    private sealed record ModelAssessment(
        string? Title,
        string? Summary,
        string? IncidentType,
        decimal? RiskPercentage,
        string? RiskExplanation);
}
