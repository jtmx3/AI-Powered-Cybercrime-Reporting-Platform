using ACCP.Application.Chat;
using System.Net.Http;
using Microsoft.Extensions.Logging;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Security decorator wrapping any ICaseIntakeAssistant implementation.
/// Enforces AI guardrails (prompt injection blocking, PII masking, isolated stateless context,
/// and output policy checks) before and after invoking the underlying AI model.
/// </summary>
public sealed class GuardedCaseIntakeAssistant : ICaseIntakeAssistant
{
    private readonly ICaseIntakeAssistant _inner;
    private readonly IIntakePromptGuard _guard;
    private readonly ILogger<GuardedCaseIntakeAssistant> _logger;

    public GuardedCaseIntakeAssistant(
        ICaseIntakeAssistant inner,
        IIntakePromptGuard guard,
        ILogger<GuardedCaseIntakeAssistant> logger)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _guard = guard ?? throw new ArgumentNullException(nameof(guard));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<IntakeAssistantReply> ReplyAsync(
        IReadOnlyList<IntakeChatMessage> conversation,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(conversation);

        // 1. Inspect every user message and build a fresh, PII-masked, isolated session snapshot.
        IReadOnlyList<IntakeChatMessage> isolatedConversation;
        try
        {
            isolatedConversation = _guard.PrepareIsolatedConversation(conversation);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(
                "AI Guardrail blocked intake input under policy {PolicyVersion}.",
                IntakeSystemPromptPolicy.PolicyVersion);
            throw new InvalidOperationException(ex.Message);
        }

        // The first intake turn is a deterministic, one-question triage so reporters
        // never wait for a cold local model just to begin describing an incident.
        IntakeAssistantReply reply;
        if (isolatedConversation.Count == 1 &&
            isolatedConversation[0].Role == IntakeChatRole.User)
        {
            reply = CreateFastIntakeReply(isolatedConversation);
        }
        else
        {
            try
            {
                // Later turns use the model when it answers within the strict timeout.
                reply = await _inner.ReplyAsync(isolatedConversation, cancellationToken);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "AI provider exceeded its response deadline; using fast intake fallback.");
                reply = CreateFastIntakeReply(isolatedConversation);
            }
            catch (InvalidOperationException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "AI provider returned no usable reply; using fast intake fallback. Failure category: {FailureCategory}.",
                    ex.GetType().Name);
                reply = CreateFastIntakeReply(isolatedConversation);
            }
            catch (HttpRequestException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "AI provider could not be reached; using fast intake fallback. Failure category: {FailureCategory}.",
                    ex.GetType().Name);
                reply = CreateFastIntakeReply(isolatedConversation);
            }
        }

        // 3. Inspect assistant output for prompt leakage or unauthorized legal advice.
        var outputCheck = _guard.InspectAssistantReply(reply);
        if (!outputCheck.IsAllowed)
        {
            _logger.LogWarning(
                "AI Guardrail blocked assistant output. Rule: {Rule}, Policy: {PolicyVersion}.",
                outputCheck.MatchedRule,
                IntakeSystemPromptPolicy.PolicyVersion);

            throw new InvalidOperationException(
                outputCheck.UserFacingMessage ?? "تم إيقاف رد المساعد لمخالفته سياسات الأمان.");
        }

        return reply;
    }

    private static IntakeAssistantReply CreateFastIntakeReply(
        IReadOnlyList<IntakeChatMessage> conversation)
    {
        var reporterTurns = conversation
            .Where(message => message.Role == IntakeChatRole.User)
            .ToArray();
        var context = string.Join('\n', reporterTurns.Select(message => message.Content));
        var turn = reporterTurns.Length;

        int ScenarioTurn(params string[] markers)
        {
            var firstScenarioMessage = Array.FindIndex(
                reporterTurns,
                message => ContainsAny(message.Content, markers));
            return firstScenarioMessage < 0
                ? reporterTurns.Length
                : reporterTurns.Length - firstScenarioMessage;
        }

        if (ContainsAny(context, "قتل", "سلاح", "رح يعتدي", "خطر مباشر", "يلاحقني"))
            return new IntakeAssistantReply(
                "أنا آسف إنك عم تمرّ بهالشي. إذا في خطر مباشر، تواصل فورًا مع الطوارئ المحلية أو شخص موثوق قريب منك. هل أنت بمكان آمن الآن؟");

        if (ContainsAny(context, "ابتزاز", "نشر صوري", "نشر صور", "تهديد بنشر", "صوري", "صور خاصة", "blackmail"))
        {
            var scenarioTurn = ScenarioTurn("ابتزاز", "نشر صوري", "نشر صور", "تهديد بنشر", "صوري", "صور خاصة", "blackmail");
            var question = scenarioTurn switch
            {
                <= 1 => "هل طلب منك مالًا أو شيئًا مقابل عدم النشر؟",
                2 => "على أي تطبيق أو موقع وصلك التهديد؟",
                3 => "هل ما زال التهديد قائمًا حتى الآن؟",
                _ => "هل الرسائل أو الحساب الذي استخدمه ما زال متاحًا للاطلاع؟"
            };
            return new IntakeAssistantReply(
                $"آسف إنك عم تمرّ بهالشي. لا ترسل صورًا أو كلمات مرور أو رموز تحقق إضافية. {question}");
        }

        if (ContainsAny(context, "احتيال", "نصب", "تحويل", "سرق مالي", "phishing", "scam"))
        {
            var scenarioTurn = ScenarioTurn("احتيال", "نصب", "تحويل", "سرق مالي", "phishing", "scam");
            var question = scenarioTurn switch
            {
                <= 1 => "هل حوّلت مالًا أو شاركت بيانات دفع، أم كانت محاولة فقط؟",
                2 => "على أي تطبيق أو وسيلة تواصل وصلك الطلب؟",
                3 => "متى حدث ذلك تقريبًا؟",
                _ => "هل ما زال الشخص قادرًا على الوصول إلى حسابك أو التواصل معك؟"
            };
            return new IntakeAssistantReply(
                $"فهمت عليك. لا ترسل كلمات مرور أو رموز تحقق أو بيانات بطاقة. {question}");
        }

        if (ContainsAny(context, "انتحال", "ينتحل", "هوية مزيفة", "حساب مزيف", "impersonat"))
        {
            var scenarioTurn = ScenarioTurn("انتحال", "ينتحل", "هوية مزيفة", "حساب مزيف", "impersonat");
            var question = scenarioTurn <= 1
                ? "على أي منصة أو خدمة انتحل الشخص هويته؟"
                : scenarioTurn == 2
                    ? "هل استُخدم الحساب المزيف للتواصل مع أشخاص أو طلب مال؟"
                    : "هل ما زال الحساب المزيف نشطًا؟";
            return new IntakeAssistantReply($"فهمت عليك. {question}");
        }

        if (ContainsAny(context, "اختراق", "تهكير", "دخل على حساب", "حسابي انسرق", "hacked"))
        {
            var scenarioTurn = ScenarioTurn("اختراق", "تهكير", "دخل على حساب", "حسابي انسرق", "hacked");
            var question = scenarioTurn switch
            {
                <= 1 => "أي نوع حساب تأثر؟",
                2 => "هل استعدت الوصول إليه؟",
                _ => "هل ظهر على الحساب نشاط أو رسائل ما بتعرفها؟"
            };
            return new IntakeAssistantReply($"فهمت. لن أطلب كلمة مرور أو رمز تحقق. {question}");
        }

        if (ContainsAny(context, "هدد", "تهديد", "threat"))
        {
            var scenarioTurn = ScenarioTurn("هدد", "تهديد", "threat");
            var question = scenarioTurn <= 1
                ? "هل أنت بمكان آمن الآن؟"
                : scenarioTurn == 2
                    ? "هل التهديد مستمر حتى الآن؟"
                    : "على أي وسيلة أو منصة وصلك التهديد؟";
            return new IntakeAssistantReply(
                $"آسف على اللي صار. إذا في خطر مباشر تواصل مع الطوارئ المحلية أو شخص موثوق. {question}");
        }

        if (ContainsAny(context, "شتم", "سب", "إهانة", "تحرش", "مضايقة", "تنمر", "harass"))
        {
            var scenarioTurn = ScenarioTurn("شتم", "سب", "إهانة", "تحرش", "مضايقة", "تنمر", "harass");
            var question = scenarioTurn <= 1
                ? "هل الإساءة مستمرة أو تضمنت تهديدًا؟"
                : scenarioTurn == 2
                    ? "على أي منصة حدث ذلك؟"
                    : "متى بدأ تقريبًا؟";
            return new IntakeAssistantReply($"آسف على اللي واجهته. {question}");
        }

        return new IntakeAssistantReply(turn <= 1
            ? "أهلًا بك. احكِ لي باختصار ماذا حدث وعلى أي تطبيق أو موقع؟"
            : "أنا معك. ما أهم تفصيل آخر تحب إضافته عن اللي صار؟");
    }

    private static bool ContainsAny(string value, params string[] phrases) =>
        phrases.Any(phrase => value.Contains(phrase, StringComparison.OrdinalIgnoreCase));
}
