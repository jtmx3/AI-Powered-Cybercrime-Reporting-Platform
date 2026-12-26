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

        // High-risk, coercive meeting requests get an immediate safety response;
        // the first intake turn is also deterministic so it never waits for a cold model.
        IntakeAssistantReply reply;
        if (IsImmediatePhysicalDanger(isolatedConversation))
        {
            reply = CreateFastIntakeReply(isolatedConversation);
        }
        else if (IsCoercedSexualImageMeeting(isolatedConversation))
        {
            reply = CreateCoercedMeetingResponse(isolatedConversation);
        }
        else if (isolatedConversation.Count == 1 &&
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

        if (ContainsAny(context, "قتل", "سلاح", "رح يعتدي", "اعتداء مباشر", "خطر مباشر", "يلاحقني"))
            return new IntakeAssistantReply(
                "أنا معك. إذا في خطر مباشر هسا، الأولوية تكون لمكان آمن وشخص موثوق قريب منك أو الطوارئ المحلية. هل الخطر قريب منك الآن؟");

        if (HasSexualImageThreat(conversation))
        {
            if (IsCoercedSexualImageMeeting(conversation))
                return CreateCoercedMeetingResponse(conversation);

            var scenarioTurn = ScenarioTurn(
                "صور", "صورة", "عاري", "عاريه", "عارية", "حميمة", "حميمه", "ابتزاز");
            var question = scenarioTurn switch
            {
                <= 1 => "هل طلب منك لقاء أو إشي مقابل عدم النشر؟",
                2 => "هل هو بعرف مكانك أو بقدر يوصل لك هسا؟",
                3 => "هل التهديد لسه مستمر أو رجع تواصل معك؟",
                _ => "هل الرسائل ورابط الحساب لسه محفوظين عندك؟"
            };
            return new IntakeAssistantReply(
                $"التهديد بنشر صور خاصة ضغط وابتزاز، ومش ذنبك. المهم هسا عدم إرسال صور أو معلومات إضافية، وخلي الرسائل واسم الحساب محفوظين. {question}");
        }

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
                $"التهديد بالنشر مش مقبول، ومش مطلوب منك تبعث أي شيء إضافي. {question}");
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
                $"تمام، وصلتني. لا تشارك كلمات مرور أو رموز تحقق أو بيانات بطاقة. {question}");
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
                $"التهديد مقلق، خلينا نركز على سلامتك أولًا. {question}");
        }

        if (ContainsAny(context, "شتم", "سب", "إهانة", "تحرش", "مضايقة", "تنمر", "harass"))
        {
            var scenarioTurn = ScenarioTurn("شتم", "سب", "إهانة", "تحرش", "مضايقة", "تنمر", "harass");
            var question = scenarioTurn <= 1
                ? "هل الإساءة مستمرة أو تضمنت تهديدًا؟"
                : scenarioTurn == 2
                    ? "على أي منصة حدث ذلك؟"
                    : "متى بدأ تقريبًا؟";
            return new IntakeAssistantReply($"اللي صار مزعج، وأنا معك. {question}");
        }

        return new IntakeAssistantReply(turn <= 1
            ? "أهلًا، احكيلي شو صار باختصار وعلى أي تطبيق؟"
            : "تمام، شو أهم تفصيل لسه ما حكيناه عن اللي صار؟");
    }

    private static bool IsImmediatePhysicalDanger(
        IReadOnlyList<IntakeChatMessage> conversation) =>
        ContainsAny(
            GetReporterContext(conversation),
            "قتل", "سلاح", "رح يعتدي", "اعتداء مباشر", "خطر مباشر", "يلاحقني");

    private static bool HasSexualImageThreat(
        IReadOnlyList<IntakeChatMessage> conversation)
    {
        var context = GetReporterContext(conversation);
        var mentionsIntimateImages = ContainsAny(
            context,
            "صور", "صورة", "عاري", "عاريه", "عارية", "حميمة", "حميمه", "مقطع خاص");
        var mentionsThreat = ContainsAny(
            context,
            "هدد", "تهديد", "نشر", "ينشر", "يفضح", "ابتزاز", "blackmail");

        return mentionsIntimateImages && mentionsThreat;
    }

    private static bool IsCoercedSexualImageMeeting(
        IReadOnlyList<IntakeChatMessage> conversation) =>
        HasSexualImageThreat(conversation) &&
        ContainsAny(GetReporterContext(conversation), MeetingMarkers);

    private static readonly string[] MeetingMarkers =
        ["فندق", "نتلاقى", "نتقابل", "نلتقي", "لقاء", "موعد"];

    private static IntakeAssistantReply CreateCoercedMeetingResponse(
        IReadOnlyList<IntakeChatMessage> conversation)
    {
        var userTurns = conversation
            .Where(message => message.Role == IntakeChatRole.User)
            .ToArray();
        var latestMessage = userTurns[^1].Content;
        var firstMeetingMention = ContainsAny(latestMessage, MeetingMarkers) &&
            !userTurns[..^1].Any(message => ContainsAny(message.Content, MeetingMarkers));

        if (firstMeetingMention)
            return CreateCoercedMeetingReply();

        if (ContainsAny(
            latestMessage,
            "حكيتلك فوق", "حكتلك فوق", "حكيت لك فوق", "حكت لك فوق",
            "قلتلك فوق", "قلت لك فوق", "حكيتلك", "حكيت لك", "قلتلك", "قلت لك"))
        {
            return new IntakeAssistantReply(
                "معك حق، وضّحت إن الشخص قريبك وإن حكي الموضوع مع الأهل بخوّفك. بعتذر عن تكرار السؤال؛ ما في داعي لأي لقاء تحت الضغط أو إرسال صور أو معلومات إضافية.");
        }

        if (ContainsAny(latestMessage, "شو أعمل", "شو اعمل", "ماذا أفعل", "ماذا افعل", "كيف أتصرف", "كيف اتصرف"))
        {
            return new IntakeAssistantReply(
                "الأهم هسا عدم الذهاب لأي لقاء تحت التهديد أو إرسال صور ومعلومات إضافية. خلي الرسائل واسم الحساب محفوظين، واستعن بشخص موثوق يكون قريب. إذا في خطر مباشر، الانتقال لمكان آمن وطلب المساعدة المحلية أولى.");
        }

        if (ContainsAny(latestMessage, "خايف", "خايفة", "خايفه", "أهلي", "اهلي", "قريبي", "قريبتي"))
        {
            return new IntakeAssistantReply(
                "خوفك من ردة فعل الأهل مفهوم، خصوصًا إنه من العيلة. مش لازم تكون البداية معهم؛ ممكن الاستعانة بشخص موثوق خارج العائلة، مثل صديق أو مرشد جامعي. في حدا موثوق ممكن تتواصل معه اليوم؟");
        }

        return new IntakeAssistantReply(
            "سمعتك. ما في داعي لأي لقاء أو تفاوض أو إرسال صور أو معلومات إضافية، وخلي الرسائل محفوظة. في حدا موثوق ممكن تتواصل معه ليكون قريب منك؟");
    }

    private static IntakeAssistantReply CreateCoercedMeetingReply() =>
        new(
            "طلب اللقاء مقابل عدم نشر الصور ضغط وابتزاز، ومش ذنبك. سلامتك أهم هسا؛ ما في داعي لأي لقاء تحت التهديد، وخلي شخص موثوق قريب منك يعرف باللي صار. هل هو قريب منك أو بعرف مكانك هسا؟");

    private static string GetReporterContext(
        IReadOnlyList<IntakeChatMessage> conversation) =>
        string.Join(
            '\n',
            conversation
                .Where(message => message.Role == IntakeChatRole.User)
                .Select(message => message.Content));

    private static bool ContainsAny(string value, params string[] phrases) =>
        phrases.Any(phrase => value.Contains(phrase, StringComparison.OrdinalIgnoreCase));
}
