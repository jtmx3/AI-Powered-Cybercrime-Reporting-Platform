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

        // High-risk image-threat turns are always deterministic. The first turn of a
        // new conversation and bare greetings are fast; reports after a stored welcome
        // still pass through the guarded model and its input sanitization.
        IntakeAssistantReply reply;
        if (IsImmediatePhysicalDanger(isolatedConversation))
        {
            reply = CreateFastIntakeReply(isolatedConversation);
        }
        else if (IsCoercedSexualImageMeeting(isolatedConversation))
        {
            reply = CreateCoercedMeetingResponse(isolatedConversation);
        }
        else if (HasSexualImageThreat(isolatedConversation))
        {
            // Keep high-risk image-threat turns deterministic; a generic model
            // question must not override the safety playbook.
            reply = CreateFastIntakeReply(isolatedConversation);
        }
        else if (isolatedConversation.Count == 1 ||
            (isolatedConversation.Count(message => message.Role == IntakeChatRole.User) == 1 &&
             IsSimpleGreeting(isolatedConversation.Last(message => message.Role == IntakeChatRole.User).Content)))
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
            var hasAnsweredSafety = ContainsAny(
                context,
                "أنا بالبيت", "انا بالبيت", "أنا بالمنزل", "انا بالمنزل",
                "نعم بالبيت", "نعم بالمنزل", "أنا بمكان آمن", "انا بمكان آمن",
                "أنا بأمان", "انا بأمان", "بأمان هسا");
            var question = scenarioTurn switch
            {
                <= 1 when !hasAnsweredSafety => "هل أنت بمكان آمن هسا؟",
                <= 2 => "هل طلب منك لقاء أو إشي مقابل عدم النشر؟",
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

    private static bool IsSimpleGreeting(string message)
    {
        const string untrustedOpen = "<untrusted_reporter_input>";
        const string untrustedClose = "</untrusted_reporter_input>";
        var contentStart = message.IndexOf(untrustedOpen, StringComparison.Ordinal);
        var contentEnd = message.IndexOf(untrustedClose, StringComparison.Ordinal);
        if (contentStart >= 0 && contentEnd > contentStart)
            message = message[(contentStart + untrustedOpen.Length)..contentEnd];

        var normalized = message.Trim().Trim('!', '؟', '?', '.', '،', ',').Trim();
        return new[] { "مرحبا", "مرحباً", "أهلا", "أهلًا", "اهلا", "هلا", "هاي", "سلام", "السلام عليكم" }
            .Any(greeting => string.Equals(normalized, greeting, StringComparison.OrdinalIgnoreCase));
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

    private static readonly string[] MinorMarkers =
        ["قاصر", "قاصرة", "قاصرًا", "قاصره", "تحت 18", "أقل من 18", "underage", "minor"];

    private static readonly string[] NoSupportMarkers =
    [
        "ما بوثق بحد", "ما بثق بحد", "ما بوثق بحدا", "ما بثق بحدا",
        "ما بوثق بأي حدا", "ما بثق بأي حدا", "ما راح احكي لاي حد",
        "ما راح احكي لحد", "ما رح احكي لحدا", "ما راح احكي لحدا",
        "ما بدي احكي لحدا", "ما بدي احكي لحد", "مش راح احكي لحدا",
        "مش رح احكي لحدا", "ما راح أحكي لأي حد"
    ];

    private static readonly string[] AlreadyAnsweredMarkers =
    [
        "حكتلك فوق", "حكيتلك فوق", "حكت لك فوق", "حكيت لك فوق",
        "قلتلك فوق", "قلت لك فوق", "حكتلك", "حكيتلك", "حكت لك",
        "حكيت لك", "قلتلك", "قلت لك", "جاوبتك", "جاوبت فوق"
    ];

    private static IntakeAssistantReply CreateCoercedMeetingResponse(
        IReadOnlyList<IntakeChatMessage> conversation)
    {
        var userTurns = conversation
            .Where(message => message.Role == IntakeChatRole.User)
            .ToArray();
        if (userTurns.Length == 0)
            return new IntakeAssistantReply("سمعتك. ما في داعي لأي لقاء تحت التهديد أو إرسال صور أو معلومات إضافية.");

        var latestMessage = userTurns[^1].Content;
        var context = string.Join('\n', userTurns.Select(message => message.Content));
        var isMinor = ContainsAny(context, MinorMarkers);
        var refusesSupport = ContainsAny(latestMessage, NoSupportMarkers);
        var firstMeetingMention = ContainsAny(latestMessage, MeetingMarkers) &&
            !userTurns[..^1].Any(message => ContainsAny(message.Content, MeetingMarkers));
        var asksForSteps = ContainsAny(
            latestMessage, "شو أعمل", "شو اعمل", "ماذا أفعل", "ماذا افعل", "كيف أتصرف", "كيف اتصرف");
        var mentionsCurrentThreat = ContainsAny(
            latestMessage, "هدد", "تهديد", "بهددني", "ينشر", "نشر", "يفضح");

        if (ContainsAny(latestMessage, AlreadyAnsweredMarkers))
        {
            return new IntakeAssistantReply(
                "معك حق، وصلتني إجابتك. بعتذر عن تكرار السؤال؛ ما رح أعيد التفاصيل أو أضغط عليك. ما في داعي لأي لقاء تحت التهديد أو إرسال صور أو معلومات إضافية.");
        }

        if (isMinor && refusesSupport)
        {
            return new IntakeAssistantReply(
                "وصلتني إنك قاصر وإن الحكي لحدا بخوّفك، وما رح أضغط عليك. لا تروح لأي لقاء تحت التهديد، ولا ترسل أو تعيد نشر أي صورة حميمية أو تبعثها هون؛ احتفظ برسائل التهديد. إذا صار خطر مباشر، انتقل لمكان آمن واطلب مساعدة الطوارئ المحلية. لما تكون جاهز، ممكن تحكي مع مرشد/ة مدرسة أو بالغ آمن خارج دائرة الشخص.");
        }

        if (isMinor && asksForSteps)
        {
            return new IntakeAssistantReply(
                "بما إنك قاصر، الأهم هسا ما تروح لأي لقاء تحت التهديد، ولا ترسل أو تعيد نشر صور حميمية أو تبعثها هون. احتفظ برسائل التهديد. إذا صار خطر مباشر، انتقل لمكان آمن واطلب الطوارئ المحلية؛ وإذا الأهل مش خيار مريح، ممكن لاحقًا مرشد/ة مدرسة أو بالغ آمن خارج دائرة الشخص.");
        }

        if (isMinor && firstMeetingMention)
            return new IntakeAssistantReply(
                "بما إنك قاصر، طلب اللقاء مقابل عدم نشر الصور ضغط وابتزاز ومش ذنبك. لا تروح للقاء تحت التهديد ولا ترسل أو تعيد نشر أي صورة حميمية أو تبعثها هون. احتفظ برسائل التهديد؛ وإذا صار خطر مباشر اطلب الطوارئ المحلية.");

        if (isMinor && mentionsCurrentThreat)
            return new IntakeAssistantReply(
                "سمعتك؛ التهديد لسه قائم ومش ذنبك. ما في داعي لأي لقاء أو إرسال صور أو معلومات إضافية، ولا تبعث صور حميمية هون. احتفظ برسائل التهديد؛ وما رح أطلب منك تعيد القصة.");

        if (isMinor)
            return new IntakeAssistantReply(
                "وصلتني إنك قاصر، وما رح أضغط عليك تحكي لحدا. لا تروح لأي لقاء تحت التهديد ولا ترسل صورًا إضافية؛ احتفظ برسائل التهديد. إذا صار خطر مباشر، اطلب مساعدة الطوارئ المحلية.");

        if (firstMeetingMention)
            return CreateCoercedMeetingReply();

        if (refusesSupport)
            return new IntakeAssistantReply(
                "وصلتني، وما رح أضغط عليك تحكي لحدا هسا. لا تروح للقاء تحت التهديد ولا ترسل صور أو معلومات إضافية؛ خلي رسائل التهديد محفوظة. بنمشي خطوة خطوة بدون ما تعيد القصة.");

        if (asksForSteps)
            return new IntakeAssistantReply(
                "الأهم هسا عدم الذهاب لأي لقاء تحت التهديد أو إرسال صور ومعلومات إضافية. خلي الرسائل واسم الحساب محفوظين، واستعن بشخص موثوق إذا كان هذا آمنًا إلك. إذا في خطر مباشر، اطلب مساعدة الطوارئ المحلية.");

        if (mentionsCurrentThreat)
            return new IntakeAssistantReply(
                "سمعتك؛ التهديد مستمر ومش ذنبك. ما في داعي لأي لقاء أو تفاوض أو إرسال صور أو معلومات إضافية، وخلي رسائل التهديد محفوظة. ما رح أعيد عليك السؤال اللي جاوبت عنه.");

        if (ContainsAny(latestMessage, "ما بثق", "ما بوثق", "بخاف", "خايف", "خايفة", "خايفه", "أهلي", "اهلي", "قريبي", "قريبتي"))
        {
            if (ContainsAny(context, NoSupportMarkers))
                return new IntakeAssistantReply(
                    "فاهم خوفك، وما رح أكرر اقتراح تحكي مع شخص بعد ما وضحت إنك مش مرتاح. ما في داعي لأي لقاء أو إرسال صور أو معلومات إضافية؛ احتفظ برسائل التهديد.");

            return new IntakeAssistantReply(
                "خوفك من ردة فعل الأهل مفهوم، خصوصًا إنه من العيلة. مش لازم تكون البداية معهم؛ ممكن الاستعانة بشخص موثوق خارج العائلة، مثل مرشد/ة مدرسة أو شخص داعم. في حدا آمن ممكن تتواصل معه اليوم؟");
        }

        return new IntakeAssistantReply(
            "سمعتك. ما في داعي لأي لقاء أو تفاوض أو إرسال صور أو معلومات إضافية، وخلي رسائل التهديد محفوظة. إذا بدك، بنرتب الخطوة الجاية بدون ما أعيد الأسئلة اللي جاوبت عنها.");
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
