using System.Net.Http;
using ACCP.Application.Chat;
using Microsoft.Extensions.Logging;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Security decorator wrapping any ICaseIntakeAssistant implementation.
/// Enforces AI guardrails (prompt injection blocking, PII masking, isolated stateless context,
/// per-conversation state extraction, and output policy checks) before and after invoking
/// the underlying AI model.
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

        // 2. Extract stateless per-conversation memory from the full persisted history
        //    so critical early facts survive beyond the bounded recent-message window.
        var state = IntakeConversationState.Extract(conversation);

        IntakeAssistantReply reply;
        if (state.IsImmediatePhysicalDanger)
        {
            reply = CreateImmediateDangerReply(state);
        }
        else if (state.LatestTurnIsAmbiguousConsent)
        {
            // Never interpret an ambiguous "موافق" / "مواتفق" as formal report submission consent.
            reply = CreateAmbiguousConsentClarificationReply(state);
        }
        else if (state.LatestTurnDeclinesMoreDetails)
        {
            // Stop intake questions immediately after "مافي" / "ما في أي إضافة".
            reply = CreateWrapUpReply(state);
        }
        else if (state.HasSexualImageThreat && state.MentionsMeetingDemand)
        {
            reply = CreateCoercedMeetingResponse(state);
        }
        else if (state.HasSexualImageThreat ||
            (state.IsMinor && (state.HasIntimateImageMention || state.HasThreatMention || state.IsGeneralBlackmailContext)))
        {
            // Keep high-risk intimate-image and minor-extortion turns deterministic and state-aware
            // regardless of whether the perpetrator demanded money or a meeting.
            reply = CreateImageOrMinorExtortionReply(state);
        }
        else if (isolatedConversation.Count == 1 ||
            (state.UserTurnCount == 1 && IsSimpleGreeting(state.LatestUserMessageRaw)))
        {
            reply = CreateStateAwareFallbackReply(state);
        }
        else
        {
            var modelConversation = BuildBoundedModelConversation(conversation, isolatedConversation);

            try
            {
                // Later non-critical turns use the model when it answers within the strict timeout.
                reply = await _inner.ReplyAsync(modelConversation, cancellationToken);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "AI provider exceeded its response deadline; using state-aware intake fallback.");
                reply = CreateStateAwareFallbackReply(state);
            }
            catch (InvalidOperationException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "AI provider returned no usable reply; using state-aware intake fallback. Failure category: {FailureCategory}.",
                    ex.GetType().Name);
                reply = CreateStateAwareFallbackReply(state);
            }
            catch (HttpRequestException ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(
                    "AI provider could not be reached; using state-aware intake fallback. Failure category: {FailureCategory}.",
                    ex.GetType().Name);
                reply = CreateStateAwareFallbackReply(state);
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

    private static IReadOnlyList<IntakeChatMessage> BuildBoundedModelConversation(
        IReadOnlyList<IntakeChatMessage> fullConversation,
        IReadOnlyList<IntakeChatMessage> isolatedRecent)
    {
        var trimmedCount = fullConversation.Count - isolatedRecent.Count;
        if (trimmedCount <= 0)
            return isolatedRecent;

        var trimmedPrefix = fullConversation.Take(trimmedCount).ToArray();
        var trimmedState = IntakeConversationState.Extract(trimmedPrefix);
        var summary = trimmedState.BuildCumulativeSummary();
        if (string.IsNullOrWhiteSpace(summary))
            return isolatedRecent;

        var combined = new List<IntakeChatMessage>(isolatedRecent.Count + 1)
        {
            new(IntakeChatRole.Assistant, summary)
        };
        combined.AddRange(isolatedRecent);
        return combined;
    }

    private static IntakeAssistantReply CreateAmbiguousConsentClarificationReply(IntakeConversationState state)
    {
        if (state.LatestTurnConsentHasTypoOrPushback)
        {
            var rawWord = string.IsNullOrWhiteSpace(state.LatestConsentWordRaw)
                ? "موافق"
                : state.LatestConsentWordRaw;
            return AvoidExactDuplicate(
                state,
                $"وصلتني رسالتك («{rawWord}»)، بس مش واضح عندي بالضبط على شو موافق — هل تقصد الموافقة على النصائح، ولا بدك تبدأ خطوات تقديم بلاغ رسمي؟ وضّحلي باختصار عشان ما أخمن، وما رح يُقدَّم أي بلاغ بدون تأكيدك الصريح.");
        }

        return AvoidExactDuplicate(
            state,
            "للتوضيح بس: هل تقصد إنك موافق على الإرشادات، ولا بدك ترتب تقديم بلاغ رسمي؟ ما رح يتم تقديم أي بلاغ أو إجراء رسمي إلا بعد عرض واضح وتأكيد صريح منك.");
    }

    private static IntakeAssistantReply CreateWrapUpReply(IntakeConversationState state)
    {
        if (state.HasDeclinedMoreDetailsEarlier)
        {
            return AvoidExactDuplicate(
                state,
                "ممتاز، وصلني إنه ما في إضافات ثانية. إذا صار أي تطور جديد لاحقًا بتقدر ترجع تكتبلي هون بأي وقت.");
        }

        var platformPart = state.Platforms.Count > 0
            ? $"محادثات {string.Join(" و", state.Platforms)}"
            : "رسائل التهديد";
        var moneyPart = state.MentionsFinancialDemand ? " ولا تدفع أي مبلغ" : string.Empty;

        return AvoidExactDuplicate(
            state,
            $"تمام، اكتفيت بالتفاصيل اللي ذكرتها وما رح أسألك أسئلة إضافية. خلي {platformPart} محفوظة عندك{moneyPart}، وأنا موجود هون إذا استجد أي إشي.");
    }

    private static IntakeAssistantReply CreateImmediateDangerReply(IntakeConversationState state)
    {
        if (state.LatestTurnIsAlreadyAnswered)
        {
            return AvoidExactDuplicate(
                state,
                "وصلتني إجابتك. إذا ما زال الخطر مباشرًا حولك هسا، الأولوية الفورية هي الابتعاد لمكان آمن والتواصل مع الطوارئ المحلية أو شخص موثوق قريب منك.");
        }

        if (state.IsInSafePlace == true && state.LatestConfirmedSafety)
        {
            return AvoidExactDuplicate(
                state,
                "منيح إنك وصلت لمكان آمن هسا. لا تطلع لمواجهة الشخص ولا ترد عليه، وإذا رجع أي خطر مباشر تواصل مع الطوارئ المحلية فورًا. هل ما زال الشخص يتواصل معك؟");
        }

        return AvoidExactDuplicate(
            state,
            "أنا معك. إذا في خطر مباشر هسا، الأولوية تكون لمكان آمن وشخص موثوق قريب منك أو الطوارئ المحلية. هل الخطر قريب منك الآن؟");
    }

    private static IntakeAssistantReply CreateImageOrMinorExtortionReply(IntakeConversationState state)
    {
        // 1. Screenshot / image attachment in the latest turn — handle honestly.
        if (state.LatestTurnHasAttachment)
        {
            return AvoidExactDuplicate(state, BuildAttachmentReply(state));
        }

        // 2. Simple acknowledgment ("حاضر", "تمام", "ماشي") — respond concisely without repeating intake questions.
        if (state.LatestTurnIsSimpleAcknowledgment)
        {
            return AvoidExactDuplicate(
                state,
                "تمام. التفاصيل اللي ذكرتها واضحة ضمن هذه المحادثة، وما رح ينرفع أي بلاغ رسمي إلا بعد عرض واضح وموافقة صريحة منك. إذا في إشي تاني حاب تضيفه احكيلي.");
        }

        // 3. Reporter pushes back ("حكتلك نعم") — acknowledge clearly and recap remembered facts.
        if (state.LatestTurnIsAlreadyAnswered)
        {
            var recap = BuildCompactContextRecap(state);
            var message = string.IsNullOrEmpty(recap)
                ? "وصلتني إجابتك تمامًا وما رح أعيد السؤال. ما في داعي تدفع أو تتفاوض معه، وإذا عندك تفصيل جديد أو لقطة شاشة لرسائل التهديد فقط (مش الصور الخاصة) ابعتها هون، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة."
                : $"وصلتني إجابتك تمامًا وما رح أعيد السؤال. التفاصيل واضحة عندي: {recap}. ما في داعي تدفع أو تتفاوض معه، وإذا عندك تفصيل إضافي أو لقطة شاشة لرسائل التهديد فقط (مش الصور الخاصة) ابعتها هون، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة.";
            return AvoidExactDuplicate(state, message);
        }

        // 4. Explicit refusal to tell parents / anyone — respect boundary without repeating pressure.
        if (state.LatestRefusesSupport)
        {
            var agePart = state.IsMinor ? "إنك قاصر وإن الحكي لحدا بخوّفك" : "إنك مش مرتاح تحكي لحدا هسا";
            var demandAdvice = state.MentionsFinancialDemand
                ? "لا تدفع أي مبلغ ولا تفاوضه، ولا ترسل أي صور خاصة أو معلومات إضافية؛ واحتفظ برسائل التهديد."
                : "لا ترسل أو تعيد نشر أي صور خاصة أو معلومات إضافية، واحتفظ برسائل التهديد.";
            return AvoidExactDuplicate(
                state,
                $"فاهم {agePart}، وما رح أضغط عليك أبدًا. {demandAdvice} بنمشي خطوة خطوة على راحتك، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة.");
        }

        // 5. Family fear expressed.
        if (state.LatestExpressesFamilyFear)
        {
            if (state.RefusesSupport)
            {
                return AvoidExactDuplicate(
                    state,
                    "فاهم خوفك، وما رح أكرر اقتراح تحكي مع حدا بعد ما وضحت إنك مش مرتاح. لا تدفع أي مبلغ ولا ترسل صورًا إضافية، وخلي رسائل التهديد محفوظة عندك.");
            }

            return AvoidExactDuplicate(
                state,
                "خوفك من ردة فعل الأهل مفهوم، وما في أي ضغط تحكي معهم هسا. إذا حبيت لاحقًا، ممكن يكون في خيار آمن واختياري مثل مرشد/ة مدرسة أو شخص بالغ موثوق. أهم إشي هسا ما تدفع ولا ترسل صور إضافية، وخلي رسائل التهديد محفوظة.");
        }

        // 6. Reporter asks what to do next.
        if (state.LatestAsksForSteps)
        {
            var amountPart = !string.IsNullOrEmpty(state.DemandedAmount)
                ? $"لا تدفع الـ {state.DemandedAmount} ولا أي مبلغ"
                : "لا تدفع أي مبلغ ولا تتفاوض معه";
            return AvoidExactDuplicate(
                state,
                $"الأهم هسا: {amountPart}، ولا ترسل أو تعيد إرسال أي صور خاصة، ولا تواجه الشخص أو تحذف المحادثات. احتفظ برسائل التهديد وبيانات الحساب/الرقم، ولما تكون جاهز بنرتب توثيق الوقائع بموافقتك الصريحة.");
        }

        // 7. Photos revealed for the first time later in an ongoing conversation where core details are already gathered.
        if (state.FirstImageMentionInLatestTurn &&
            state.UserTurnCount > 1 &&
            (state.Platforms.Count > 0 || state.HasSavedMessagesOrEvidence == true || state.HasPaidMoney.HasValue))
        {
            var platformPart = state.Platforms.Count > 0
                ? $" على {string.Join(" و", state.Platforms)}"
                : string.Empty;
            var paymentPart = state.MentionsFinancialDemand ? "ما تدفع أي مبلغ، و" : string.Empty;
            return AvoidExactDuplicate(
                state,
                $"وصلتني المعلومة الجديدة إن التهديد متعلق بنشر صورك، وهذا ابتزاز ومش ذنبك. الأهم هسا {paymentPart}ما تبعث أي صور خاصة لا إله ولا هون، وخلي رسائل التهديد{platformPart} محفوظة عندك.");
        }

        // 8. Opening turn (or safety never asked yet and not yet answered).
        if (state.UserTurnCount == 1 || (!state.AskedSafety && state.IsInSafePlace is null))
        {
            if (state.IsMinor || state.ReporterAge.HasValue || !string.IsNullOrEmpty(state.DemandedAmount))
            {
                var intro = BuildOpeningFactAcknowledgment(state);
                var safetyQuestion = state.IsInSafePlace is null ? " هل أنت بمكان آمن هسا؟" : string.Empty;
                var paymentAdvice = state.MentionsFinancialDemand
                    ? "لا تدفع أي مبلغ ولا تبعت صور أو معلومات إضافية، وخلي رسائل التهديد محفوظة عندك."
                    : "لا تبعت صور خاصة أو معلومات إضافية، وخلي رسائل التهديد واسم الحساب محفوظين عندك.";
                return AvoidExactDuplicate(
                    state,
                    $"{intro} هذا ابتزاز ومش ذنبك أبدًا. {paymentAdvice}{safetyQuestion}");
            }

            return AvoidExactDuplicate(
                state,
                "التهديد بنشر صور خاصة ضغط وابتزاز، ومش ذنبك. المهم هسا عدم إرسال صور أو معلومات إضافية، وخلي الرسائل واسم الحساب محفوظين. هل أنت بمكان آمن هسا؟");
        }

        // 9. Subsequent state-driven turns: acknowledge the latest new detail + ask at most ONE missing question.
        var ack = BuildLatestTurnAcknowledgment(state);
        var nextQuestion = PickNextMissingQuestion(state);

        var combined = string.IsNullOrEmpty(nextQuestion)
            ? ack
            : $"{ack} {nextQuestion}";

        return AvoidExactDuplicate(state, combined);
    }

    private static string BuildAttachmentReply(IntakeConversationState state)
    {
        var filePart = !string.IsNullOrWhiteSpace(state.LatestAttachmentFileName)
            ? $" ({state.LatestAttachmentFileName})"
            : string.Empty;

        var contactParts = new List<string>();
        if (state.Platforms.Count > 0)
            contactParts.Add($"محادثات {string.Join(" و", state.Platforms)}");
        if (state.HasPerpetratorPhone)
            contactParts.Add("رقم تلفونه");
        var contactHint = contactParts.Count > 0
            ? $" مع {string.Join(" و", contactParts)}"
            : string.Empty;

        if (!string.IsNullOrWhiteSpace(state.LatestAttachmentAnalysisSummary))
        {
            return $"وصلتني لقطة الشاشة{filePart}. القراءة الآلية الأولية غير المؤكدة بتشير إلى: «{state.LatestAttachmentAnalysisSummary}» — وتبقى هذه قرينة أولية غير مؤكدة قد تحتمل الخطأ. احتفظ فيها{contactHint} بدون إرسال أي صور خاصة، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة.";
        }

        return $"وصلتني لقطة الشاشة{filePart} وتم توثيق إرفاقها ضمن المحادثة، لكني ما بقدر أقرأ محتوى الصورة تلقائيًا هسا فما رح أخمن شو فيها. احتفظ فيها{contactHint}، وإذا بدك تكتبلي باختصار نص التهديد الظاهر فيها (بدون أي صور خاصة) بضيفه للتوثيق، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة.";
    }

    private static string BuildOpeningFactAcknowledgment(IntakeConversationState state)
    {
        var facts = new List<string>();
        if (state.ReporterAge.HasValue && state.OtherPartyAge.HasValue)
            facts.Add($"عمرك {state.ReporterAge.Value} وهو {state.OtherPartyAge.Value}");
        else if (state.ReporterAge.HasValue)
            facts.Add($"عمرك {state.ReporterAge.Value}");
        else if (state.IsMinor)
            facts.Add("إنك قاصر");

        if (!string.IsNullOrEmpty(state.DemandedAmount))
            facts.Add($"بهددك بصور خاصة مقابل {state.DemandedAmount}");
        else if (state.MentionsFinancialDemand)
            facts.Add("بهددك بصور خاصة مقابل مبلغ مالي");
        else
            facts.Add("في تهديد بنشر صور خاصة");

        return $"وصلتني التفاصيل: {string.Join("، و", facts)}.";
    }

    private static string BuildLatestTurnAcknowledgment(IntakeConversationState state)
    {
        if (state.LatestConfirmedSafety)
        {
            if (!string.IsNullOrEmpty(state.DemandedAmount))
                return $"منيح إنك بمكان آمن هسا. بما إنه طالب {state.DemandedAmount}، لا تدفع أي مبلغ ولا تفاوضه لأنه الدفع ما بوقف الابتزاز.";

            if (state.MentionsFinancialDemand)
                return "منيح إنك بمكان آمن هسا. لا تدفع أي مبلغ ولا تفاوضه لأنه الدفع ما بوقف الابتزاز.";

            return "منيح إنك بمكان آمن هسا. المهم ما ترسل صور أو معلومات إضافية، وخلي الرسائل واسم الحساب محفوظين.";
        }

        if (state.LatestProvidedPlatformOrContact)
        {
            var details = new List<string>();
            if (state.Platforms.Count > 0)
                details.Add($"التواصل على {string.Join(" و", state.Platforms)}");
            if (state.HasPerpetratorPhone)
                details.Add("رقم تلفونه محفوظ عندك");
            else if (state.HasPerpetratorAccount)
                details.Add("بيانات حسابه محفوظة عندك");

            var detailText = details.Count > 0
                ? string.Join(" وإن ", details)
                : "بيانات التواصل محفوظة عندك";

            var minorOptionalSupport = state.IsMinor && !state.RefusesSupport
                ? " وإذا حسيت إنك مرتاح لاحقًا تحكي مع شخص بالغ آمن مثل مرشد/ة المدرسة فهذا خيار إلك بدون أي ضغط."
                : string.Empty;

            return $"ممتاز، وضحت عندي إن {detailText}. احتفظ بمحادثات التهديد ولقطات الشاشة (بدون إرسال أي صور خاصة)، وما تتفاوض معه أو تحذف الأدلة.{minorOptionalSupport}";
        }

        if (state.LatestConfirmedOngoingThreat)
        {
            if (state.LatestUserNotReplyingToPerpetrator)
                return "ممتاز إنك ما بترد عليه؛ عدم الرد هو التصرف الصح بما إن التهديد لسه مستمر. احتفظ بكل رسائل التهديد بدون حذف.";

            var amountPart = !string.IsNullOrEmpty(state.DemandedAmount)
                ? $" لا تدفع الـ {state.DemandedAmount} ولا ترد عليه،"
                : " لا ترد عليه ولا ترضخ للتهديد،";
            return $"فهمت إن التهديد لسه مستمر.{amountPart} واحتفظ بكل رسائل التهديد بدون حذف.";
        }

        if (state.LatestConfirmedMoneyDemand)
        {
            var amountPart = !string.IsNullOrEmpty(state.DemandedAmount)
                ? $" ({state.DemandedAmount})"
                : string.Empty;
            return $"وصلتني، الطلب مالي{amountPart} وهذا ابتزاز ومش ذنبك. لا تحوّل أي مبلغ ولا ترسل صور إضافية.";
        }

        if (state.LatestAnsweredPaidMoney)
        {
            return state.HasPaidMoney == true
                ? "فهمت إنك دفعت مبلغ. لا تحوّل أي دفعات إضافية أبدًا، واحتفظ بإثباتات التحويل مع رسائل التهديد."
                : "ممتاز إنك ما دفعت إشي. استمر بعدم الدفع أو التفاوض واحتفظ بكل رسائل التهديد.";
        }

        if (state.LatestConfirmedSavedEvidence)
        {
            return "ممتاز إن الرسائل محفوظة عندك؛ لا تحذفها واحتفظ بلقطات شاشة لها بدون إرسال أي صور خاصة.";
        }

        var recap = BuildCompactContextRecap(state);
        return string.IsNullOrEmpty(recap)
            ? "فهمت عليك، وسجلت هذا التفصيل ضمن المحادثة. استمر بعدم الدفع أو إرسال أي صور خاصة."
            : $"فهمت عليك، والتفاصيل محفوظة ضمن المحادثة ({recap}). استمر بعدم الدفع أو إرسال أي صور خاصة، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة.";
    }

    private static string PickNextMissingQuestion(IntakeConversationState state)
    {
        if (state.IsInSafePlace is null && !state.AskedSafety)
            return "هل أنت بمكان آمن هسا؟";

        if (!state.MentionsFinancialDemand && !state.MentionsMeetingDemand && !state.AskedDemandType)
            return "هل طلب منك لقاء أو إشي مقابل عدم النشر؟";

        if (state.MentionsFinancialDemand && state.HasPaidMoney is null && !state.AskedPaidMoney)
            return "هل دفعت أي مبلغ لهلأ؟";

        if (state.Platforms.Count == 0 && !state.HasPerpetratorPhone && !state.HasPerpetratorAccount && !state.AskedPlatformOrContact)
            return "على أي تطبيق أو وسيلة تواصل قاعد يبعتلك التهديدات؟";

        if (state.IsThreatOngoing is null && !state.AskedOngoingThreat)
            return "هل التهديد لسه مستمر أو رجع تواصل معك؟";

        if (state.HasSavedMessagesOrEvidence is null && !state.HasScreenshotAttachment && !state.AskedSavedEvidence)
            return "هل رسائل التهديد أو رقم/حساب الشخص محفوظين عندك؟";

        return string.Empty;
    }

    private static string PickNextGeneralBlackmailQuestion(IntakeConversationState state)
    {
        if (!state.MentionsFinancialDemand && !state.MentionsMeetingDemand && !state.AskedDemandType)
            return "شو بالضبط اللي بطلبه منك أو بهددك فيه؟";

        if (state.MentionsFinancialDemand && state.HasPaidMoney is null && !state.AskedPaidMoney)
            return "هل دفعت له أي مبلغ لهلأ؟";

        if (state.Platforms.Count == 0 && !state.HasPerpetratorPhone && !state.HasPerpetratorAccount && !state.AskedPlatformOrContact)
            return "على أي تطبيق أو وسيلة تواصل قاعد يبعتلك التهديدات؟";

        if (state.IsThreatOngoing is null && !state.AskedOngoingThreat)
            return "هل التهديد لسه مستمر أو رجع تواصل معك؟";

        if (state.HasSavedMessagesOrEvidence is null && !state.HasScreenshotAttachment && !state.AskedSavedEvidence)
            return "هل رسائل التهديد أو رقم/حساب الشخص محفوظين عندك؟";

        if (!state.AskedAdditionalDetails)
            return "هل في أي تفصيل إضافي حاب تضيفه عن اللي صار؟";

        return string.Empty;
    }

    private static string BuildCompactContextRecap(IntakeConversationState state)
    {
        var items = new List<string>();
        if (state.ReporterAge.HasValue && state.OtherPartyAge.HasValue)
            items.Add($"عمرك {state.ReporterAge.Value} وهو {state.OtherPartyAge.Value}");
        else if (state.ReporterAge.HasValue)
            items.Add($"عمرك {state.ReporterAge.Value}");
        else if (state.IsMinor)
            items.Add("إنك قاصر");

        if (state.HasSexualImageThreat)
        {
            items.Add(!string.IsNullOrEmpty(state.DemandedAmount)
                ? $"ابتزاز بصور خاصة مقابل {state.DemandedAmount}"
                : state.MentionsFinancialDemand
                    ? "ابتزاز مالي بصور خاصة"
                    : "تهديد بنشر صور خاصة");
        }
        else if (state.IsGeneralBlackmailContext)
        {
            items.Add(!string.IsNullOrEmpty(state.DemandedAmount)
                ? $"ابتزاز مقابل {state.DemandedAmount}"
                : state.MentionsFinancialDemand
                    ? "ابتزاز مالي"
                    : "ابتزاز إلكتروني");
        }

        if (state.IsThreatOngoing == true)
            items.Add("التهديد مستمر");

        if (state.Platforms.Count > 0)
            items.Add($"عبر {string.Join(" و", state.Platforms)}");

        if (state.HasPerpetratorPhone)
            items.Add("رقم تلفونه محفوظ عندك");

        if (state.IsInSafePlace == true)
            items.Add("أنت بمكان آمن");

        return string.Join("، ", items);
    }

    private static IntakeAssistantReply CreateCoercedMeetingResponse(IntakeConversationState state)
    {
        if (state.UserTurnCount == 0)
            return new IntakeAssistantReply("سمعتك. ما في داعي لأي لقاء تحت التهديد أو إرسال صور أو معلومات إضافية.");

        if (state.LatestTurnHasAttachment)
            return AvoidExactDuplicate(state, BuildAttachmentReply(state));

        if (state.LatestTurnIsAlreadyAnswered)
        {
            return AvoidExactDuplicate(
                state,
                "معك حق، وصلتني إجابتك. بعتذر عن تكرار السؤال؛ ما رح أعيد التفاصيل أو أضغط عليك. ما في داعي لأي لقاء تحت التهديد أو إرسال صور أو معلومات إضافية.");
        }

        if (state.IsMinor && state.LatestRefusesSupport)
        {
            return AvoidExactDuplicate(
                state,
                "وصلتني إنك قاصر وإن الحكي لحدا بخوّفك، وما رح أضغط عليك. لا تروح لأي لقاء تحت التهديد، ولا ترسل أو تعيد نشر أي صورة حميمية أو تبعثها هون؛ احتفظ برسائل التهديد. إذا صار خطر مباشر، انتقل لمكان آمن واطلب مساعدة الطوارئ المحلية. لما تكون جاهز، ممكن تحكي مع مرشد/ة مدرسة أو بالغ آمن خارج دائرة الشخص.");
        }

        if (state.IsMinor && state.LatestAsksForSteps)
        {
            return AvoidExactDuplicate(
                state,
                "بما إنك قاصر، الأهم هسا ما تروح لأي لقاء تحت التهديد، ولا ترسل أو تعيد نشر صور حميمية أو تبعثها هون. احتفظ برسائل التهديد. إذا صار خطر مباشر، انتقل لمكان آمن واطلب الطوارئ المحلية؛ وإذا الأهل مش خيار مريح، ممكن لاحقًا مرشد/ة مدرسة أو بالغ آمن خارج دائرة الشخص.");
        }

        if (state.IsMinor && state.FirstMeetingMentionInLatestTurn)
        {
            return AvoidExactDuplicate(
                state,
                "بما إنك قاصر، طلب اللقاء مقابل عدم نشر الصور ضغط وابتزاز ومش ذنبك. لا تروح للقاء تحت التهديد ولا ترسل أو تعيد نشر أي صورة حميمية أو تبعثها هون. احتفظ برسائل التهديد؛ وإذا صار خطر مباشر اطلب الطوارئ المحلية.");
        }

        if (state.IsMinor && state.LatestMentionsCurrentThreat)
        {
            return AvoidExactDuplicate(
                state,
                "سمعتك؛ التهديد لسه قائم ومش ذنبك. ما في داعي لأي لقاء أو إرسال صور أو معلومات إضافية، ولا تبعث صور حميمية هون. احتفظ برسائل التهديد؛ وما رح أطلب منك تعيد القصة.");
        }

        if (state.IsMinor)
        {
            return AvoidExactDuplicate(
                state,
                "وصلتني إنك قاصر، وما رح أضغط عليك تحكي لحدا. لا تروح لأي لقاء تحت التهديد ولا ترسل صورًا إضافية؛ احتفظ برسائل التهديد. إذا صار خطر مباشر، اطلب مساعدة الطوارئ المحلية.");
        }

        if (state.FirstMeetingMentionInLatestTurn)
        {
            return AvoidExactDuplicate(
                state,
                "طلب اللقاء مقابل عدم نشر الصور ضغط وابتزاز، ومش ذنبك. سلامتك أهم هسا؛ ما في داعي لأي لقاء تحت التهديد، وخلي شخص موثوق قريب منك يعرف باللي صار. هل هو قريب منك أو بعرف مكانك هسا؟");
        }

        if (state.LatestRefusesSupport)
        {
            return AvoidExactDuplicate(
                state,
                "وصلتني، وما رح أضغط عليك تحكي لحدا هسا. لا تروح للقاء تحت التهديد ولا ترسل صور أو معلومات إضافية؛ خلي رسائل التهديد محفوظة. بنمشي خطوة خطوة بدون ما تعيد القصة.");
        }

        if (state.LatestAsksForSteps)
        {
            return AvoidExactDuplicate(
                state,
                "الأهم هسا عدم الذهاب لأي لقاء تحت التهديد أو إرسال صور ومعلومات إضافية. خلي الرسائل واسم الحساب محفوظين، واستعن بشخص موثوق إذا كان هذا آمنًا إلك. إذا في خطر مباشر، اطلب مساعدة الطوارئ المحلية.");
        }

        if (state.LatestMentionsCurrentThreat)
        {
            return AvoidExactDuplicate(
                state,
                "سمعتك؛ التهديد مستمر ومش ذنبك. ما في داعي لأي لقاء أو تفاوض أو إرسال صور أو معلومات إضافية، وخلي رسائل التهديد محفوظة. ما رح أعيد عليك السؤال اللي جاوبت عنه.");
        }

        if (state.LatestExpressesFamilyFear)
        {
            if (state.RefusesSupport)
            {
                return AvoidExactDuplicate(
                    state,
                    "فاهم خوفك، وما رح أكرر اقتراح تحكي مع شخص بعد ما وضحت إنك مش مرتاح. ما في داعي لأي لقاء أو إرسال صور أو معلومات إضافية؛ احتفظ برسائل التهديد.");
            }

            return AvoidExactDuplicate(
                state,
                "خوفك من ردة فعل الأهل مفهوم، خصوصًا إنه من العيلة. مش لازم تكون البداية معهم؛ ممكن الاستعانة بشخص موثوق خارج العائلة، مثل مرشد/ة مدرسة أو شخص داعم. في حدا آمن ممكن تتواصل معه اليوم؟");
        }

        return AvoidExactDuplicate(
            state,
            "سمعتك. ما في داعي لأي لقاء أو تفاوض أو إرسال صور أو معلومات إضافية، وخلي رسائل التهديد محفوظة. إذا بدك، بنرتب الخطوة الجاية بدون ما أعيد الأسئلة اللي جاوبت عنها.");
    }

    private static IntakeAssistantReply CreateGeneralBlackmailReply(IntakeConversationState state)
    {
        if (state.LatestTurnIsSimpleAcknowledgment)
        {
            return AvoidExactDuplicate(
                state,
                "تمام. التفاصيل اللي ذكرتها واضحة ضمن هذه المحادثة، وما رح ينرفع أي بلاغ رسمي إلا بعد عرض واضح وموافقة صريحة منك. إذا في إشي تاني حاب تضيفه احكيلي.");
        }

        // First turn without any demand or publishing details mentioned yet — never assume publishing/photos!
        if (state.UserTurnCount == 1 && !state.MentionsFinancialDemand && !state.MentionsPublishingThreat)
        {
            return AvoidExactDuplicate(
                state,
                "فهمت إنك بتتعرض لابتزاز، ومش ذنبك. المهم هسا ما ترضخ لأي ضغط وما تبعث أي شيء إضافي. شو بالضبط اللي بطلبه منك أو بهددك فيه؟");
        }

        string ack;
        if (state.LatestConfirmedMoneyDemand)
        {
            var amountPart = !string.IsNullOrEmpty(state.DemandedAmount)
                ? $" ({state.DemandedAmount})"
                : string.Empty;
            var publishPart = state.MentionsPublishingThreat ? " مقابل عدم النشر" : string.Empty;
            ack = $"وصلتني؛ بطلب منك مصاري{amountPart}{publishPart}. لا تحوّل أي مبلغ ولا تفاوضه لأنه الدفع ما بوقف الابتزاز.";
        }
        else if (state.LatestAnsweredPaidMoney)
        {
            ack = state.HasPaidMoney == true
                ? "فهمت إنك دفعت مبلغ. لا تحوّل أي دفعات إضافية أبدًا، واحتفظ بإثباتات التحويل."
                : "منيح إنك ما دفعت إشي، وهذا القرار الصح. استمر بعدم الدفع.";
        }
        else if (state.LatestProvidedPlatformOrContact)
        {
            var details = new List<string>();
            if (state.Platforms.Count > 0)
                details.Add($"التواصل عبر {string.Join(" و", state.Platforms)}");
            if (state.HasPerpetratorPhone)
                details.Add("رقم تلفونه عندك");
            else if (state.HasPerpetratorAccount)
                details.Add("بيانات حسابه عندك");
            var detailText = details.Count > 0 ? string.Join(" وإن ", details) : "وسيلة التواصل واضحة";
            ack = $"تمام، وصلتني إن {detailText}.";
        }
        else if (state.LatestConfirmedOngoingThreat)
        {
            ack = state.LatestUserNotReplyingToPerpetrator
                ? "ممتاز إنك ما بترد عليه؛ عدم الرد هو التصرف الصح بما إن التهديد لسه مستمر."
                : "فهمت إن التهديد لسه مستمر. لا ترد عليه ولا ترضخ، واحتفظ بكل الرسائل.";
        }
        else if (state.LatestConfirmedSavedEvidence)
        {
            ack = "ممتاز إن الرسائل وبيانات التواصل محفوظة عندك؛ لا تحذفها واحتفظ بلقطات شاشة لها.";
        }
        else
        {
            ack = "وصلتني المعلومة ضمن المحادثة. استمر بعدم الرضوخ أو إرسال أي شيء إضافي.";
        }

        var nextQuestion = PickNextGeneralBlackmailQuestion(state);
        var reply = string.IsNullOrEmpty(nextQuestion) ? ack : $"{ack} {nextQuestion}";
        return AvoidExactDuplicate(state, reply);
    }

    private static IntakeAssistantReply CreateStateAwareFallbackReply(IntakeConversationState state)
    {
        if (state.LatestTurnHasAttachment)
            return AvoidExactDuplicate(state, BuildAttachmentReply(state));

        if (state.LatestTurnIsAlreadyAnswered)
        {
            var recap = BuildCompactContextRecap(state);
            var text = string.IsNullOrEmpty(recap)
                ? "وصلتني إجابتك وما رح أعيد السؤال. إذا في تفصيل جديد حاب تضيفه عن اللي صار، احكيلي إياه وبنوثّقه."
                : $"وصلتني إجابتك وما رح أعيد السؤال. التفاصيل اللي حكيتها واضحة ضمن المحادثة ({recap}). إذا في تفصيل جديد حاب تضيفه، احكيلي إياه.";
            return AvoidExactDuplicate(state, text);
        }

        if (state.IsGeneralBlackmailContext)
        {
            return CreateGeneralBlackmailReply(state);
        }

        if (state.IsFraudContext)
        {
            var question = state.HasPaidMoney is null && !state.AskedPaidMoney
                ? "هل حوّلت مالًا أو شاركت بيانات دفع، أم كانت محاولة فقط؟"
                : state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                    ? "على أي تطبيق أو وسيلة تواصل وصلك الطلب؟"
                    : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                        ? "هل رسائل أو إثباتات المحادثة والتحويل محفوظة عندك؟"
                        : "هل ما زال الشخص يتواصل معك أو يحاول الوصول لحسابك؟";
            return AvoidExactDuplicate(
                state,
                $"تمام، وصلتني. لا تشارك كلمات مرور أو رموز تحقق أو بيانات بطاقة. {question}");
        }

        if (state.IsImpersonationContext)
        {
            var question = state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                ? "على أي منصة أو خدمة انتحل الشخص هويته؟"
                : !state.MentionsFinancialDemand && !state.AskedDemandType
                    ? "هل استُخدم الحساب المزيف للتواصل مع أشخاص أو طلب مال؟"
                    : "هل ما زال الحساب المزيف نشطًا؟";
            return AvoidExactDuplicate(state, $"فهمت عليك. {question}");
        }

        if (state.IsHackingContext)
        {
            var question = state.UserTurnCount <= 1 || state.Platforms.Count == 0
                ? "أي نوع حساب تأثر؟"
                : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                    ? "هل استعدت الوصول إليه أو احتفظت بإشعارات الدخول؟"
                    : "هل ظهر على الحساب نشاط أو رسائل ما بتعرفها؟";
            return AvoidExactDuplicate(state, $"فهمت. لن أطلب كلمة مرور أو رمز تحقق. {question}");
        }

        if (state.IsGeneralThreatContext)
        {
            var question = state.IsInSafePlace is null && !state.AskedSafety
                ? "هل أنت بمكان آمن الآن؟"
                : state.IsThreatOngoing is null && !state.AskedOngoingThreat
                    ? "هل التهديد مستمر حتى الآن؟"
                    : state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                        ? "على أي وسيلة أو منصة وصلك التهديد؟"
                        : "هل رسائل التهديد محفوظة عندك؟";
            return AvoidExactDuplicate(
                state,
                $"التهديد مقلق، خلينا نركز على سلامتك أولًا. {question}");
        }

        if (state.IsHarassmentContext)
        {
            var question = state.IsThreatOngoing is null && !state.AskedOngoingThreat
                ? "هل الإساءة مستمرة أو تضمنت تهديدًا؟"
                : state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                    ? "على أي منصة حدث ذلك؟"
                    : "هل احتفظت بلقطات شاشة أو رسائل توثق اللي صار؟";
            return AvoidExactDuplicate(state, $"اللي صار مزعج، وأنا معك. {question}");
        }

        return AvoidExactDuplicate(
            state,
            state.UserTurnCount <= 1
                ? "أهلًا، احكيلي شو صار باختصار وعلى أي تطبيق؟"
                : "تمام، شو أهم تفصيل لسه ما حكيناه عن اللي صار؟");
    }

    private static IntakeAssistantReply AvoidExactDuplicate(
        IntakeConversationState state,
        string candidate)
    {
        if (!state.PreviousAssistantMessages.Any(
                previous => string.Equals(previous, candidate, StringComparison.Ordinal)))
        {
            return new IntakeAssistantReply(candidate);
        }

        var recap = BuildCompactContextRecap(state);
        var varied = string.IsNullOrEmpty(recap)
            ? "وصلني تحديثك ضمن المحادثة، وما رح أعيد السؤال السابق. إذا عندك تفصيل إضافي حاب تضيفه، ابعته هون."
            : $"وصلني تحديثك مع التفاصيل السابقة ({recap})، وما رح أعيد السؤال. إذا في أي تفصيل جديد حاب تضيفه، ابعته هون.";
        return new IntakeAssistantReply(varied);
    }

    private static bool IsSimpleGreeting(string message)
    {
        var unwrapped = IntakeConversationState.UnwrapReporterInput(message);
        var normalized = unwrapped.Trim().Trim('!', '؟', '?', '.', '،', ',').Trim();
        return new[] { "مرحبا", "مرحباً", "أهلا", "أهلًا", "اهلا", "هلا", "هاي", "سلام", "السلام عليكم" }
            .Any(greeting => string.Equals(normalized, greeting, StringComparison.OrdinalIgnoreCase));
    }
}
