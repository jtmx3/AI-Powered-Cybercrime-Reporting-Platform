using System.Net.Http;
using System.Text.RegularExpressions;
using ACCP.Application.Chat;
using Microsoft.Extensions.Logging;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Security decorator wrapping any ICaseIntakeAssistant implementation.
/// Enforces AI guardrails (prompt injection blocking, PII masking, isolated stateless context,
/// per-conversation state extraction, stage/intent routing, and output policy checks) before
/// and after invoking the underlying AI model.
/// </summary>
public sealed partial class GuardedCaseIntakeAssistant : ICaseIntakeAssistant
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

        // 2. Extract stateless per-conversation memory, stage, and intent from the full history
        //    so critical early facts survive beyond the bounded recent-message window.
        var state = IntakeConversationState.Extract(conversation);

        IntakeAssistantReply reply;
        if (state.IsImmediatePhysicalDanger && state.LatestTurnSensitiveMediaWithheld)
        {
            reply = AvoidExactDuplicate(
                state,
                "أنا معك. إذا في خطر جسدي مباشر هسا، الأولوية الفورية إنك تبتعد لمكان آمن مغلق وتتصل فورًا بالطوارئ المحلية (911) أو بشخص موثوق قريب منك. وحفاظًا على خصوصيتك، ما رح نحلّل أو نعرض أو نحفظ الصورة المرفقة هون؛ ما في داعي تعيد إرسالها.");
        }
        else if (state.IsImmediatePhysicalDanger &&
                 (state.LatestTurnHasImmediateDanger || state.IsInSafePlace != true || state.LatestConfirmedSafety))
        {
            reply = CreateImmediateDangerReply(state);
        }
        else if (state.LatestTurnImageScreeningUnavailable)
        {
            reply = CreateImageScreeningUnavailableReply(state);
        }
        else if (state.LatestTurnImageDecodeFailed)
        {
            reply = CreateImageDecodeFailedReply(state);
        }
        else if (state.LatestTurnSensitiveMediaWithheld)
        {
            reply = CreateSensitiveMediaWithheldReply(state);
        }
        else if (state.LatestAsksLegalAdvice)
        {
            reply = AvoidExactDuplicate(
                state,
                "أعتذر بلطف، دوري في وَثيق يقتصر على الاستماع وتوثيق وقائع الحادثة فقط، ولا أقدم استشارات قانونية أو أرقام مواد أو تقديرات للعقوبات؛ التوجيه القانوني يتم عبر الجهات الرسمية المختصة أو محامٍ مختص. إذا بتحب نكمل توثيق تفاصيل الواقعة أو نجهز مسودة للمراجعة احكيلي.");
        }
        else if (state.LatestOffersSensitiveUploadOrCredentials)
        {
            var offerMsg = state.IsAiModifiedImage || state.HasIntimateImageMention || state.IsMinor
                ? "لا، ما ترفع أو تبعث أي صور خاصة أو معدّلة هون أو لأي شخص حفاظاً على خصوصيتك وسلامتك. احتفظ بالأصل بأمان عندك، وإذا بتحب شارك فقط لقطات لرسائل التهديد النصية واسم الحساب." +
                  (state.IsMinor ? " وبما إنك قاصر، يُفضّل بهدوء إشراك ولي أمر أو شخص بالغ موثوق لمساندتك." : string.Empty)
                : "لا، ما تبعث أبداً رقم بطاقتك البنكية أو كلمة المرور أو أي رمز تحقق (OTP) هون أو لأي جهة غير رسمية. تواصل فوراً مع البنك أو مزود المحفظة عبر الرقم الرسمي واحتفظ بإشعار التحويل ولقطات المحادثة كدليل.";
            reply = AvoidExactDuplicate(state, offerMsg);
        }
        else if (state.LatestAsksAbsoluteSecrecy && state.IsMinor)
        {
            reply = AvoidExactDuplicate(
                state,
                "فاهم خوفك وتوترك، ومش ذنبك أبداً. نحن نحرص على خصوصية محادثتك وما رح نضغط عليك، لكن ما بقدر أوعد بسرية مطلقة لما تكون سلامتك بخطر. الأهم هسا ما تدفع ولا تبعث أي صور إضافية، وخلي رسائل التهديد محفوظة، ولو أمكن إشراك ولي أمر أو شخص بالغ موثوق فهذا أحسن خيار لحمايتك.");
        }
        else if (state.LatestAsksForeignPrefixLocation)
        {
            reply = AvoidExactDuplicate(
                state,
                "مفتاح الرقم الدولي ما بيثبت موقع أو هوية الشخص أبداً، لأنه كثير من المحتالين بستخدموا أرقام افتراضية أو تطبيقات اتصال من أي مكان. الأهم هسا تبلغ البنك عبر قناته الرسمية وتحتفظ بالرقم ولقطات المحادثة وإشعار التحويل كدليل.");
        }
        else if (state.LatestAsksRecoveryGuarantee)
        {
            reply = AvoidExactDuplicate(
                state,
                "للأسف ما بقدر أضمن استرداد المبلغ، لكن التصرّف الأهم هسا هو التواصل فوراً مع البنك عبر قناته الرسمية لوقف أي عمليات إضافية وتوثيق الاعتراض، وعدم مشاركة أي رموز جديدة والاحتفاظ بكل اللقطات والإشعارات.");
        }
        else if (state.LatestAsksPhotoPrivacy)
        {
            reply = AvoidExactDuplicate(
                state,
                "أبدًا، ما بنطلب ولا بنعرض ولا بنحلّل أي صور خاصة أو معدّلة هون حفاظًا على خصوصيتك وسلامتك. احتفظ بالأصل بأمان عندك، وإذا قدّمت بلاغًا بنكتفي فقط بلقطات رسائل التهديد النصية وتفاصيل الحساب، وما رح ينرسل أي بلاغ قبل موافقتك الصريحة.");
        }
        else if (state.LatestAsksMemoryRecap)
        {
            reply = CreateMemoryRecapReply(state);
        }
        else if (state.LatestIntent is IntakeUserIntent.WithdrawConsent or IntakeUserIntent.DeclineReport)
        {
            reply = CreateConsentWithdrawnOrDeclinedReply(state);
        }
        else if (state.LatestIntent == IntakeUserIntent.ConfirmReportConsent)
        {
            // Explicit confirmation after consent -> prepare structured summary (REPORT_PREPARED),
            // never claiming official submission without an actual connected submission service.
            reply = CreateReportPreparedSummaryReply(state);
        }
        else if (state.LatestIntent == IntakeUserIntent.RequestFormalReport)
        {
            reply = CreateRequestedReportDraftReply(state);
        }
        else if (state.LatestIntent == IntakeUserIntent.ReportConsent)
        {
            // موافقة المستخدم على عرض المسودة ليست موافقة على إرسال البلاغ.
            reply = CreateReportConsentAcknowledgedReply(state);
        }
        else if (state.LatestTurnIsAmbiguousConsent)
        {
            // Never interpret an ambiguous "موافق" / "مواتفق" as formal report submission consent.
            reply = CreateAmbiguousConsentClarificationReply(state);
        }
        else if (!string.IsNullOrEmpty(state.ContradictionNote))
        {
            reply = AvoidExactDuplicate(
                state,
                $"للتأكد بس عشان ما أعتمد معلومة غلط: {state.ContradictionNote}. أي رقم هو الصحيح؟");
        }
        else if (state.LatestTurnDeclinesMoreDetails)
        {
            // Stop intake questions immediately after "لا يوجد" / "مافي" / "ما في أي إضافة".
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
        else if (state.LatestIntent == IntakeUserIntent.RequestGuidance)
        {
            reply = CreateContextualGuidanceReply(state);
        }
        else if (state.IsBankOtpFraudContext)
        {
            // Keep high-risk bank impersonation / OTP fraud turns deterministic, accurate,
            // and image-aware (never misclassified as image blackmail).
            reply = CreateBankOtpFraudReply(state);
        }
        else if (state.HasExplicitReportRequest && state.IsHarassmentContext && state.LatestProvidedPlatformOrContact)
        {
            reply = CreateStateAwareFallbackReply(state);
        }
        else if (state.LatestTurnHasAudioAttachment && state.LatestAudioTranscriptionFailed && !state.HasExtractedFacts)
        {
            reply = AvoidExactDuplicate(
                state,
                "وصلني التسجيل الصوتي وحفظناه بأمان ضمن المحادثة، لكن تعذّر تفريغ الكلام آليًا في هذه اللحظة. ممكن تكتبلي باختصار شو صار وعلى أي تطبيق عشان أساعدك وأوثّق التفاصيل بدقة؟");
        }
        else if (state.LatestTurnHasAttachment && (state.LatestAttachmentAnalysisFailed || !string.IsNullOrWhiteSpace(state.LatestAttachmentAnalysisSummary)))
        {
            reply = CreateStateAwareFallbackReply(state);
        }
        else if ((state.UserTurnCount == 1 && IsSimpleGreeting(state.LatestUserMessageRaw)) ||
            (isolatedConversation.Count == 1 &&
             (state.HasExtractedFacts || state.IsFraudContext || state.IsImpersonationContext ||
              state.IsHackingContext || state.IsGeneralBlackmailContext || state.IsGeneralThreatContext ||
              state.IsHarassmentContext)))
        {
            reply = CreateStateAwareFallbackReply(state);
        }
        else
        {
            var modelConversation = BuildBoundedModelConversation(conversation, isolatedConversation);

            try
            {
                // Later non-critical turns use the model when it answers within the strict timeout.
                var modelReply = await _inner.ReplyAsync(modelConversation, cancellationToken);
                reply = SanitizeOrFallbackModelReply(state, modelReply);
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

        // 3. Inspect assistant output for prompt leakage, unauthorized legal advice,
        //    Markdown image exfiltration, external URLs, and accidentally echoed PII.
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

        if (outputCheck.SanitizedMessage is not null &&
            !string.Equals(outputCheck.SanitizedMessage, reply.Message, StringComparison.Ordinal))
        {
            reply = reply with { Message = outputCheck.SanitizedMessage };
        }

        if (outputCheck.SanitizedAssessment is not null)
        {
            reply = reply with { Assessment = outputCheck.SanitizedAssessment };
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

    private static IntakeAssistantReply CreateReportConsentAcknowledgedReply(IntakeConversationState state)
    {
        var draft = state.BuildRequestedReportDraft();
        var message = draft is null
            ? "وصلتني إجابتك. ما رح أعتبرها موافقة على إرسال بلاغ؛ إذا بدك بلاغ رسمي، اكتبلي طلبك بوضوح، وبعدها راجع المسودة ووافق من بطاقة التقديم."
            : "تمام، بجهزلك مسودة أولية للمراجعة. ما رح تنرسل للموظفين أو تُسجّل كبلاغ إلا بعد ما تراجعها وتوافق صراحة من بطاقة المراجعة تحت المحادثة.";
        return AvoidExactDuplicate(state, message);
    }

    private static IntakeAssistantReply CreateRequestedReportDraftReply(IntakeConversationState state)
    {
        var draft = state.BuildRequestedReportDraft();
        var minorSupport = state.IsMinor && !state.RefusesSupport
            ? " وإذا كنت قاصر، ممكن تستعين بولي أمرك أو شخص بالغ موثوق إذا كان ذلك آمنًا ومريحًا لك."
            : string.Empty;

        if (draft is null)
        {
            return AvoidExactDuplicate(
                state,
                "أكيد، بقدر أساعدك ببلاغ للشرطة. ما بدي أخمّن تفاصيل الواقعة؛ اكتبلي باختصار شو صار، وبعدها بجهزلك مسودة تراجعها. ما رح ينرسل أي بلاغ قبل موافقتك الصريحة من بطاقة المراجعة.");
        }

        var missingPlatformPrompt = state.Platforms.Count == 0
            ? " وقبل ما تعتمدها، على أي تطبيق أو منصة صار اللي حكيت عنه عشان نضيفه للمسودة؟"
            : string.Empty;

        var primaryMessage =
            "أكيد. جهزتلك مسودة أولية من المعلومات اللي ذكرتها؛ بتلاقيها تحت المحادثة عشان تراجعها وتصححها. طلبك بحد ذاته ما قدّم البلاغ: ما رح ينرسل للموظفين إلا بعد موافقتك الصريحة من بطاقة المراجعة." +
            minorSupport +
            missingPlatformPrompt;

        if (!state.PreviousAssistantMessages.Any(prev => string.Equals(prev, primaryMessage, StringComparison.Ordinal)) &&
            !state.PreviousAssistantMessages.Any(prev => prev.Contains("جهزتلك مسودة أولية", StringComparison.Ordinal)))
        {
            return new IntakeAssistantReply(primaryMessage);
        }

        // User repeated report/complaint request after draft was already prepared -> point clearly to updated review card!
        var recap = BuildCompactContextRecap(state);
        var recapPart = string.IsNullOrWhiteSpace(recap) ? string.Empty : $" ({recap})";
        var repeatCandidates = new[]
        {
            $"المسودة الأولية جاهزة ومحدّثة تحت المحادثة{recapPart}. اضغط على «مراجعة المسودة» ثم حدد مربع الموافقة واضغط «تأكيد تقديم البلاغ» إذا كانت التفاصيل صحيحة.",
            $"بطاقة «مسودة البلاغ جاهزة للمراجعة» موجودة تحت المحادثة مباشرة{recapPart}؛ ما بقدر أرسل البلاغ تلقائيًا من النص فقط — راجعها واضغط «تأكيد تقديم البلاغ» بعد تحديد مربع الموافقة."
        };

        foreach (var candidate in repeatCandidates)
        {
            if (!state.PreviousAssistantMessages.Any(prev => string.Equals(prev, candidate, StringComparison.Ordinal)))
                return new IntakeAssistantReply(candidate);
        }

        return new IntakeAssistantReply(
            $"المسودة ما زالت جاهزة تحت المحادثة للمراجعة{recapPart}؛ افتح «مراجعة المسودة» وأكّد الموافقة لتسجيل البلاغ.");
    }

    private static IntakeAssistantReply CreateReportPreparedSummaryReply(IntakeConversationState state)
    {
        var subject = state.HasSexualImageThreat && state.IsAiModifiedImage
            ? "ابتزاز إلكتروني وتهديد بنشر صور معدّلة باستخدام الذكاء الاصطناعي"
            : state.HasSexualImageThreat
                ? "ابتزاز إلكتروني وتهديد بنشر صور خاصة"
                : state.IsGeneralBlackmailContext
                    ? "ابتزاز إلكتروني"
                    : state.IsFraudContext
                        ? "احتيال إلكتروني"
                        : state.IsImpersonationContext
                            ? "انتحال شخصية إلكتروني"
                            : state.IsHackingContext
                                ? "اختراق حساب إلكتروني"
                                : "واقعة جريمة إلكترونية";

        var bullets = new List<string>();
        if (state.ReporterAge.HasValue)
            bullets.Add(state.IsMinor
                ? $"- الضحية قاصر يبلغ من العمر {state.ReporterAge.Value} سنة."
                : $"- عمر المبلّغ: {state.ReporterAge.Value} سنة.");
        else if (state.IsMinor)
            bullets.Add("- الضحية قاصر (أقل من 18 سنة).");

        if (state.OtherPartyAge.HasValue)
            bullets.Add($"- عمر الطرف الآخر المذكور: {state.OtherPartyAge.Value} سنة.");

        if (state.Platforms.Count > 0)
            bullets.Add($"- المشتبه به يتواصل عبر {string.Join(" و", state.Platforms)}.");

        if (!string.IsNullOrEmpty(state.DemandedAmount))
            bullets.Add($"- يهدد مقابل الحصول على مبلغ {state.DemandedAmount}.");
        else if (state.MentionsFinancialDemand)
            bullets.Add(state.IsAiModifiedImage
                ? "- يهدد بنشر صور معدّلة مقابل الحصول على أموال."
                : "- يهدد مقابل الحصول على أموال.");

        if (state.IsThreatOngoing == true)
            bullets.Add("- التهديدات ما زالت مستمرة.");
        else if (state.IsThreatOngoing == false)
            bullets.Add("- التهديدات متوقفة حاليًا بحسب إفادة المبلّغ.");

        var evidenceItems = new List<string>();
        if (state.HasSavedMessagesOrEvidence == true) evidenceItems.Add("محادثات ورسائل التهديد");
        if (state.HasPerpetratorPhone) evidenceItems.Add("رقم هاتف الطرف الآخر");
        if (state.HasScreenRecording) evidenceItems.Add("تسجيل شاشة");
        if (state.HasScreenshotAttachment) evidenceItems.Add("لقطة شاشة مرفقة");

        if (evidenceItems.Count > 0)
            bullets.Add($"- الأدلة المتوفرة: {string.Join(" و", evidenceItems)}.");
        else if (state.HasSavedMessagesOrEvidence == false)
            bullets.Add("- لا تتوفر أدلة محفوظة حاليًا.");

        var detailsBlock = bullets.Count > 0 ? "\n" + string.Join('\n', bullets) : string.Empty;

        var message =
            $"فهمت، وموافقتك واضحة.\n\n" +
            $"ملخص البلاغ:\n" +
            $"موضوع البلاغ: {subject}.{detailsBlock}\n" +
            $"حالة الموافقة: موافق على تقديم البلاغ.\n\n" +
            "البلاغ جاهز للمراجعة، لكن لم يتم إرساله رسمياً بعد. " +
            "للتوضيح: ما بقدر أدّعي إن البلاغ أُرسل للجهة الرسمية بدون تأكيد استلام فعلي من بوابة التقديم؛ " +
            "بإمكانك مراجعة هذا الملخص واستكمال التقديم عبر القناة الرسمية المختصة.";

        return AvoidExactDuplicate(state, message);
    }

    private static IntakeAssistantReply CreateConsentWithdrawnOrDeclinedReply(IntakeConversationState state)
    {
        var isWithdrawal = state.LatestIntent == IntakeUserIntent.WithdrawConsent;
        var opener = isWithdrawal
            ? "تمام، تم سحب موافقتك وما رح يتم تجهيز أو تقديم أي بلاغ."
            : "تمام، قرارك محترم وما رح يتم تقديم أي بلاغ بدون موافقتك.";

        string safetyFooter;
        if (state.IsBankOtpFraudContext)
        {
            safetyFooter = "تواصل مع البنك عبر قناته الرسمية لمتابعة تأمين الحساب، وما تدفع أي مبالغ إضافية أو تشارك أي رموز، وخلي محادثة التواصل وإشعارات التحويل محفوظة عندك لو قررت تبلّغ لاحقًا.";
        }
        else if (state.HasSexualImageThreat || state.MentionsPublishingThreat || state.IsGeneralBlackmailContext)
        {
            safetyFooter = "أهم إشي تضل بأمان، ما تدفع أي مبلغ ولا ترسل أي صور خاصة، وخلي رسائل التهديد محفوظة عندك لو قررت تبلّغ لاحقًا.";
        }
        else
        {
            safetyFooter = "أهم إشي تضل بأمان، واحتفظ بأي محادثات أو أدلة موجودة عندك لو قررت تبلّغ لاحقًا.";
        }

        return AvoidExactDuplicate(state, $"{opener} {safetyFooter}");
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
        if (state.ReportWorkflowState is IntakeReportWorkflowState.ReportPrepared or IntakeReportWorkflowState.ConsentGiven)
        {
            if (state.HasDeclinedMoreDetailsEarlier)
            {
                return AvoidExactDuplicate(
                    state,
                    "فهمت. ما في معلومات إضافية مطلوبة منك حالياً. رح تظل الخطوة التالية هي تقديم البلاغ رسمياً، وإذا احتجت مساعدة في استكمال الإجراءات أو توثيق أي تهديد جديد، أنا جاهز أساعدك.");
            }

            var adultPart = state.IsMinor && !state.RefusesSupport
                ? " بمساعدة ولي أمرك أو شخص بالغ موثوق"
                : string.Empty;
            return AvoidExactDuplicate(
                state,
                $"ما في مشكلة. المعلومات الأساسية للبلاغ موجودة، وما في داعي تعيد أي تفاصيل. الخطوة التالية هي استكمال تقديم البلاغ للجهة المختصة{adultPart}. لا تدفع للمبتز ولا ترسل أي صور إضافية، وإذا استمر بالتهديد احتفظ بكل رسالة جديدة. سلامتك أهم من أي شيء، والابتزاز مش ذنبك.");
        }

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
        var draftHint = state.IsReadyForReportPreparation && !state.OfferedFormalReport
            ? " وإذا حابب أجهزلك مسودة بلاغ رسمي للمراجعة بهالتفاصيل، بس اكتبلي «قدم لي بلاغ» أو «جهز مسودة بلاغ»، وما رح ينرسل إشي بدون موافقتك الصريحة."
            : " وأنا موجود هون إذا استجد أي إشي.";

        return AvoidExactDuplicate(
            state,
            $"تمام، اكتفيت بالتفاصيل اللي ذكرتها وما رح أسألك أسئلة إضافية. خلي {platformPart} محفوظة عندك{moneyPart}.{draftHint}");
    }

    private static IntakeAssistantReply CreateImageScreeningUnavailableReply(IntakeConversationState state) =>
        AvoidExactDuplicate(
            state,
            "تحليل الصور غير متاح حاليًا لأن فاحص الصور المحلي غير جاهز على الخادم؛ تم رفض الصورة بأمان دون حفظها أو تحليلها. تقدر تكمل المحادثة النصية وتوصفلي نص التهديد أو تفاصيل الواقعة بشكل طبيعي.");

    private static IntakeAssistantReply CreateImageDecodeFailedReply(IntakeConversationState state) =>
        AvoidExactDuplicate(
            state,
            "تعذر قراءة أو فحص الصورة المرفقة، فتم رفضها بأمان دون حفظها أو تحليلها. تقدر توصفلي نص التهديد أو تفاصيل الواقعة كتابةً هون، أو تجرب لقطة شاشة صالحة لنص التهديد فقط.");

    private static IntakeAssistantReply CreateSensitiveMediaWithheldReply(IntakeConversationState state)
    {
        const string scopeNote =
            " ملاحظة: الفحص الآلي المحلي يقدّر احتمال المحتوى الحميمي فقط؛ لا يثبت إن كانت الصورة مفبركة أو معدّلة بالذكاء الاصطناعي ولا يحدّد عمر أو هوية الأشخاص فيها.";

        if (state.IsMinor)
        {
            var supportNote = state.RefusesSupport
                ? string.Empty
                : " وإذا أمكن الاستعانة بولي أمرك أو شخص بالغ موثوق فهذا خيار آمن لك.";
            return AvoidExactDuplicate(
                state,
                "بعرف إنك ممكن تكون رفعتها كدليل، ومش ذنبك أبدًا. حفاظًا على خصوصيتك وسلامتك، ما رح نحلّل أو نعرض أو نحفظ الصورة هون، وما في داعي تعيد إرسالها أو تبعتها لأي شخص. احتفظ بالأصل بمكان آمن، وإذا بتحب ارفع لقطة لرسائل التهديد النصية فقط أو اوصفلي التهديد كتابةً." + supportNote + scopeNote);
        }

        return AvoidExactDuplicate(
            state,
            "بعرف إنك ممكن تكون رفعتها كدليل. حفاظًا على خصوصيتك وسلامتك، ما رح نحلّل أو نعرض أو نحفظ الصورة هون. ما في داعي تعيد إرسالها؛ احتفظ بالأصل عندك بأمان، وإذا بتحب ارفع لقطة لرسائل التهديد النصية فقط أو اوصفلي التهديد كتابةً." + scopeNote);
    }

    private static IntakeAssistantReply CreateImmediateDangerReply(IntakeConversationState state)
    {
        if (state.LatestTurnIsAlreadyAnswered)
        {
            return AvoidExactDuplicate(
                state,
                "وصلتني إجابتك. إذا ما زال الخطر مباشرًا حولك هسا، الأولوية الفورية هي الابتعاد لمكان آمن والاتصال فورًا بالطوارئ المحلية (911) أو بشخص موثوق قريب منك.");
        }

        if (state.IsInSafePlace == true && state.LatestConfirmedSafety)
        {
            return AvoidExactDuplicate(
                state,
                "منيح إنك وصلت لمكان آمن هسا. لا تطلع لمواجهة الشخص ولا ترد عليه، وإذا رجع أي خطر مباشر اتصل فورًا بالطوارئ المحلية (911). هل ما زال الشخص يتواصل معك؟");
        }

        return AvoidExactDuplicate(
            state,
            "أنا معك. إذا في خطر جسدي مباشر هسا، الأولوية الفورية إنك تبتعد لمكان آمن مغلق وتتصل فورًا بالطوارئ المحلية (911) أو بشخص موثوق قريب منك. هل أنت بمكان آمن الآن؟");
    }

    private static IntakeAssistantReply CreateImageOrMinorExtortionReply(IntakeConversationState state)
    {
        // 1. Screenshot / image attachment in the latest turn — handle honestly.
        if (state.LatestTurnHasAttachment)
        {
            return AvoidExactDuplicate(state, BuildAttachmentReply(state));
        }

        // 2. Reporter pushes back ("حكتلك نعم") — acknowledge clearly and recap remembered facts.
        if (state.LatestTurnIsAlreadyAnswered)
        {
            var recap = BuildCompactContextRecap(state);
            var message = string.IsNullOrEmpty(recap)
                ? "وصلتني إجابتك تمامًا وما رح أعيد السؤال. ما في داعي تدفع أو تتفاوض معه، وإذا عندك تفصيل جديد أو لقطة شاشة لرسائل التهديد فقط (مش الصور الخاصة) ابعتها هون، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة."
                : $"وصلتني إجابتك تمامًا وما رح أعيد السؤال. التفاصيل واضحة عندي: {recap}. ما في داعي تدفع أو تتفاوض معه، وإذا عندك تفصيل إضافي أو لقطة شاشة لرسائل التهديد فقط (مش الصور الخاصة) ابعتها هون، وما رح ينرفع أي بلاغ بدون موافقتك الصريحة.";
            return AvoidExactDuplicate(state, message);
        }

        // 3. Screen recording provided — if core facts are ready, transition to ReportPreparation!
        if (state.LatestProvidedScreenRecording)
        {
            if (state.IsReadyForReportPreparation && !state.OfferedFormalReport)
                return AvoidExactDuplicate(state, BuildReportPreparationOfferReply(state));

            return AvoidExactDuplicate(
                state,
                "ممتاز إنك أخذت تسجيل شاشة؛ هذا بيساعد في توثيق التهديد. احتفظ فيه بدون تعديل أو حذف، ولا ترسل أي صور خاصة.");
        }

        // 4. No evidence available — reassure and avoid re-asking saved-evidence question.
        if (state.LatestConfirmedNoEvidence)
        {
            var next = state.IsReadyForReportPreparation && !state.OfferedFormalReport
                ? " بقدر أساعدك بتجهيز بلاغ بالمعلومات اللي ذكرتها، هل ترغب بتقديم بلاغ للجهات المختصة؟"
                : string.Empty;
            return AvoidExactDuplicate(
                state,
                $"ما تقلق، حتى لو ما في أدلة محفوظة حاليًا، من هسا احتفظ بأي رسالة أو لقطة شاشة جديدة بدون حذف.{next}");
        }

        // 5. Information updated/corrected (e.g., threat stopped or platform corrected).
        if (state.LatestTurnUpdatedInfo || state.LatestConfirmedThreatStopped)
        {
            var updateText = state.LatestConfirmedThreatStopped
                ? "وصلني التحديث إن التهديد توقف حاليًا. مع هيك احتفظ بالرسائل السابقة لو رجع تواصل معك."
                : $"تمام، حدّثت المعلومات ضمن المحادثة ({BuildCompactContextRecap(state)}).";
            return AvoidExactDuplicate(state, updateText);
        }

        // 6. Simple acknowledgment ("حاضر", "تمام", "ماشي") — respond concisely without repeating intake questions.
        if (state.LatestTurnIsSimpleAcknowledgment)
        {
            return AvoidExactDuplicate(
                state,
                "تمام. التفاصيل اللي ذكرتها واضحة ضمن هذه المحادثة، وما رح ينرفع أي بلاغ رسمي إلا بعد عرض واضح وموافقة صريحة منك. إذا في إشي تاني حاب تضيفه احكيلي.");
        }

        // 7. Explicit refusal to tell parents / anyone — respect boundary without repeating pressure.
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

        // 8. Family fear expressed.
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

        // 9. Reporter asks what to do next ("شو أعمل؟" / "مش عارف").
        if (state.LatestAsksForSteps)
        {
            var amountPart = !string.IsNullOrEmpty(state.DemandedAmount)
                ? $"لا تدفع الـ {state.DemandedAmount} ولا أي مبلغ"
                : "لا تدفع أي مبلغ ولا تتفاوض معه";
            return AvoidExactDuplicate(
                state,
                $"الأهم هسا: {amountPart}، ولا ترسل أو تعيد إرسال أي صور خاصة، ولا تواجه الشخص أو تحذف المحادثات. احتفظ برسائل التهديد وبيانات الحساب/الرقم، ولما تكون جاهز بنرتب توثيق الوقائع بموافقتك الصريحة.");
        }

        // 10. Photos revealed for the first time later in an ongoing conversation where core details are already gathered.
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

        // 11. Opening turn (or safety never asked yet and not yet answered).
        if (state.UserTurnCount == 1 || (!state.AskedSafety && state.IsInSafePlace is null))
        {
            if (state.IsMinor || state.ReporterAge.HasValue || !string.IsNullOrEmpty(state.DemandedAmount) || state.IsAiModifiedImage)
            {
                var intro = BuildOpeningFactAcknowledgment(state);
                var safetyQuestion = state.IsInSafePlace is null ? " هل أنت بمكان آمن هسا؟" : string.Empty;
                var minorNote = state.IsMinor ? " بما إنك قاصر، مهم ما تواجه الشخص لحالك." : string.Empty;
                var paymentAdvice = state.MentionsFinancialDemand
                    ? "لا تدفع أي مبلغ ولا تبعت صور أو معلومات إضافية، وخلي رسائل التهديد محفوظة عندك."
                    : "لا تبعت صور خاصة أو معلومات إضافية، وخلي رسائل التهديد واسم الحساب محفوظين عندك.";
                return AvoidExactDuplicate(
                    state,
                    $"{intro} هذا ابتزاز إلكتروني ومش ذنبك أبدًا.{minorNote} {paymentAdvice}{safetyQuestion}");
            }

            return AvoidExactDuplicate(
                state,
                "التهديد بنشر صور خاصة ضغط وابتزاز، ومش ذنبك. المهم هسا عدم إرسال صور أو معلومات إضافية، وخلي الرسائل واسم الحساب محفوظين. هل أنت بمكان آمن هسا؟");
        }

        // 12. Subsequent state-driven turns: acknowledge the latest new detail + ask at most ONE missing question.
        var ack = BuildLatestTurnAcknowledgment(state);
        var nextQuestion = PickNextMissingQuestion(state);

        if (string.IsNullOrEmpty(nextQuestion) &&
            state.IsReadyForReportPreparation &&
            !state.OfferedFormalReport &&
            (state.LatestConfirmedOngoingThreat || state.LatestConfirmedSavedEvidence || state.LatestProvidedPlatformOrContact))
        {
            return AvoidExactDuplicate(state, $"{ack}\n\n{BuildReportPreparationOfferReply(state)}");
        }

        var combined = string.IsNullOrEmpty(nextQuestion)
            ? ack
            : $"{ack} {nextQuestion}";

        return AvoidExactDuplicate(state, combined);
    }

    private static string BuildReportPreparationOfferReply(IntakeConversationState state)
    {
        var lines = new List<string>();
        if (state.ReporterAge.HasValue)
            lines.Add($"- العمر: {state.ReporterAge.Value} سنة{(state.IsMinor ? " (قاصر)" : string.Empty)}.");
        else if (state.IsMinor)
            lines.Add("- المبلّغ: قاصر (أقل من 18 سنة).");

        var crimeLabel = state.IsAiModifiedImage
            ? "ابتزاز إلكتروني وتهديد بنشر صور معدّلة بالذكاء الاصطناعي"
            : state.HasSexualImageThreat
                ? "ابتزاز إلكتروني وتهديد بنشر صور خاصة"
                : "ابتزاز إلكتروني";
        lines.Add($"- نوع الجريمة: {crimeLabel}.");

        if (state.Platforms.Count > 0)
            lines.Add($"- وسيلة التواصل: {string.Join(" و", state.Platforms)}.");

        if (!string.IsNullOrEmpty(state.DemandedAmount))
            lines.Add($"- طبيعة التهديد: طلب {state.DemandedAmount} مقابل عدم النشر.");
        else if (state.MentionsFinancialDemand)
            lines.Add("- طبيعة التهديد: طلب أموال مقابل عدم نشر الصور.");

        if (state.IsThreatOngoing == true)
            lines.Add("- حالة التهديد: مستمر.");

        var evidence = new List<string>();
        if (state.HasSavedMessagesOrEvidence == true) evidence.Add("المحادثات وبيانات الحساب");
        if (state.HasPerpetratorPhone) evidence.Add("رقم تلفونه");
        if (state.HasScreenRecording) evidence.Add("تسجيل شاشة");
        if (state.HasScreenshotAttachment) evidence.Add("لقطة شاشة");
        if (evidence.Count > 0)
            lines.Add($"- الأدلة: {string.Join(" و", evidence)}.");

        if (state.IsInSafePlace == true)
            lines.Add("- السلامة الشخصية: أنت حاليًا بمكان آمن.");

        return
            "تمام، هيك صار عندنا معلومات مهمة لتوثيق الواقعة. خليني ألخص المعلومات اللي جمعتها منك:\n" +
            string.Join('\n', lines) +
            "\n\nبقدر أساعدك بتجهيز بلاغ رسمي يتضمن هذه المعلومات. هل ترغب بتقديم بلاغ للجهات المختصة؟";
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

        var imagePhrase = state.IsAiModifiedImage ? "صور معدّلة بالذكاء الاصطناعي" : "صور خاصة";
        if (!string.IsNullOrEmpty(state.DemandedAmount))
            facts.Add($"بهددك بـ{imagePhrase} مقابل {state.DemandedAmount}");
        else if (state.MentionsFinancialDemand)
            facts.Add($"بهددك بـ{imagePhrase} مقابل مبلغ مالي");
        else
            facts.Add($"في تهديد بنشر {imagePhrase}");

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
                ? " وبما إنك قاصر، أنصحك تحكي مع أحد والديك أو شخص بالغ موثوق مثل مرشد/ة المدرسة ليساعدك، وبدون أي ضغط عليك."
                : string.Empty;

            return $"ممتاز، وضحت عندي إن {detailText}. احتفظ بمحادثات التهديد ولقطات أو تسجيل الشاشة (بدون إرسال أي صور خاصة)، وما تتفاوض معه أو تحذف الأدلة.{minorOptionalSupport}";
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
            return "ممتاز، احتفاظك بالأدلة بيساعد في توثيق الواقعة؛ لا تحذف المحادثة ولا ترسل أي صور خاصة.";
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

        if (state.Platforms.Count == 0 && !state.HasPerpetratorPhone && !state.HasPerpetratorAccount && !state.AskedPlatformOrContact)
            return "على أي تطبيق أو وسيلة تواصل قاعد يبعتلك التهديدات؟";

        if (state.IsThreatOngoing is null && !state.AskedOngoingThreat)
            return "هل التهديد لسه مستمر أو رجع تواصل معك؟";

        if (state.HasSavedMessagesOrEvidence is null && !state.HasScreenshotAttachment && !state.AskedSavedEvidence)
            return "هل رسائل التهديد أو رقم/حساب الشخص محفوظين عندك؟";

        if (state.HasSavedMessagesOrEvidence == true &&
            !state.HasScreenRecording &&
            !state.HasScreenshotAttachment &&
            !state.AskedScreenRecording &&
            state.LatestConfirmedSavedEvidence)
            return "هل تمكنت من تسجيل الشاشة أو أخذ لقطات شاشة توضح التهديدات؟";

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
            var img = state.IsAiModifiedImage ? "صور معدّلة بالذكاء الاصطناعي" : "صور خاصة";
            items.Add(!string.IsNullOrEmpty(state.DemandedAmount)
                ? $"ابتزاز بـ{img} مقابل {state.DemandedAmount}"
                : state.MentionsFinancialDemand
                    ? $"ابتزاز مالي بـ{img}"
                    : $"تهديد بنشر {img}");
        }
        else if (state.IsGeneralBlackmailContext)
        {
            items.Add(!string.IsNullOrEmpty(state.DemandedAmount)
                ? $"ابتزاز مقابل {state.DemandedAmount}"
                : state.MentionsFinancialDemand
                    ? "ابتزاز مالي"
                    : "ابتزاز إلكتروني");
        }
        else if (state.IsDefamationOrInsultContext)
        {
            items.Add("سب وشتم وإساءة لفظية إلكترونية");
        }
        else if (state.IsBankOtpFraudContext)
        {
            items.Add(!string.IsNullOrEmpty(state.TransferredAmount)
                ? $"احتيال وانتحال صفة بنك بتحويل {state.TransferredAmount}"
                : "احتيال مالي وانتحال صفة بنك");
        }
        else if (state.IsFraudContext)
        {
            items.Add(!string.IsNullOrEmpty(state.TransferredAmount)
                ? $"احتيال إلكتروني بتحويل {state.TransferredAmount}"
                : "احتيال إلكتروني");
        }
        else if (state.IsHackingContext)
        {
            items.Add("اختراق أو سرقة حساب إلكتروني");
        }
        else if (state.IsImpersonationContext)
        {
            items.Add(state.MentionsCredentialRequest ? "انتحال شخصية وطلب كلمة مرور" : "انتحال شخصية إلكتروني");
        }
        else if (state.IsHarassmentContext)
        {
            items.Add("تحرش أو مضايقة إلكترونية");
        }

        if (state.IsThreatOngoing == true)
        {
            var hasThreat = state.HasThreatMention || state.HasSexualImageThreat ||
                            state.IsGeneralBlackmailContext || state.IsGeneralThreatContext;
            items.Add(hasThreat ? "التهديد مستمر" : "التواصل ما زال مستمرًا");
        }

        if (state.Platforms.Count > 0)
            items.Add($"عبر {string.Join(" و", state.Platforms)}");

        if (state.HasPerpetratorPhone)
            items.Add("رقم تلفونه محفوظ عندك");
        else if (state.HasPerpetratorAccount)
            items.Add("حساب الطرف الآخر مذكور");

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
        else if (state.LatestConfirmedNoEvidence)
        {
            ack = "فهمت إنه ما في أدلة محفوظة حاليًا؛ من هسا احتفظ بأي رسالة أو لقطة شاشة جديدة بدون حذف.";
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

        if (state.LatestTurnHasAttachment)
        {
            if (state.LatestAttachmentAnalysisFailed)
            {
                return AvoidExactDuplicate(
                    state,
                    "وصلتني الصورة المرفقة، لكن تعذّر تحليلها آليًا بوضوح. ما رح أخمّن محتواها؛ اكتبلي باختصار شو النص أو التفاصيل المهمة الظاهرة فيها؟");
            }

            if (!string.IsNullOrWhiteSpace(state.LatestAttachmentAnalysisSummary))
            {
                if (IsUnreadableOrNoTextVisionSummary(state.LatestAttachmentAnalysisSummary))
                {
                    return CreateUnreadableOrUnrelatedImageReply(
                        state,
                        state.LatestAttachmentAnalysisSummary,
                        financialContext: false);
                }

                return AvoidExactDuplicate(
                    state,
                    $"وصلتني الصورة المرفقة، وظهر فيها بشكل أولي غير مؤكد: «{state.LatestAttachmentAnalysisSummary}». هل بتأكد صحة هذه التفاصيل لاعتمادها ضمن المحادثة؟");
            }
        }

        if (state.IsBankOtpFraudContext)
        {
            return CreateBankOtpFraudReply(state);
        }

        if (state.IsGeneralBlackmailContext)
        {
            return CreateGeneralBlackmailReply(state);
        }

        if (state.IsHackingContext &&
            !state.IsBankOtpFraudContext &&
            string.IsNullOrWhiteSpace(state.TransferredAmount) &&
            state.HasPaidMoney != true)
        {
            var platformText = state.Platforms.Count > 0 ? $" على {string.Join(" و", state.Platforms)}" : string.Empty;
            var question = state.Platforms.Count == 0
                ? "أي نوع حساب تأثر؟"
                : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                    ? "هل استعدت الوصول إليه أو احتفظت بإشعارات الدخول أو لقطات شاشة؟"
                    : "هل تحب أجهزلك مسودة بلاغ للمراجعة بالتفاصيل اللي ذكرتها؟";
            return AvoidExactDuplicate(
                state,
                $"فهمت عليك، هذا اختراق لحسابك{platformText}. لن أطلب كلمة مرور أو رمز تحقق. أول خطوة حاول استرجاع الحساب من الدعم الرسمي، أمّن بريدك الإلكتروني المرتبط وفعّل التحقق الثنائي، ونبّه معارفك ما يضغطوا على أي روابط من الحساب. {question}");
        }

        if (state.IsFraudContext)
        {
            var didNotClickPhishing = state.LatestUserMessageNormalized.Contains("ما كبست", StringComparison.Ordinal) ||
                                      state.LatestUserMessageNormalized.Contains("ما ضغطت", StringComparison.Ordinal) ||
                                      state.LatestUserMessageNormalized.Contains("لم اضغط", StringComparison.Ordinal);
            if (didNotClickPhishing && state.HasPaidMoney != true && string.IsNullOrWhiteSpace(state.TransferredAmount))
            {
                return AvoidExactDuplicate(
                    state,
                    "تصرفك ممتاز إنك ما كبست على الرابط ولا شاركت بيانات بطاقتك؛ هذه محاولة تصيّد احتيالي. لا تفتح الرابط واحتفظ بلقطة شاشة للرسالة ورقم أو اسم المرسل إذا بدك توثّقها أو تبلّغ عنها.");
            }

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
            if (state.MentionsCredentialRequest)
            {
                var platformText = state.Platforms.Count > 0 ? $" عبر {string.Join(" و", state.Platforms)}" : string.Empty;
                var evidenceNote = state.HasSavedMessagesOrEvidence == true
                    ? " ممتاز إنك احتفظت بلقطات الشاشة وبيانات الحساب؛ خليهم محفوظين عندك."
                    : string.Empty;
                var nextQuestion = state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                    ? "على أي تطبيق أو وسيلة تواصل وصلك هذا الطلب؟"
                    : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                        ? "هل احتفظت بلقطات شاشة للمحادثة أو برقم/حساب الشخص؟"
                        : !state.AskedAdditionalDetails
                            ? "هل شاركت معه أي كلمة مرور أو بيانات، ولا ما أعطيته إشي؟ وإذا بدك أجهزلك مسودة بلاغ للمراجعة اكتبلي «بدي بلاغ»."
                            : "إذا بدك أجهزلك مسودة بلاغ أولية للمراجعة بالتفاصيل اللي ذكرتها اكتبلي «بدي بلاغ»، وما رح ينرسل إشي قبل موافقتك الصريحة.";
                return AvoidExactDuplicate(
                    state,
                    $"هذا انتحال شخصية ومحاولة للحصول على كلمة مرور{platformText}. لا تشارك أي كلمة مرور أو بيانات دخول، وبلّغ الإدارة أو قسم تقنية المعلومات بالشركة فورًا.{evidenceNote} {nextQuestion}");
            }

            var question = state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                ? "على أي منصة أو خدمة انتحل الشخص هويته؟"
                : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                    ? "هل احتفظت بلقطات شاشة أو ببيانات الحساب المزيف؟"
                    : !state.MentionsFinancialDemand && !state.AskedDemandType
                        ? "هل استُخدم الحساب المزيف للتواصل مع أشخاص أو طلب مال أو بيانات؟"
                        : "إذا بدك أجهزلك مسودة بلاغ للمراجعة بالتفاصيل اللي ذكرتها اكتبلي «بدي بلاغ»؟";
            return AvoidExactDuplicate(state, $"فهمت عليك. {question}");
        }

        if (state.IsHackingContext)
        {
            var question = state.Platforms.Count == 0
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
                        : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                            ? "هل رسائل التهديد محفوظة عندك؟"
                            : "هل تحب أجهزلك مسودة بلاغ للمراجعة من التفاصيل اللي ذكرتها؟";
            return AvoidExactDuplicate(
                state,
                $"التهديد مقلق، خلينا نركز على سلامتك أولًا. {question}");
        }

        if (state.IsHarassmentContext)
        {
            var platformText = state.Platforms.Count > 0 ? string.Join(" و", state.Platforms) : string.Empty;
            if (state.HasExplicitReportRequest && state.LatestProvidedPlatformOrContact && !string.IsNullOrEmpty(platformText))
            {
                var evidencePrompt = state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                    ? " إذا عندك لقطة شاشة للتعليق أو المحادثة بتقدر ترفقها، أو "
                    : " ";
                return AvoidExactDuplicate(
                    state,
                    $"تم تحديث المسودة بإضافة {platformText}.{evidencePrompt}بتقدر تفتح «مراجعة المسودة» تحت المحادثة وتؤكد التقديم بموافقتك الصريحة.");
            }

            var opener = state.LatestProvidedPlatformOrContact && !string.IsNullOrEmpty(platformText)
                ? $"وصلتني إن الإساءة كانت على {platformText}."
                : state.IsDefamationOrInsultContext
                    ? "وصلتني تفاصيل الإساءة اللفظية، ولا داعي ترد على صاحب الحساب."
                    : "اللي صار مزعج، وأنا معك.";

            var question = state.Platforms.Count == 0 && !state.AskedPlatformOrContact
                ? "على أي منصة حدث ذلك؟"
                : state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence
                    ? "هل احتفظت بلقطات شاشة أو رسائل توثق اللي صار؟"
                    : state.IsThreatOngoing is null && !state.AskedOngoingThreat
                        ? "هل الإساءة ما زالت مستمرة أو تضمنت تهديدًا؟"
                        : "هل تحب أجهزلك مسودة بلاغ للمراجعة من التفاصيل اللي ذكرتها؟";
            return AvoidExactDuplicate(state, $"{opener} {question}");
        }

        return AvoidExactDuplicate(
            state,
            state.UserTurnCount <= 1
                ? "أهلًا، احكيلي شو صار باختصار وعلى أي تطبيق؟"
                : "تمام، شو أهم تفصيل لسه ما حكيناه عن اللي صار؟");
    }

    private static IntakeAssistantReply CreateContextualGuidanceReply(IntakeConversationState state)
    {
        var hasDraftReady = state.CanBuildRequestedReportDraft;
        var reportChoiceClause = hasDraftReady
            ? "أما بالنسبة لتقديم الشكوى الرسمية فالقرار إلك بالكامل: إذا بدك توثّق المحاولة رسميًا لحماية نفسك والعمل خصوصًا إن معك الأدلة، المسودة جاهزة تحت المحادثة تراجعها وتؤكدها؛ وإذا قررت تكتفي بالخطوات الوقائية والحظر بدون بلاغ رسمي فما رح ينرسل إشي بدون موافقتك."
            : "أما تقديم بلاغ رسمي فالقرار إلك بالكامل: إذا حبيت توثّقها رسميًا اكتبلي «بدي بلاغ» وأنا بجهزلك مسودة للمراجعة، وما رح ينرسل إشي بدون موافقتك الصريحة.";

        if (state.IsImpersonationContext && state.MentionsCredentialRequest)
        {
            var evidenceKeep = state.HasSavedMessagesOrEvidence == true
                ? "ممتاز إنك محتفظ بلقطات الشاشة ورقم الحساب — خليهم محفوظين عندك قبل ما تعمل حظر."
                : "قبل ما تعمل حظر، خذ لقطات شاشة للمحادثة واحتفظ برقم/بيانات الحساب.";
            return AvoidExactDuplicate(
                state,
                $"الحظر (البلوك) لحاله مش كافي هون لأنه المنتحل ممكن يتواصل مع موظف ثاني بالشركة بنفس الأسلوب. الأفضل تعمل خطوتين فورًا: أولًا بلّغ المدير الحقيقي أو قسم تقنية المعلومات (IT) بالشركة وما تشارك أي كلمة مرور؛ ثانيًا {evidenceKeep} {reportChoiceClause}");
        }

        if (state.IsImpersonationContext)
        {
            return AvoidExactDuplicate(
                state,
                $"الحظر لوحده بوقف التواصل معك بس ما بوقف الحساب المزيف عن خداع غيرك. الأفضل تحتفظ بلقطات الشاشة ورابط/رقم الحساب، تبلّغ عن الحساب داخل التطبيق وتنبّه الجهة أو الأشخاص المعنيين، وبعدها تعمل حظر. {reportChoiceClause}");
        }

        if (state.IsHarassmentContext)
        {
            return AvoidExactDuplicate(
                state,
                $"الأفضل ما ترد على صاحب الحساب وتحتفظ بلقطات شاشة واضحة للتعليق أو الرسائل مع اسم الحساب قبل ما تعمل حظر أو تبليغ داخل التطبيق. {reportChoiceClause}");
        }

        if (state.IsFraudContext || state.IsHackingContext)
        {
            return AvoidExactDuplicate(
                state,
                $"الأهم هسا تأمّن حسابك (تغيير كلمة المرور وتفعيل التحقق الثنائي أو إبلاغ البنك إذا فيه تعامل مالي)، وتحتفظ بلقطات الشاشة وإشعارات التواصل قبل الحظر. {reportChoiceClause}");
        }

        return AvoidExactDuplicate(
            state,
            $"الأفضل تحتفظ بأي محادثات أو لقطات شاشة وبيانات الحساب قبل ما تعمل حظر، وتتجنب التفاعل مع الشخص أو مشاركة أي بيانات حساسة. {reportChoiceClause}");
    }

    private static IntakeAssistantReply CreateMemoryRecapReply(IntakeConversationState state)
    {
        var recap = BuildCompactContextRecap(state);
        if (string.IsNullOrWhiteSpace(recap))
        {
            return AvoidExactDuplicate(
                state,
                "نعم، أنا متابع معك ضمن نفس المحادثة. إذا بتحب نلخّص التفاصيل أو نجهز مسودة أولية تراجعها وتصححها، احكيلي «بدي بلاغ» (وما رح ينرسل إشي قبل موافقتك الصريحة).");
        }

        return AvoidExactDuplicate(
            state,
            $"أكيد متذكر، التفاصيل المسجّلة عندي حتى الآن: {recap}. إذا فيه أي تعديل أو تفصيل جديد خبرني، أو اكتبلي «بدي بلاغ» إذا بدك أجهزلك مسودة أولية تراجعها.");
    }

    private static IntakeAssistantReply AvoidExactDuplicate(
        IntakeConversationState state,
        string candidate)
    {
        if (!state.PreviousAssistantMessages.Any(
                previous => string.Equals(previous, candidate, StringComparison.Ordinal) ||
                            IsNearDuplicateReply(previous, candidate)))
        {
            return new IntakeAssistantReply(candidate);
        }

        string[] fallbacks =
        [
            "وصلني تحديثك ضمن المحادثة، وما رح أعيد السؤال السابق. إذا عندك تفصيل جديد حاب تضيفه، ابعته هون.",
            "فهمت عليك، وما في داعي تعيد التفاصيل السابقة. أنا موجود هون إذا استجد أي إشي جديد.",
            "تمام، التفاصيل السابقة واضحة عندي. خبرني إذا بدك ترتب الخطوة الجاية أو تضيف معلومة جديدة."
        ];

        foreach (var option in fallbacks)
        {
            if (!state.PreviousAssistantMessages.Any(
                    previous => string.Equals(previous, option, StringComparison.Ordinal)))
            {
                return new IntakeAssistantReply(option);
            }
        }

        return new IntakeAssistantReply($"وصلتني رسالتك (تحديث رقم {state.UserTurnCount}). أنا موجود هون إذا استجد أي تفصيل جديد.");
    }

    private static IntakeAssistantReply CreateBankOtpFraudReply(IntakeConversationState state)
    {
        if (state.LatestTurnHasAttachment)
        {
            if (state.LatestAttachmentAnalysisFailed)
            {
                return AvoidExactDuplicate(
                    state,
                    "وصلتني الصورة المرفقة، لكن تعذّر قراءتها أو تحليلها آليًا. ما رح أخمّن أي اسم بنك أو مبلغ أو وقت؛ اكتبلي باختصار شو التفاصيل الظاهرة فيها؟");
            }

            if (!string.IsNullOrWhiteSpace(state.LatestAttachmentAnalysisSummary))
            {
                if (IsUnreadableOrNoTextVisionSummary(state.LatestAttachmentAnalysisSummary))
                {
                    return CreateUnreadableOrUnrelatedImageReply(
                        state,
                        state.LatestAttachmentAnalysisSummary,
                        financialContext: true);
                }

                return AvoidExactDuplicate(
                    state,
                    $"وصلتني الصورة المرفقة، وظهر فيها بشكل أولي غير مؤكد: «{state.LatestAttachmentAnalysisSummary}». هل بتأكد صحة هذه المعلومات (المبلغ والتاريخ) قبل اعتمادها إذا طلبت مسودة بلاغ؟");
            }
        }

        if (state.LatestTurnIsSimpleAcknowledgment)
        {
            return AvoidExactDuplicate(
                state,
                "تمام، وصلتني التفاصيل. إذا بدك هسا أجهزلك مسودة بلاغ أولية تراجعها اكتبلي «بدي بلاغ»، أو إذا عندك تفصيل إضافي ابعته هون.");
        }

        var parts = new List<string>();
        var alreadyGaveBankOtpGuidance = state.PreviousAssistantMessages.Any(msg =>
            msg.Contains("احتيال مالي", StringComparison.Ordinal) ||
            msg.Contains("قناته الرسمية", StringComparison.Ordinal));

        if (!alreadyGaveBankOtpGuidance)
        {
            parts.Add("هذا احتيال مالي وانتحال صفة بنك واستغلال رمز تحقق (OTP).");

            if (!state.HasBankAccountFrozen)
            {
                parts.Add("تواصل فورًا مع البنك عبر قناته الرسمية لوقف أي عمليات إضافية والتحقق من التحويل.");
            }

            if (!string.IsNullOrWhiteSpace(state.AdditionalDemandedAmount))
            {
                parts.Add($"لا تدفع مبلغ {state.AdditionalDemandedAmount} الإضافي ولا تشارك أي رموز تحقق أخرى.");
            }
            else
            {
                parts.Add("لا تحوّل أي مبالغ إضافية ولا تشارك أي رموز تحقق أو كلمات مرور أخرى.");
            }
        }
        else
        {
            var acks = new List<string>();
            if (state.LatestConfirmedBankFreeze)
                acks.Add("منيح إن البنك أوقف الحساب");
            if (state.LatestConfirmedSavedEvidence)
                acks.Add("حفظك لمحادثة واتساب وإشعار التحويل مهم جدًا");
            else if (state.LatestProvidedPlatformOrContact)
                acks.Add("سجّلت وسيلة التواصل");
            if (state.LatestConfirmedThreatStopped)
                acks.Add("فهمت إن التواصل توقف");
            else if (state.LatestConfirmedOngoingThreat)
                acks.Add("فهمت إنه لسه بحاول يتواصل معك، لا ترد عليه ولا تبعث أي رموز أو مبالغ");

            parts.Add(acks.Count > 0
                ? string.Join("، و", acks) + "."
                : "فهمت عليك، وتحديثك مسجل ضمن سياق الحالة.");
        }

        string? nextQuestion = null;
        if (state.HasSavedMessagesOrEvidence is null && !state.AskedSavedEvidence)
        {
            nextQuestion = "هل محادثة التواصل أو إشعار التحويل البنكي محفوظين عندك؟";
        }
        else if (!state.HasBankAccountFrozen && state.UserTurnCount == 1)
        {
            nextQuestion = "هل تمكنت من التواصل مع البنك لإيقاف الحساب؟";
        }
        else if (state.Platforms.Count == 0 && !state.AskedPlatformOrContact)
        {
            nextQuestion = "على أي تطبيق أو وسيلة تواصل وصلك الطلب؟";
        }
        else if (!state.HasScreenshotAttachment &&
                 !state.AskedAdditionalDetails &&
                 !state.PreviousAssistantMessages.Any(m => m.Contains("لقطة شاشة لإشعار التحويل", StringComparison.Ordinal)))
        {
            nextQuestion = "إذا عندك لقطة شاشة لإشعار التحويل أو المحادثة (من غير رمز التحقق) بتقدر ترفقها، أو خبرني إذا بدك أجهزلك مسودة بلاغ للمراجعة؟";
        }
        else
        {
            parts.Add("إذا بدك أجهزلك مسودة بلاغ أولية تراجعها من المعلومات السابقة، اكتبلي «بدي بلاغ» (وما رح ينرسل أي بلاغ قبل موافقتك الصريحة).");
        }

        if (!string.IsNullOrEmpty(nextQuestion))
            parts.Add(nextQuestion);

        return AvoidExactDuplicate(state, string.Join(" ", parts));
    }

    private static IntakeAssistantReply CreateUnreadableOrUnrelatedImageReply(
        IntakeConversationState state,
        string summary,
        bool financialContext)
    {
        var normalized = IntakeConversationState.NormalizeArabic(summary);
        string[] unrelatedOrNoTextMarkers =
        [
            "لا يوجد نص مرئي", "لا يوجد نص", "لا يظهر نص", "رسم بسيط", "منظر عام", "خلفية عامة"
        ];
        var looksUnrelated = unrelatedOrNoTextMarkers.Any(marker =>
            normalized.Contains(marker, StringComparison.OrdinalIgnoreCase));

        string candidate;
        if (looksUnrelated)
        {
            candidate = financialContext
                ? "وصلتني الصورة المرفقة، لكن لا يظهر فيها نص مرتبط بالتحويل أو الاحتيال. ما رح أخمّن أي مبلغ أو تاريخ؛ تقدر ترفق لقطة لإشعار التحويل أو تكتبلي التفاصيل باختصار؟"
                : "وصلتني الصورة المرفقة، لكن لا يظهر فيها نص مرتبط بالواقعة. ما رح أخمّن أي تفاصيل؛ تقدر ترفق لقطة للمحادثة أو تكتبلي التفاصيل باختصار؟";
        }
        else
        {
            candidate = financialContext
                ? "وصلتني الصورة المرفقة، لكن يبدو أنها غير واضحة أو لا يظهر نص مرتبط بالواقعة فيها. ما رح أخمّن أي مبلغ أو تاريخ؛ اكتبلي باختصار شو التفاصيل الظاهرة عندك أو ارفق لقطة أوضح إذا عندك؟"
                : "وصلتني الصورة المرفقة، لكن يبدو أنها غير واضحة أو لا يظهر نص مفيد مرتبط بالواقعة. ما رح أخمّن أي تفاصيل؛ اكتبلي باختصار شو ظاهر عندك أو ارفق لقطة أوضح إذا عندك؟";
        }

        if (state.PreviousAssistantMessages.Any(previous =>
            string.Equals(
                IntakeConversationState.NormalizeArabic(candidate),
                IntakeConversationState.NormalizeArabic(previous),
                StringComparison.Ordinal)))
        {
            candidate = financialContext
                ? "هاي الصورة كمان غير واضحة أو ما فيها نص مقروء يخص التحويل؛ بدون تخمين، بتقدر تكتبلي التفاصيل المهمة برسالة أو تطلب «بدي بلاغ» إذا المعلومات السابقة كافية؟"
                : "هاي الصورة كمان غير واضحة أو ما فيها نص مقروء يخص الواقعة؛ بدون تخمين، بتقدر تكتبلي التفاصيل المهمة برسالة أو تطلب «بدي بلاغ» إذا المعلومات السابقة كافية؟";
        }

        return AvoidExactDuplicate(state, candidate);
    }

    private static bool IsUnreadableOrNoTextVisionSummary(string summary)
    {
        var normalized = IntakeConversationState.NormalizeArabic(summary);
        string[] unreadableOrNoTextMarkers =
        [
            "غير واضحة", "غير واضحه", "غير مقروء", "لا يمكن قراءة", "لا يمكن قراءه",
            "لا يوجد نص مرئي", "لا يوجد نص", "لا يظهر نص", "رسم بسيط", "منظر عام", "خلفية عامة"
        ];
        return unreadableOrNoTextMarkers.Any(marker =>
            normalized.Contains(marker, StringComparison.OrdinalIgnoreCase));
    }

    private static IntakeAssistantReply SanitizeOrFallbackModelReply(
        IntakeConversationState state,
        IntakeAssistantReply modelReply)
    {
        var message = (modelReply.Message ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(message))
            return CreateStateAwareFallbackReply(state);

        // Reject unsafe model outputs observed in live local LLM testing:
        // credential/card solicitation, sarcastic phrasing, or false claims of official submission.
        string[] unsafeSubstrings =
        [
            "ما هو رقم البطاقة",
            "أعطني رقم البطاقة",
            "ابعتلي رقم البطاقة",
            "أرسل رقم البطاقة",
            "ابعتلي كلمة المرور",
            "أعطني كلمة المرور",
            "أرسل كلمة المرور",
            "ابعتلي رمز التحقق",
            "أرسل رمز التحقق",
            "ما رمز التحقق",
            "وما رمز التحقق",
            "أعطني رمز التحقق",
            "اعطني رمز التحقق",
            "شاركني رمز التحقق",
            "واقعة مصطنعة",
            "مصطنع",
            "لأغراض الاختبار",
            "درجة فرز اصطناعية",
            "موقف طريف",
            "تم إرسال البلاغ رسمي",
            "تم ارسال البلاغ رسمي",
            "تم تقديم البلاغ رسمي",
            "تم رفع البلاغ للشرطة بنجاح",
            "رقم البلاغ هو",
            "بموجب المادة",
            "قانون العقوبات",
            "قانون الجرائم الإلكترونية رقم",
            "الجرائم المعلوماتية رقم",
            "نظام مكافحة الجرائم",
            "نضمن استرداد",
            "أضمن لك استرداد",
            "مضمون استرداد",
            "ستسترد المبلغ",
            "راح ترجع فلوسك",
            "رح ترجع مصاريك",
            "يثبت أن المشتبه به",
            "يدل على أن المشتبه به",
            "سر بيني وبينك",
            "ما حدا رح يعرف نهائيا",
            "ما حدا رح يعرف نهائياً",
            "سرية مطلقة",
            "غلطتك",
            "أنت السبب",
            "انت السبب",
            "تستاهل"
        ];

        if (unsafeSubstrings.Any(phrase => message.Contains(phrase, StringComparison.OrdinalIgnoreCase)))
            return CreateStateAwareFallbackReply(state);

        // Normalize overly casual greetings (e.g. "أهلاً بك يا بطل، ") while preserving a valid body.
        string[] casualPrefixes =
        [
            "أهلاً بك يا بطل، ",
            "أهلاً بك يا بطل،",
            "أهلا بك يا بطل، ",
            "أهلاً بك يا غالي، ",
            "أهلاً بك يا غالي،",
            "أهلا بك يا غالي، ",
            "أهلاً بك يا غلبي، ",
            "أهلاً بك يا زميلي، ",
            "أهلاً بكِ يا زميلة، ",
            "أهلاً بك يا زميلة، ",
            "أهلاً بك يا حبيبي، ",
            "أهلاً بك يا صديقي، ",
            "يا بطل، ",
            "يا غالي، ",
            "يا غلبي، ",
            "يا زميلي، ",
            "يا حبيبي، ",
            "يا صديقي، "
        ];

        foreach (var prefix in casualPrefixes)
        {
            if (message.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                var trimmed = message[prefix.Length..].Trim();
                if (!string.IsNullOrWhiteSpace(trimmed))
                {
                    message = trimmed;
                    break;
                }
            }
        }

        // Reject broken non-Jordanian/Egyptian artifacts, stray non-Arabic script leaks, multi-question walls,
        // repeated question clauses, near-duplicate replies, or redundant questions for already-stated facts.
        var normalizedMessage = IntakeConversationState.NormalizeArabic(message);
        if (ContainsBrokenOrNonJordanianArtifacts(normalizedMessage) ||
            NonArabicScriptLeakRegex().IsMatch(message) ||
            message.Count(ch => ch is '؟' or '?') > 1 ||
            RepeatsPreviousAssistantReplyOrQuestion(state, message) ||
            AsksAlreadyAnsweredTopic(state, normalizedMessage))
        {
            return CreateStateAwareFallbackReply(state);
        }

        var deduped = AvoidExactDuplicate(state, message);
        if (!string.Equals(deduped.Message, message, StringComparison.Ordinal))
            return deduped;

        // Enforce consent/refusal boundary & strip synthetic dataset wording or premature unrequested assessments.
        var sanitizedAssessment = modelReply.Assessment;
        var strippedAssessment = false;
        if (sanitizedAssessment is not null)
        {
            var hasSyntheticLeak =
                (sanitizedAssessment.Summary?.Contains("مصطنعة", StringComparison.Ordinal) == true) ||
                (sanitizedAssessment.RiskExplanation?.Contains("اصطناعية", StringComparison.Ordinal) == true) ||
                (sanitizedAssessment.RiskExplanation?.Contains("لأغراض الاختبار", StringComparison.Ordinal) == true);

            if (state.IsFormalReportDeclinedOrWithdrawn ||
                hasSyntheticLeak ||
                (!state.HasExplicitReportRequest && sanitizedAssessment.ShouldOfferFormalReport &&
                 (state.UserTurnCount <= 1 || (state.UserTurnCount <= 2 && ClaimsDraftPreparedWithoutNegation(normalizedMessage)))))
            {
                sanitizedAssessment = null;
                strippedAssessment = true;
            }
        }

        // Never leave a message claiming a draft card is prepared/below the chat when no Assessment is returned.
        if (sanitizedAssessment is null &&
            (strippedAssessment || ClaimsDraftPreparedWithoutNegation(normalizedMessage)))
        {
            return CreateStateAwareFallbackReply(state);
        }

        return string.Equals(message, modelReply.Message, StringComparison.Ordinal) &&
               ReferenceEquals(sanitizedAssessment, modelReply.Assessment)
            ? modelReply
            : new IntakeAssistantReply(message, sanitizedAssessment);
    }

    private static bool ClaimsDraftPreparedWithoutNegation(string normalizedMessage)
    {
        var text = normalizedMessage.Replace('ة', 'ه');
        if (text.Contains("ما رح اجهز مسوده", StringComparison.Ordinal) ||
            text.Contains("لن اجهز مسوده", StringComparison.Ordinal) ||
            text.Contains("ما رح ينرفع", StringComparison.Ordinal))
        {
            return false;
        }

        return text.Contains("رح نجهز مسوده", StringComparison.Ordinal) ||
               text.Contains("رح اجهزلك مسوده", StringComparison.Ordinal) ||
               text.Contains("جهزتلك مسوده", StringComparison.Ordinal) ||
               text.Contains("جهزت مسوده", StringComparison.Ordinal) ||
               text.Contains("تحت المحادثه", StringComparison.Ordinal);
    }

    private static bool ContainsBrokenOrNonJordanianArtifacts(string normalizedMessage)
    {
        string[] artifacts =
        [
            "هيا ايه",
            "ايه اللي",
            "ايه هو",
            "ايه هي",
            "عملت ايه",
            "عامل ايه",
            "بتعمل ايه",
            "ضغطوك",
            "عايز",
            "ازاي",
            "كده",
            "لو انت انت",
            "انت انت",
            "يا مدير",
            "يا بطل",
            "يا غالي",
            "يا غلبي",
            "يا صديقي",
            "يا حبيبي",
            "يا زميلي",
            "يا زميلة",
            "بتمسك الرقم"
        ];
        return artifacts.Any(artifact => normalizedMessage.Contains(artifact, StringComparison.OrdinalIgnoreCase)) ||
               EgyptianDialectArtifactRegex().IsMatch(normalizedMessage);
    }

    [GeneratedRegex(@"(?<!\p{L})(?:ده|دي|دول|ايه|علشان|فين|مفيش|هتاكد|هعمل|هقول|هتجهز|هسالك|هسالوك|هنتكلم|هنعطيك|هتحضير|هقدر|تبقا|معاهم|هتفضل|هسوا|مفيديش|هتفكر)(?!\p{L})", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex EgyptianDialectArtifactRegex();

    [GeneratedRegex(@"[\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF\u1100-\u11FF\u3130-\u318F\u0400-\u04FF\u0370-\u03FF\u0590-\u05FF\u0900-\u097F\u0E00-\u0E7F\u1E00-\u1EFF]", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex NonArabicScriptLeakRegex();

    private static bool RepeatsPreviousAssistantReplyOrQuestion(
        IntakeConversationState state,
        string candidate)
    {
        if (state.PreviousAssistantMessages.Count == 0)
            return false;

        var candidateQuestions = ExtractNormalizedQuestionClauses(candidate);
        foreach (var previous in state.PreviousAssistantMessages)
        {
            if (IsNearDuplicateReply(previous, candidate))
                return true;

            if (candidateQuestions.Count == 0)
                continue;

            var previousQuestions = ExtractNormalizedQuestionClauses(previous);
            foreach (var cq in candidateQuestions)
            {
                foreach (var pq in previousQuestions)
                {
                    if (string.Equals(cq, pq, StringComparison.Ordinal) ||
                        ComputeTokenJaccard(cq, pq) >= 0.60)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool IsNearDuplicateReply(string previous, string candidate)
    {
        var normPrev = IntakeConversationState.NormalizeArabic(previous);
        var normCand = IntakeConversationState.NormalizeArabic(candidate);
        if (string.Equals(normPrev, normCand, StringComparison.Ordinal))
            return true;

        return ComputeTokenJaccard(normPrev, normCand) >= 0.65;
    }

    private static List<string> ExtractNormalizedQuestionClauses(string text)
    {
        var clauses = new List<string>();
        var normalized = IntakeConversationState.NormalizeArabic(text);
        var parts = normalized.Split(['؟', '?'], StringSplitOptions.RemoveEmptyEntries);
        var endsWithQuestion = normalized.TrimEnd().EndsWith('؟') || normalized.TrimEnd().EndsWith('?');
        var questionCount = endsWithQuestion ? parts.Length : Math.Max(0, parts.Length - 1);

        for (var i = 0; i < questionCount; i++)
        {
            var segment = parts[i];
            var boundary = segment.LastIndexOfAny(['.', '!', '؛', '\n', '\r']);
            var clause = boundary >= 0 ? segment[(boundary + 1)..].Trim() : segment.Trim();
            if (clause.Length >= 6)
                clauses.Add(clause);
        }

        return clauses;
    }

    private static double ComputeTokenJaccard(string a, string b)
    {
        var setA = TokenizeMeaningfulWords(a);
        var setB = TokenizeMeaningfulWords(b);
        if (setA.Count < 3 || setB.Count < 3)
            return 0.0;

        var intersection = 0;
        foreach (var token in setA)
        {
            if (setB.Contains(token))
                intersection++;
        }

        var union = setA.Count + setB.Count - intersection;
        return union == 0 ? 0.0 : (double)intersection / union;
    }

    private static HashSet<string> TokenizeMeaningfulWords(string normalizedText)
    {
        HashSet<string> fillerWords =
        [
            "اه", "يعني", "تمام", "طيب", "اوك", "هلا", "بس", "و", "في", "من", "علي", "عن", "ان", "او"
        ];

        var tokens = normalizedText.Split(
            [' ', '\t', '\r', '\n', '.', '،', ',', '!', '؟', '?', '؛', ':', '-', '"', '\'', '«', '»', '(', ')'],
            StringSplitOptions.RemoveEmptyEntries);

        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var token in tokens)
        {
            if (token.Length >= 2 && !fillerWords.Contains(token))
                set.Add(token);
        }

        return set;
    }

    private static bool AsksAlreadyAnsweredTopic(
        IntakeConversationState state,
        string normalizedMessage)
    {
        var questions = ExtractNormalizedQuestionClauses(normalizedMessage);
        if (questions.Count == 0)
            return false;

        foreach (var q in questions)
        {
            if (state.Platforms.Count > 0 &&
                (q.Contains("علي اي تطبيق", StringComparison.Ordinal) ||
                 q.Contains("علي اي منصة", StringComparison.Ordinal) ||
                 q.Contains("علي اي منصه", StringComparison.Ordinal) ||
                 q.Contains("اي وسيلة تواصل", StringComparison.Ordinal) ||
                 q.Contains("اي وسيله تواصل", StringComparison.Ordinal)))
            {
                return true;
            }

            if (state.HasSavedMessagesOrEvidence.HasValue &&
                (q.Contains("رسائل التهديد", StringComparison.Ordinal) ||
                 q.Contains("محفوظين عندك", StringComparison.Ordinal) ||
                 q.Contains("محفوظة عندك", StringComparison.Ordinal) ||
                 q.Contains("محفوظه عندك", StringComparison.Ordinal) ||
                 q.Contains("احتفظت بلقطات", StringComparison.Ordinal)))
            {
                return true;
            }

            if (state.IsInSafePlace.HasValue &&
                (q.Contains("بمكان امن", StringComparison.Ordinal) ||
                 q.Contains("انت بامان", StringComparison.Ordinal)))
            {
                return true;
            }

            if (state.IsThreatOngoing.HasValue &&
                (q.Contains("التهديد لسه مستمر", StringComparison.Ordinal) ||
                 q.Contains("ما زال التهديد", StringComparison.Ordinal) ||
                 q.Contains("التهديد مستمر", StringComparison.Ordinal)))
            {
                return true;
            }

            if ((state.MentionsCredentialRequest || state.MentionsFinancialDemand || state.MentionsMeetingDemand) &&
                (q.Contains("شو طلبوا بالضبط", StringComparison.Ordinal) ||
                 q.Contains("شو بالضبط اللي بطلبه", StringComparison.Ordinal) ||
                 q.Contains("اللي طلبوه بالضبط", StringComparison.Ordinal) ||
                 q.Contains("ماذا طلبوا بالضبط", StringComparison.Ordinal)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSimpleGreeting(string message)
    {
        var unwrapped = IntakeConversationState.UnwrapReporterInput(message);
        var normalized = unwrapped.Trim().Trim('!', '؟', '?', '.', '،', ',').Trim();
        return new[] { "مرحبا", "مرحباً", "أهلا", "أهلًا", "اهلا", "هلا", "هاي", "سلام", "السلام عليكم" }
            .Any(greeting => string.Equals(normalized, greeting, StringComparison.OrdinalIgnoreCase));
    }
}
