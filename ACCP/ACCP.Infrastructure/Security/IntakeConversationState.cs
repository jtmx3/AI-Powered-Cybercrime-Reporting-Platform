using System.Text;
using System.Text.RegularExpressions;
using ACCP.Application.Chat;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Per-call, stateless-across-requests structured memory extracted directly from
/// a single persisted conversation's messages. Never stores cross-session state
/// and never copies raw PII (phone numbers, IDs, emails) into summaries.
/// </summary>
public sealed partial class IntakeConversationState
{
    public const string ImageAnalysisFailedMarker = "[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً";
    public const string ImageAnalysisSucceededMarker = "[تحليل آلي غير مؤكد للصورة";

    private const string UntrustedOpen = "<untrusted_reporter_input>";
    private const string UntrustedClose = "</untrusted_reporter_input>";

    private static readonly string[] ImmediateDangerMarkers =
        ["قتل", "سلاح", "رح يعتدي", "اعتداء مباشر", "خطر مباشر", "يلاحقني", "عند باب البيت"];

    private static readonly string[] IntimateImageMarkers =
        ["صور", "صورة", "صوري", "عاري", "عاريه", "عارية", "حميمة", "حميمه", "مقطع خاص", "فيديو خاص"];

    private static readonly string[] ThreatMarkers =
        ["هدد", "بهدد", "تهديد", "نشر", "ينشر", "يفضح", "ابتزاز", "blackmail"];

    private static readonly string[] PublishingThreatMarkers =
        ["نشر", "ينشر", "انشر", "فضح", "يفضح", "نشرهم", "ينشرهم", "نشر صوري", "نشر صور"];

    private static readonly string[] MeetingMarkers =
        ["فندق", "نتلاقى", "نتقابل", "نلتقي", "لقاء", "موعد"];

    private static readonly string[] FinancialDemandMarkers =
    [
        "فلوس", "مصاري", "مال", "مبلغ", "ادفع", "ادفعلو", "ادفعله", "اعطيه مصاري",
        "تحويل", "دينار", "دنانير", "دولار", "ريال", "جنيه", "ليرة",
        "كاش", "كليك", "cliq"
    ];

    private static readonly string[] MinorMarkers =
    [
        "قاصر", "قاصرة", "قاصره", "تحت 18", "اقل من 18", "underage", "minor",
        "بالمدرسة", "بالمدرسه", "طالبة مدرسة", "طالب مدرسة"
    ];

    private static readonly string[] SafePlacePositiveMarkers =
    [
        "انا بالبيت", "بالبيت", "انا بالمنزل", "بالمنزل", "في البيت", "في المنزل",
        "نعم بالبيت", "نعم بالمنزل", "بمكان امن", "مكان امن", "انا بامان", "بامان هسا",
        "بامان الان", "بامان"
    ];

    private static readonly string[] SafePlaceNegativeMarkers =
    [
        "مش بمكان امن", "مو بمكان امن", "لست بامان", "مش بامان", "ما انا بامان",
        "لا مش بامان", "في خطر", "قريب مني هسا", "برا البيت وخايف"
    ];

    private static readonly string[] OngoingThreatPositiveMarkers =
    [
        "مستمر", "لسه بهدد", "لسا بهدد", "ما زال", "بعده بهدد", "بعدو بهدد",
        "رجع تواصل", "قاعد بهدد", "لسه قائم", "تهديد قائم", "كل يوم بهدد",
        "ببعتلي", "يبعتلي", "هيو ببعتلي", "هيو يبعتلي", "بتواصل معي", "يتواصل معي",
        "بعده ببعت", "بعدو ببعت", "لسه ببعت", "لسا ببعت"
    ];

    private static readonly string[] OngoingThreatNegativeMarkers =
    [
        "توقف", "وقف التهديد", "ما رجع تواصل", "انتهى التهديد"
    ];

    private static readonly string[] NotReplyingMarkers =
        ["ما برد عليه", "ما رديت عليه", "ما برد", "ما رديت", "طنشته", "طنشتو"];

    private static readonly string[] SavedEvidenceMarkers =
    [
        "عندي الرسائل", "الرسائل عندي", "محفوظين", "محفوظة", "محفوظه",
        "معي الرسائل", "صورت الشاشة", "صورت الشاشه", "سكرين", "screenshot",
        "لقطة شاشة", "لقطه شاشه", "عندي رقم", "عندي حساب", "معي رقمه", "معي رقمو"
    ];

    private static readonly string[] PerpetratorPhoneMarkers =
    [
        "رقم تلفون", "رقم تليفون", "رقم هاتف", "رقمه", "رقمو", "رقم جوال",
        "رقم موبايله", "رقم موبايلو", "[redacted_phone]"
    ];

    private static readonly string[] PerpetratorAccountMarkers =
    [
        "حسابه", "حسابو", "رابط الحساب", "اسم الحساب", "يوزر", "صفحته", "صفحتو"
    ];

    private static readonly string[] NoSupportMarkers =
    [
        "ما بوثق بحد", "ما بثق بحد", "ما بوثق بحدا", "ما بثق بحدا",
        "ما بوثق باي حدا", "ما بثق باي حدا", "ما راح احكي لاي حد",
        "ما راح احكي لحد", "ما رح احكي لحدا", "ما راح احكي لحدا",
        "ما بدي احكي لحدا", "ما بدي احكي لحد", "مش راح احكي لحدا",
        "مش رح احكي لحدا", "ما راح احكي لاي حدا"
    ];

    private static readonly string[] FamilyFearMarkers =
    [
        "ما بثق", "ما بوثق", "بخاف", "خايف", "خايفة", "خايفه",
        "اهلي", "قريبي", "قريبتي"
    ];

    private static readonly string[] AlreadyAnsweredMarkers =
    [
        "حكتلك فوق", "حكيتلك فوق", "حكت لك فوق", "حكيت لك فوق",
        "قلتلك فوق", "قلت لك فوق", "حكتلك", "حكيتلك", "حكت لك",
        "حكيت لك", "قلتلك", "قلت لك", "جاوبتك", "جاوبت فوق"
    ];

    private static readonly string[] AskForStepsMarkers =
        ["شو اعمل", "ماذا افعل", "كيف اتصرف", "شو اسوي", "شو الحل"];

    private static readonly string[] PaidMoneyPositiveMarkers =
        ["دفعت", "حولت", "بعتتلو فلوس", "بعتله مصاري", "دفعتلو", "دفعتله"];

    private static readonly string[] PaidMoneyNegativeMarkers =
    [
        "ما دفعت", "لم ادفع", "مش دافع", "مش دافعة", "مش دافعه",
        "لسه ما دفعت", "لسا ما دفعت", "ما حولت", "لم احول", "لا ما دفعت"
    ];

    private static readonly string[] ShortAffirmativeTokens =
        ["نعم", "اه", "ايوة", "ايوا", "ايوه", "صح", "اكيد", "طبعا", "موجود", "موجودين", "عندي", "بلى"];

    private static readonly string[] ShortNegativeTokens =
        ["لا", "لسه", "لسا", "للحين لا", "ما في", "مافي", "مافيش", "مفيش", "لا ما"];

    private static readonly string[] SimpleAcknowledgmentTokens =
        ["حاضر", "تمام", "ماشي", "طيب", "اوك", "اوكي", "ok", "فهمت", "شكرا", "يسلمو", "الله يعطيك العافية", "الله يعطيك العافيه"];

    private static readonly string[] NoMoreDetailsPhrases =
    [
        "مافي", "ما في", "مافيش", "مفيش",
        "ما في اي اضافة", "ما في اي اضافه", "مافي اي اضافة", "مافي اي اضافه",
        "ما في اضافة", "ما في اضافه", "مافي اضافة", "مافي اضافه",
        "ما عندي اضافة", "ما عندي اضافه", "ما عندي اي اضافة", "ما عندي اي اضافه",
        "ما عندي اشي", "ما عندي شي", "ما في اشي", "ما في شي", "مافي اشي", "مافي شي",
        "لا شي", "لا شيء", "لا ما في", "لا مافي", "بس هيك", "هيك بس", "خلص ما في", "لا شكرا"
    ];

    private static readonly string[] ConsentTokens =
        ["موافق", "موافقة", "موافقه", "مواتفق", "مواتفقة", "مواتفقه", "اوافق", "موافك", "موفاق"];

    private static readonly (string Canonical, string[] Keywords)[] PlatformCatalog =
    [
        ("واتساب", ["واتساب", "واتس اب", "واتس ايب", "واتس", "وتساب", "وتس اب", "whatsapp"]),
        ("إنستغرام", ["انستا", "انستغرام", "انستقرام", "instagram"]),
        ("سناب شات", ["سناب", "snapchat"]),
        ("تيك توك", ["تيك توك", "تيكتوك", "tiktok"]),
        ("فيسبوك", ["فيسبوك", "فيس بوك", "مسنجر", "ماسنجر", "facebook", "messenger"]),
        ("تليغرام", ["تليغرام", "تيليجرام", "تلجرام", "telegram"]),
        ("إكس / تويتر", ["تويتر", "twitter"])
    ];

    public int UserTurnCount { get; private set; }
    public string LatestUserMessageRaw { get; private set; } = string.Empty;
    public string LatestUserMessageNormalized { get; private set; } = string.Empty;
    public IReadOnlyList<string> PreviousAssistantMessages => _previousAssistantMessages;

    public int? ReporterAge { get; private set; }
    public int? OtherPartyAge { get; private set; }
    public bool IsMinor { get; private set; }
    public string? Relationship { get; private set; }

    public bool IsImmediatePhysicalDanger { get; private set; }
    public bool HasIntimateImageMention { get; private set; }
    public bool FirstImageMentionInLatestTurn { get; private set; }
    public bool HasThreatMention { get; private set; }
    public bool MentionsPublishingThreat { get; private set; }
    public bool HasSexualImageThreat => HasIntimateImageMention && HasThreatMention;

    public bool MentionsMeetingDemand { get; private set; }
    public bool FirstMeetingMentionInLatestTurn { get; private set; }
    public bool MentionsFinancialDemand { get; private set; }
    public string? DemandedAmount { get; private set; }
    public bool? HasPaidMoney { get; private set; }

    public bool? IsInSafePlace { get; private set; }
    public bool? IsThreatOngoing { get; private set; }
    public bool? HasSavedMessagesOrEvidence { get; private set; }
    public bool HasPerpetratorPhone { get; private set; }
    public bool HasPerpetratorAccount { get; private set; }
    public IReadOnlyList<string> Platforms => _platforms;

    public bool HasScreenshotAttachment { get; private set; }
    public bool LatestTurnHasAttachment { get; private set; }
    public string? LatestAttachmentFileName { get; private set; }
    public bool LatestAttachmentAnalysisFailed { get; private set; }
    public string? LatestAttachmentAnalysisSummary { get; private set; }

    public bool RefusesSupport { get; private set; }
    public bool LatestRefusesSupport { get; private set; }
    public bool LatestExpressesFamilyFear { get; private set; }
    public bool LatestAsksForSteps { get; private set; }
    public bool LatestMentionsCurrentThreat { get; private set; }
    public bool LatestTurnIsAlreadyAnswered { get; private set; }

    public bool LatestConfirmedSafety { get; private set; }
    public bool LatestConfirmedMoneyDemand { get; private set; }
    public bool LatestConfirmedOngoingThreat { get; private set; }
    public bool LatestUserNotReplyingToPerpetrator { get; private set; }
    public bool LatestProvidedPlatformOrContact { get; private set; }
    public bool LatestAnsweredPaidMoney { get; private set; }
    public bool LatestConfirmedSavedEvidence { get; private set; }

    public bool LatestTurnIsSimpleAcknowledgment { get; private set; }
    public bool LatestTurnDeclinesMoreDetails { get; private set; }
    public bool HasDeclinedMoreDetailsEarlier { get; private set; }
    public bool LatestTurnIsAmbiguousConsent { get; private set; }
    public bool LatestTurnConsentHasTypoOrPushback { get; private set; }
    public string? LatestConsentWordRaw { get; private set; }

    public bool AskedSafety { get; private set; }
    public bool AskedDemandType { get; private set; }
    public bool AskedPaidMoney { get; private set; }
    public bool AskedOngoingThreat { get; private set; }
    public bool AskedPlatformOrContact { get; private set; }
    public bool AskedSavedEvidence { get; private set; }
    public bool AskedProximity { get; private set; }
    public bool AskedTrustedPerson { get; private set; }
    public bool AskedAdditionalDetails { get; private set; }

    public bool IsFraudContext { get; private set; }
    public bool IsImpersonationContext { get; private set; }
    public bool IsHackingContext { get; private set; }
    public bool IsHarassmentContext { get; private set; }
    public bool IsGeneralBlackmailContext { get; private set; }
    public bool IsGeneralThreatContext { get; private set; }

    public bool HasExtractedFacts =>
        ReporterAge.HasValue ||
        OtherPartyAge.HasValue ||
        IsMinor ||
        !string.IsNullOrEmpty(Relationship) ||
        IsImmediatePhysicalDanger ||
        HasSexualImageThreat ||
        MentionsPublishingThreat ||
        MentionsMeetingDemand ||
        MentionsFinancialDemand ||
        !string.IsNullOrEmpty(DemandedAmount) ||
        HasPaidMoney.HasValue ||
        IsInSafePlace.HasValue ||
        IsThreatOngoing.HasValue ||
        HasSavedMessagesOrEvidence.HasValue ||
        HasPerpetratorPhone ||
        HasPerpetratorAccount ||
        _platforms.Count > 0 ||
        HasScreenshotAttachment ||
        RefusesSupport ||
        IsFraudContext ||
        IsImpersonationContext ||
        IsHackingContext ||
        IsHarassmentContext ||
        IsGeneralBlackmailContext ||
        IsGeneralThreatContext;

    private readonly List<string> _platforms = [];
    private readonly List<string> _previousAssistantMessages = [];

    private enum QuestionTopic
    {
        None,
        Safety,
        DemandType,
        PaidMoney,
        OngoingThreat,
        PlatformOrContact,
        SavedEvidence,
        Proximity,
        TrustedPerson,
        AdditionalDetails
    }

    public static IntakeConversationState Extract(IReadOnlyList<IntakeChatMessage> conversation)
    {
        ArgumentNullException.ThrowIfNull(conversation);
        var state = new IntakeConversationState();

        var lastAssistantTopic = QuestionTopic.None;
        var lastAssistantOfferedFormalReport = false;
        var userIndex = 0;
        var totalUsers = conversation.Count(m => m.Role == IntakeChatRole.User);

        foreach (var message in conversation)
        {
            if (message.Role == IntakeChatRole.Assistant)
            {
                var assistantText = (message.Content ?? string.Empty).Trim();
                if (assistantText.Length > 0)
                    state._previousAssistantMessages.Add(assistantText);

                var normalizedAssistant = NormalizeArabic(assistantText);
                lastAssistantTopic = ClassifyAssistantQuestion(normalizedAssistant);
                RecordAskedTopic(state, lastAssistantTopic);
                lastAssistantOfferedFormalReport = HasExplicitFormalReportOffer(normalizedAssistant);
                continue;
            }

            userIndex++;
            var isLatest = userIndex == totalUsers;
            state.UserTurnCount++;

            var unwrapped = UnwrapReporterInput(message.Content ?? string.Empty);
            var (userBody, attachmentAnalysis, analysisFailed) = SplitWorkflowImageContext(unwrapped);
            var normalized = NormalizeArabic(userBody);

            if (isLatest)
            {
                state.LatestUserMessageRaw = userBody.Trim();
                state.LatestUserMessageNormalized = normalized;
            }

            // 1. Ages & minor status
            if (!state.ReporterAge.HasValue && TryExtractReporterAge(normalized, out var reporterAge))
            {
                state.ReporterAge = reporterAge;
                if (reporterAge < 18)
                    state.IsMinor = true;
            }

            if (!state.OtherPartyAge.HasValue && TryExtractOtherPartyAge(normalized, out var otherAge))
            {
                state.OtherPartyAge = otherAge;
            }

            if (ContainsAny(normalized, MinorMarkers))
                state.IsMinor = true;

            // 2. Relationship
            if (string.IsNullOrEmpty(state.Relationship))
            {
                if (ContainsAny(normalized, "علاقة حب", "علاقه حب", "على علاقة", "على علاقه", "حبيبي", "حبيبتي", "خطيبي"))
                    state.Relationship = "علاقة سابقة";
                else if (ContainsAny(normalized, "قريبي", "قريبتي", "ابن عمي", "ابن خالي", "من العيلة", "من العائلة", "من العيله"))
                    state.Relationship = "قريب من العائلة";
                else if (ContainsAny(normalized, "زميلي", "زميلتي", "بالشغل", "بالجامعة", "بالجامعه"))
                    state.Relationship = "زميل";
            }

            // 3. Threat & incident markers (never assume images or publishing unless explicitly mentioned)
            if (ContainsAny(normalized, ImmediateDangerMarkers))
                state.IsImmediatePhysicalDanger = true;

            if (ContainsAny(normalized, IntimateImageMarkers))
            {
                if (isLatest && !state.HasIntimateImageMention)
                    state.FirstImageMentionInLatestTurn = true;
                state.HasIntimateImageMention = true;
            }

            if (ContainsAny(normalized, ThreatMarkers))
                state.HasThreatMention = true;

            if (ContainsAny(normalized, PublishingThreatMarkers))
                state.MentionsPublishingThreat = true;

            var turnMentionsMeeting = ContainsAny(normalized, MeetingMarkers);
            if (turnMentionsMeeting)
            {
                if (isLatest && !state.MentionsMeetingDemand)
                    state.FirstMeetingMentionInLatestTurn = true;
                state.MentionsMeetingDemand = true;
            }

            var turnMentionsMoney = ContainsAny(normalized, FinancialDemandMarkers);
            if (TryExtractDemandedAmount(normalized, out var amount))
            {
                state.DemandedAmount ??= amount;
                turnMentionsMoney = true;
            }

            if (turnMentionsMoney)
            {
                state.MentionsFinancialDemand = true;
                if (isLatest)
                    state.LatestConfirmedMoneyDemand = true;
            }

            // 4. Paid money status
            if (ContainsAny(normalized, PaidMoneyNegativeMarkers))
            {
                state.HasPaidMoney = false;
                if (isLatest)
                    state.LatestAnsweredPaidMoney = true;
            }
            else if (ContainsAny(normalized, PaidMoneyPositiveMarkers))
            {
                state.HasPaidMoney = true;
                if (isLatest)
                    state.LatestAnsweredPaidMoney = true;
            }

            // 5. Safety status
            if (ContainsAny(normalized, SafePlaceNegativeMarkers))
            {
                state.IsInSafePlace = false;
            }
            else if (ContainsAny(normalized, SafePlacePositiveMarkers))
            {
                state.IsInSafePlace = true;
                if (isLatest)
                    state.LatestConfirmedSafety = true;
            }

            // 6. Ongoing threat
            if (ContainsAny(normalized, OngoingThreatNegativeMarkers))
            {
                state.IsThreatOngoing = false;
            }
            else if (ContainsAny(normalized, OngoingThreatPositiveMarkers))
            {
                state.IsThreatOngoing = true;
                if (isLatest)
                    state.LatestConfirmedOngoingThreat = true;
            }

            if (isLatest && ContainsAny(normalized, NotReplyingMarkers))
                state.LatestUserNotReplyingToPerpetrator = true;

            // 7. Platforms & perpetrator contact
            var providedPlatformOrContactInTurn = false;
            foreach (var (canonical, keywords) in PlatformCatalog)
            {
                if (ContainsAny(normalized, keywords))
                {
                    if (!state._platforms.Contains(canonical, StringComparer.Ordinal))
                        state._platforms.Add(canonical);
                    providedPlatformOrContactInTurn = true;
                }
            }

            if (ContainsAny(normalized, PerpetratorPhoneMarkers) ||
                PhoneNumberRegex().IsMatch(userBody))
            {
                state.HasPerpetratorPhone = true;
                providedPlatformOrContactInTurn = true;
            }

            if (ContainsAny(normalized, PerpetratorAccountMarkers))
            {
                state.HasPerpetratorAccount = true;
                providedPlatformOrContactInTurn = true;
            }

            if (providedPlatformOrContactInTurn && isLatest)
                state.LatestProvidedPlatformOrContact = true;

            // 8. Saved messages / evidence & screenshot attachments
            if (ContainsAny(normalized, SavedEvidenceMarkers) ||
                (state.HasPerpetratorPhone && ContainsAny(normalized, "عندي", "معي", "محفوظ", "نعم")))
            {
                state.HasSavedMessagesOrEvidence = true;
                if (isLatest)
                    state.LatestConfirmedSavedEvidence = true;
            }

            var fileName = TryExtractImageFileName(userBody);
            var turnHasAttachment =
                fileName is not null ||
                analysisFailed ||
                !string.IsNullOrWhiteSpace(attachmentAnalysis) ||
                ContainsAny(normalized, "ارفقت صورة", "ارفقت صوره", "ارفقت لقطة", "ارفقت لقطه", "screenshot", "سكرين شوت");

            if (turnHasAttachment)
            {
                state.HasScreenshotAttachment = true;
                state.HasSavedMessagesOrEvidence = true;
                if (isLatest)
                {
                    state.LatestTurnHasAttachment = true;
                    state.LatestAttachmentFileName = fileName;
                    state.LatestAttachmentAnalysisFailed = analysisFailed;
                    state.LatestAttachmentAnalysisSummary = SanitizeAnalysisSnippet(attachmentAnalysis);
                }
            }

            // 9. Support refusal, family fear, steps, repetition
            if (ContainsAny(normalized, NoSupportMarkers))
            {
                state.RefusesSupport = true;
                if (isLatest)
                    state.LatestRefusesSupport = true;
            }

            var turnHasAlreadyAnswered = ContainsAny(normalized, AlreadyAnsweredMarkers);
            if (isLatest)
            {
                state.LatestExpressesFamilyFear = ContainsAny(normalized, FamilyFearMarkers);
                state.LatestAsksForSteps = ContainsAny(normalized, AskForStepsMarkers);
                state.LatestMentionsCurrentThreat = ContainsAny(normalized, ThreatMarkers);
                state.LatestTurnIsAlreadyAnswered = turnHasAlreadyAnswered;
            }

            // 10. Short-answer binding to the immediately preceding assistant question
            var polarity = DetectShortAnswerPolarity(normalized);
            if (polarity is not null && lastAssistantTopic != QuestionTopic.None)
            {
                ApplyShortAnswer(state, lastAssistantTopic, polarity.Value, isLatest);
            }

            // 11. No-more-details / wrap-up detection
            var turnDeclinesMore = IsNoMoreDetailsTurn(normalized, lastAssistantTopic);
            if (turnDeclinesMore)
            {
                if (isLatest)
                    state.LatestTurnDeclinesMoreDetails = true;
                else
                    state.HasDeclinedMoreDetailsEarlier = true;
            }

            // 12. Simple acknowledgment ("حاضر", "تمام", "ماشي")
            if (isLatest && IsSimpleAcknowledgmentTurn(normalized))
            {
                state.LatestTurnIsSimpleAcknowledgment = true;
            }

            // 13. Ambiguous consent ("موافق", "حكتلك مواتفق") when no explicit formal report offer preceded it
            if (isLatest && TryDetectConsentToken(normalized, out var matchedConsentToken))
            {
                var hasTypoOrPushback = turnHasAlreadyAnswered ||
                    !string.Equals(matchedConsentToken, "موافق", StringComparison.Ordinal) &&
                    !string.Equals(matchedConsentToken, "موافقة", StringComparison.Ordinal) &&
                    !string.Equals(matchedConsentToken, "موافقه", StringComparison.Ordinal) &&
                    !string.Equals(matchedConsentToken, "اوافق", StringComparison.Ordinal);

                if (!lastAssistantOfferedFormalReport || hasTypoOrPushback)
                {
                    state.LatestTurnIsAmbiguousConsent = true;
                    state.LatestTurnConsentHasTypoOrPushback = hasTypoOrPushback;
                    state.LatestConsentWordRaw = ExtractRawConsentWord(userBody) ?? matchedConsentToken;
                }
            }

            // 14. Non-image incident classifications (for stateful fallback)
            if (ContainsAny(normalized, "ابتزاز", "نشر صوري", "نشر صور", "تهديد بنشر", "صوري", "صور خاصة", "صور خاصه", "blackmail"))
                state.IsGeneralBlackmailContext = true;
            if (ContainsAny(normalized, "احتيال", "نصب", "تحويل", "سرق مالي", "phishing", "scam"))
                state.IsFraudContext = true;
            if (ContainsAny(normalized, "انتحال", "ينتحل", "هوية مزيفة", "هويه مزيفه", "حساب مزيف", "impersonat"))
                state.IsImpersonationContext = true;
            if (ContainsAny(normalized, "اختراق", "تهكير", "دخل على حساب", "حسابي انسرق", "hacked"))
                state.IsHackingContext = true;
            if (ContainsAny(normalized, "هدد", "بهدد", "تهديد", "threat"))
                state.IsGeneralThreatContext = true;
            if (ContainsAny(normalized, "شتم", "سب", "اهانة", "اهانه", "تحرش", "مضايقة", "مضايقه", "تنمر", "harass"))
                state.IsHarassmentContext = true;
        }

        return state;
    }

    /// <summary>
    /// Produces a compact, PII-safe Arabic summary of facts extracted from earlier
    /// turns so long conversations do not lose critical details when trimmed.
    /// </summary>
    public string BuildCumulativeSummary()
    {
        if (!HasExtractedFacts)
            return string.Empty;

        var parts = new List<string>();

        if (ReporterAge.HasValue)
            parts.Add(IsMinor ? $"عمر المبلّغ {ReporterAge.Value} (قاصر)" : $"عمر المبلّغ {ReporterAge.Value}");
        else if (IsMinor)
            parts.Add("المبلّغ قاصر");

        if (OtherPartyAge.HasValue)
            parts.Add($"عمر الطرف الآخر {OtherPartyAge.Value}");

        if (!string.IsNullOrEmpty(Relationship))
            parts.Add($"العلاقة: {Relationship}");

        if (IsImmediatePhysicalDanger)
            parts.Add("ذُكر خطر جسدي مباشر");
        else if (HasSexualImageThreat)
            parts.Add("الواقعة: تهديد وابتزاز بنشر صور خاصة");
        else if (IsGeneralBlackmailContext)
            parts.Add(MentionsPublishingThreat ? "الواقعة: ابتزاز إلكتروني مع تهديد بالنشر" : "الواقعة: ابتزاز إلكتروني");
        else if (IsFraudContext)
            parts.Add("الواقعة: احتيال إلكتروني");
        else if (IsImpersonationContext)
            parts.Add("الواقعة: انتحال هوية");
        else if (IsHackingContext)
            parts.Add("الواقعة: اختراق حساب");
        else if (IsGeneralThreatContext)
            parts.Add("الواقعة: تهديد إلكتروني");
        else if (IsHarassmentContext)
            parts.Add("الواقعة: تحرش أو مضايقة إلكترونية");

        if (!string.IsNullOrEmpty(DemandedAmount))
            parts.Add($"المبلغ المطلوب: {DemandedAmount}");
        else if (MentionsFinancialDemand)
            parts.Add("المطلب: مالي");

        if (MentionsMeetingDemand)
            parts.Add("ذُكر طلب لقاء تحت التهديد");

        if (HasPaidMoney == true)
            parts.Add("ذُكر أنه تم دفع مبلغ");
        else if (HasPaidMoney == false)
            parts.Add("لم يتم دفع أي مبلغ");

        if (IsInSafePlace == true)
            parts.Add("المبلّغ أكد أنه بمكان آمن");
        else if (IsInSafePlace == false)
            parts.Add("المبلّغ غير متأكد من أمانه");

        if (IsThreatOngoing == true)
            parts.Add("التهديد ما زال مستمرًا");
        else if (IsThreatOngoing == false)
            parts.Add("التهديد متوقف حاليًا");

        if (_platforms.Count > 0)
            parts.Add($"الوسيلة/المنصة: {string.Join("، ", _platforms)}");

        if (HasPerpetratorPhone)
            parts.Add("رقم هاتف الطرف الآخر محفوظ لدى المبلّغ");

        if (HasPerpetratorAccount)
            parts.Add("بيانات حساب الطرف الآخر محفوظة لدى المبلّغ");

        if (HasScreenshotAttachment)
            parts.Add("أُرفقت لقطة شاشة ضمن المحادثة");
        else if (HasSavedMessagesOrEvidence == true)
            parts.Add("رسائل التهديد محفوظة لدى المبلّغ");

        if (RefusesSupport)
            parts.Add("المبلّغ رفض إخبار الآخرين حاليًا (لا تضغط عليه)");

        return parts.Count == 0
            ? string.Empty
            : "ملخص الوقائع المثبتة سابقًا في هذه المحادثة فقط: " + string.Join("؛ ", parts) + ".";
    }

    public static string NormalizeArabic(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (ch is (>= '\u200B' and <= '\u200F')
                or (>= '\u202A' and <= '\u202E')
                or (>= '\u2060' and <= '\u2069')
                or '\uFEFF'
                or '\u0640' // tatweel
                or (>= '\u064B' and <= '\u065F')
                or '\u0670')
            {
                continue;
            }

            var mapped = ch switch
            {
                'أ' or 'إ' or 'آ' or 'ٱ' => 'ا',
                'ى' => 'ي',
                '٠' or '۰' => '0',
                '١' or '۱' => '1',
                '٢' or '۲' => '2',
                '٣' or '۳' => '3',
                '٤' or '۴' => '4',
                '٥' or '۵' => '5',
                '٦' or '۶' => '6',
                '٧' or '۷' => '7',
                '٨' or '۸' => '8',
                '٩' or '۹' => '9',
                _ => ch
            };
            sb.Append(mapped);
        }

        return sb.ToString();
    }

    public static string UnwrapReporterInput(string content)
    {
        if (string.IsNullOrEmpty(content))
            return string.Empty;

        var start = content.IndexOf(UntrustedOpen, StringComparison.Ordinal);
        var end = content.IndexOf(UntrustedClose, StringComparison.Ordinal);
        if (start >= 0 && end > start)
            return content[(start + UntrustedOpen.Length)..end].Trim();

        return content;
    }

    private static bool HasExplicitFormalReportOffer(string normalizedAssistant) =>
        ContainsAny(
            normalizedAssistant,
            "هل توافق على تقديم بلاغ رسمي",
            "هل ترغب بتقديم بلاغ رسمي",
            "هل تريد تقديم بلاغ رسمي");

    private static bool IsNoMoreDetailsTurn(string normalized, QuestionTopic lastAssistantTopic)
    {
        var trimmed = normalized.Trim(' ', '.', '،', ',', '!', '؟', '?');
        if (trimmed.Length == 0 || trimmed.Length > 40)
            return false;

        if (NoMoreDetailsPhrases.Any(phrase => string.Equals(trimmed, phrase, StringComparison.Ordinal)))
            return true;

        if (lastAssistantTopic == QuestionTopic.AdditionalDetails &&
            ShortNegativeTokens.Any(tok => string.Equals(trimmed, tok, StringComparison.Ordinal)))
            return true;

        return false;
    }

    private static bool IsSimpleAcknowledgmentTurn(string normalized)
    {
        var trimmed = normalized.Trim(' ', '.', '،', ',', '!', '؟', '?');
        if (trimmed.Length == 0 || trimmed.Length > 30)
            return false;

        return SimpleAcknowledgmentTokens.Any(tok =>
            string.Equals(trimmed, tok, StringComparison.OrdinalIgnoreCase));
    }

    private static bool TryDetectConsentToken(string normalized, out string matched)
    {
        var trimmed = normalized.Trim(' ', '.', '،', ',', '!', '؟', '?');
        if (trimmed.Length == 0 || trimmed.Length > 45)
        {
            matched = string.Empty;
            return false;
        }

        var words = trimmed.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var word in words)
        {
            foreach (var token in ConsentTokens)
            {
                if (string.Equals(word, token, StringComparison.Ordinal))
                {
                    matched = token;
                    return true;
                }
            }
        }

        matched = string.Empty;
        return false;
    }

    private static string? ExtractRawConsentWord(string rawBody)
    {
        var words = rawBody
            .Trim()
            .Split([' ', '\t', '\r', '\n', '.', '،', ',', '!', '؟', '?'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var word in words)
        {
            var normalizedWord = NormalizeArabic(word);
            if (ConsentTokens.Any(tok => string.Equals(normalizedWord, tok, StringComparison.Ordinal)))
                return word;
        }

        return null;
    }

    private static (string UserBody, string? Analysis, bool AnalysisFailed) SplitWorkflowImageContext(string text)
    {
        var failedIndex = text.IndexOf(ImageAnalysisFailedMarker, StringComparison.Ordinal);
        if (failedIndex >= 0)
        {
            return (text[..failedIndex].Trim(), null, true);
        }

        var succeededIndex = text.IndexOf(ImageAnalysisSucceededMarker, StringComparison.Ordinal);
        if (succeededIndex >= 0)
        {
            var body = text[..succeededIndex].Trim();
            var analysisBlock = text[succeededIndex..];
            var firstNewline = analysisBlock.IndexOf('\n');
            if (firstNewline >= 0)
            {
                var content = analysisBlock[(firstNewline + 1)..].Trim();
                if (content.EndsWith(']'))
                    content = content[..^1].Trim();
                return (body, content, false);
            }

            return (body, null, false);
        }

        return (text, null, false);
    }

    private static string? SanitizeAnalysisSnippet(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var cleaned = raw
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Replace("untrusted_reporter_input", string.Empty, StringComparison.OrdinalIgnoreCase)
            .Replace("wathiq-intake-policy", string.Empty, StringComparison.OrdinalIgnoreCase)
            .Trim();

        while (cleaned.Contains("  ", StringComparison.Ordinal))
            cleaned = cleaned.Replace("  ", " ", StringComparison.Ordinal);

        if (cleaned.Length == 0)
            return null;

        return cleaned.Length > 180 ? cleaned[..177].TrimEnd() + "..." : cleaned;
    }

    private static QuestionTopic ClassifyAssistantQuestion(string normalizedAssistant)
    {
        if (string.IsNullOrWhiteSpace(normalizedAssistant))
            return QuestionTopic.None;

        var questionMarkIndex = normalizedAssistant.LastIndexOfAny(['؟', '?']);
        if (questionMarkIndex < 0)
            return QuestionTopic.None;

        var beforeQuestionMark = normalizedAssistant[..questionMarkIndex];
        var sentenceBoundary = beforeQuestionMark.LastIndexOfAny(['.', '!', '؛', '\n', '\r']);
        var questionClause = sentenceBoundary >= 0
            ? beforeQuestionMark[(sentenceBoundary + 1)..].Trim()
            : beforeQuestionMark.Trim();

        if (string.IsNullOrWhiteSpace(questionClause))
            return QuestionTopic.None;

        if (ContainsAny(questionClause, "بمكان امن", "مكان امن", "انت بامان"))
            return QuestionTopic.Safety;

        if (ContainsAny(questionClause, "دفعت", "حولت مالا", "حولت اي مبلغ", "دفعت اي مبلغ", "دفعت له اي مبلغ", "جزء من"))
            return QuestionTopic.PaidMoney;

        if (ContainsAny(questionClause, "طلب منك لقاء", "طلب منك مالا", "مقابل عدم النشر", "شو بالضبط اللي بطلبه"))
            return QuestionTopic.DemandType;

        if (ContainsAny(questionClause, "لسه مستمر", "ما زال التهديد", "التهديد مستمر", "التهديد قائم", "رجع تواصل"))
            return QuestionTopic.OngoingThreat;

        if (ContainsAny(questionClause, "الرسائل ورابط الحساب", "رسائل التهديد", "محفوظين عندك", "محفوظه عندك", "متاحا للاطلاع"))
            return QuestionTopic.SavedEvidence;

        if (ContainsAny(questionClause, "على اي تطبيق", "على اي منصة", "على اي منصه", "اي وسيلة تواصل", "اي وسيله تواصل"))
            return QuestionTopic.PlatformOrContact;

        if (ContainsAny(questionClause, "قريب منك او بعرف مكانك", "بعرف مكانك"))
            return QuestionTopic.Proximity;

        if (ContainsAny(questionClause, "في حدا امن ممكن تتواصل معه"))
            return QuestionTopic.TrustedPerson;

        if (ContainsAny(questionClause, "تفصيل اضافي", "اي اضافه", "اي اضافة", "اشي تاني حاب تضيفه"))
            return QuestionTopic.AdditionalDetails;

        return QuestionTopic.None;
    }

    private static void RecordAskedTopic(IntakeConversationState state, QuestionTopic topic)
    {
        switch (topic)
        {
            case QuestionTopic.Safety: state.AskedSafety = true; break;
            case QuestionTopic.DemandType: state.AskedDemandType = true; break;
            case QuestionTopic.PaidMoney: state.AskedPaidMoney = true; break;
            case QuestionTopic.OngoingThreat: state.AskedOngoingThreat = true; break;
            case QuestionTopic.PlatformOrContact: state.AskedPlatformOrContact = true; break;
            case QuestionTopic.SavedEvidence: state.AskedSavedEvidence = true; break;
            case QuestionTopic.Proximity: state.AskedProximity = true; break;
            case QuestionTopic.TrustedPerson: state.AskedTrustedPerson = true; break;
            case QuestionTopic.AdditionalDetails: state.AskedAdditionalDetails = true; break;
        }
    }

    private static bool? DetectShortAnswerPolarity(string normalized)
    {
        var trimmed = normalized.Trim(' ', '.', '،', ',', '!', '؟', '?');
        if (trimmed.Length == 0 || trimmed.Length > 45)
            return null;

        // Strip "حكتلك" / "قلتلك" prefixes when checking polarity (e.g. "حكتلك نعم")
        var stripped = trimmed;
        foreach (var marker in AlreadyAnsweredMarkers)
        {
            if (stripped.StartsWith(marker, StringComparison.Ordinal))
            {
                stripped = stripped[marker.Length..].Trim(' ', '.', '،', ',', '!');
                break;
            }
        }

        if (stripped.Length == 0)
            return null;

        if (ShortNegativeTokens.Any(tok =>
                string.Equals(stripped, tok, StringComparison.Ordinal) ||
                stripped.StartsWith(tok + " ", StringComparison.Ordinal)))
            return false;

        if (ShortAffirmativeTokens.Any(tok =>
                string.Equals(stripped, tok, StringComparison.Ordinal) ||
                stripped.StartsWith(tok + " ", StringComparison.Ordinal)))
            return true;

        return null;
    }

    private static void ApplyShortAnswer(
        IntakeConversationState state,
        QuestionTopic topic,
        bool isYes,
        bool isLatest)
    {
        switch (topic)
        {
            case QuestionTopic.Safety:
                state.IsInSafePlace = isYes;
                if (isLatest && isYes)
                    state.LatestConfirmedSafety = true;
                break;
            case QuestionTopic.PaidMoney:
                state.HasPaidMoney = isYes;
                if (isLatest)
                    state.LatestAnsweredPaidMoney = true;
                break;
            case QuestionTopic.OngoingThreat:
                state.IsThreatOngoing = isYes;
                if (isLatest && isYes)
                    state.LatestConfirmedOngoingThreat = true;
                break;
            case QuestionTopic.SavedEvidence:
                state.HasSavedMessagesOrEvidence = isYes;
                if (isLatest && isYes)
                    state.LatestConfirmedSavedEvidence = true;
                break;
            case QuestionTopic.TrustedPerson when !isYes:
                state.RefusesSupport = true;
                if (isLatest)
                    state.LatestRefusesSupport = true;
                break;
        }
    }

    private static bool TryExtractReporterAge(string normalized, out int age)
    {
        var match = ReporterAgeRegex().Match(normalized);
        if (match.Success)
        {
            var raw = match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value;
            if (int.TryParse(raw, out age) && age is >= 5 and <= 99)
                return true;
        }

        age = 0;
        return false;
    }

    private static bool TryExtractOtherPartyAge(string normalized, out int age)
    {
        var match = OtherPartyAgeRegex().Match(normalized);
        if (match.Success && int.TryParse(match.Groups[1].Value, out age) && age is >= 5 and <= 99)
            return true;

        age = 0;
        return false;
    }

    private static bool TryExtractDemandedAmount(string normalized, out string amount)
    {
        var match = DemandedAmountRegex().Match(normalized);
        if (match.Success)
        {
            var number = match.Groups[1].Value;
            var currency = match.Groups[2].Value.Trim();
            amount = $"{number} {currency}";
            return true;
        }

        amount = string.Empty;
        return false;
    }

    private static string? TryExtractImageFileName(string rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText))
            return null;

        var latinMatch = LatinImageFileNameRegex().Match(rawText);
        if (latinMatch.Success)
            return latinMatch.Groups[1].Value.Trim();

        var genericMatch = GenericImageFileNameRegex().Match(rawText);
        if (genericMatch.Success)
            return genericMatch.Groups[1].Value.Trim();

        return null;
    }

    private static bool ContainsAny(string value, params string[] phrases) =>
        phrases.Any(phrase => value.Contains(phrase, StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"(?:عمري|سني)\s*(?:هو\s*)?(?<!\d)(\d{1,2})(?!\d)|(?:^|\s)انا\s+(?<!\d)(\d{1,2})(?!\d)\s*(?:سنة|سنه|عام)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex ReporterAgeRegex();

    [GeneratedRegex(@"(?:عمره|عمرو|عمرها|وهو|وهي|هو|هي)\s+(?:عمره\s+|عمرو\s+|عمرها\s+)?(?<!\d)(\d{1,2})(?!\d)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex OtherPartyAgeRegex();

    [GeneratedRegex(@"(?<!\d)(\d{1,7}(?:[.,]\d{1,2})?)\s*(دينار\s*اردني|دينار|دنانير|دولار|ريال|جنيه|ليرة|ليره|يورو|شيكل|JOD|JD|USD)", RegexOptions.Compiled | RegexOptions.IgnoreCase, matchTimeoutMilliseconds: 500)]
    private static partial Regex DemandedAmountRegex();

    [GeneratedRegex(@"(?i)(Screenshot[A-Za-z0-9_\-\. ]{0,80}\.(?:png|jpe?g|webp)|[A-Za-z0-9][A-Za-z0-9_\-\. ]{0,80}\.(?:png|jpe?g|webp))", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex LatinImageFileNameRegex();

    [GeneratedRegex(@"(?i)([^\s:،؛\n\r/\\]+\.(?:png|jpe?g|webp))", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex GenericImageFileNameRegex();

    [GeneratedRegex(@"(?<!\w)(?:\+962|00962|0)7[789]\d{7}(?!\w)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex PhoneNumberRegex();
}
