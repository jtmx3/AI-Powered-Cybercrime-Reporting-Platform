using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ACCP.Application.Chat;

namespace ACCP.Infrastructure.Security;

public enum IntakeConversationStage
{
    Initial,
    CrimeIdentification,
    SafetyAssessment,
    InformationCollection,
    EvidenceCollection,
    ReportPreparation,
    ConsentConfirmation,
    ReportSubmission,
    Completed
}

public enum IntakeReportWorkflowState
{
    None,
    ReportRequested,
    ConsentOffered,
    ConsentGiven,
    ReportPrepared,
    ReportSubmitted,
    SubmissionFailed,
    ConsentWithdrawn
}

public enum IntakeUserIntent
{
    Unknown,
    Greeting,
    ReportIncident,
    ProvideInformation,
    ProvideEvidence,
    RequestGuidance,
    RequestFormalReport,
    ReportConsent,
    ConfirmReportConsent,
    WithdrawConsent,
    DeclineReport,
    NoMoreInformation,
    AmbiguousConsent,
    SimpleAcknowledgment,
    AlreadyAnsweredPushback,
    RefuseSupport,
    UpdateOrCorrectInformation
}

/// <summary>
/// Per-call, stateless-across-requests structured memory extracted directly from
/// a single persisted conversation's messages. Never stores cross-session state
/// and never copies raw PII (phone numbers, IDs, emails) into summaries or JSON.
/// </summary>
public sealed partial class IntakeConversationState
{
    public const string ImageAnalysisFailedMarker = "[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً";
    public const string ImageAnalysisSucceededMarker = "[تحليل آلي غير مؤكد للصورة";
    public const string AudioTranscriptionFailedMarker = "[ملاحظة نظام: أُرفق تسجيل صوتي، لكن تعذّر تفريغه نصياً آلياً. لا تخمّن محتواه؛ اطلب من المبلّغ كتابة ملخص قصير لما جاء في التسجيل.";
    public const string AudioTranscriptionSucceededMarker = "[تفريغ آلي غير مؤكد للتسجيل الصوتي المرفق — تعامل معه ككلام المبلّغ مع مراعاة احتمال أخطاء النسخ الصوتي:";
    public const string PersistedAudioTranscriptPrefix = "[تفريغ آلي للتسجيل الصوتي]: ";

    private const string UntrustedOpen = "<untrusted_reporter_input>";
    private const string UntrustedClose = "</untrusted_reporter_input>";

    private static readonly string[] ImmediateDangerMarkers =
    [
        "قتل", "سلاح", "اداة حادة", "اداه حاده", "سكين", "سكينة", "سكينه", "موس", "مسدس",
        "رح يعتدي", "رايح يعتدي", "جاي يعتدي", "يعتدي علي", "يعتدي على", "اعتداء مباشر", "خطر مباشر",
        "تهديد مباشر", "يجي لعندي", "جاي لعندي", "قادم لبيتي",
        "عند باب البيت", "عند باب بيتنا", "عند باب الدار", "قدام باب", "باب بيتنا", "تحت باب", "قدام البيت", "برا البيت بهددني",
        "تحت العمارة", "تحت العماره", "برا العمارة", "برا العماره", "واقف تحت",
        "واقف عند بوابة", "واقف عند بوابه", "واقف بالكراج", "واقف قبالي", "واقف بشارع",
        "بهجم علي", "يهجم علي", "بخبط علي الباب", "بخبط على الباب", "يقتحم البيت", "يكسر الباب",
        "يؤذيني", "ياذيني", "يؤذي اهلي", "تهديد بالضرب", "يضربني", "يذبحني", "يطعنني", "بستناني برا",
        "طابق مكتبي", "دخل المبني هسا", "دخل المبنى هسا"
    ];

    private static readonly string[] PhysicalStalkingMarkers =
        ["يلاحقني", "بلاحقني", "بلحقني", "يلحقني"];

    private static readonly string[] OnlineAccountContextMarkers =
        ["حساب وهمي", "حساب مزيف", "ببعتلي رسائل", "يبعتلي رسائل", "تعليقات", "تنمر", "مضايقة", "مضايقه", "انستا", "تيك توك", "فيسبوك", "سناب"];

    private static readonly string[] IntimateImageMarkers =
    [
        "صور خاصة", "صور خاصه", "صورة خاصة", "صوره خاصه", "صوري الخاصة", "صوري الخاصه",
        "عاري", "عاريه", "عارية", "حميمة", "حميمه", "مقطع خاص", "فيديو خاص",
        "ينشر صوري", "نشر صوري", "ينشر صور", "نشر صور", "نشر صورة", "نشر صوره",
        "ببتزني بصور", "ببتزني بصورة", "ببتزني بصوره", "ابتزاز بصور", "ابتزاز بصورة", "ابتزاز بصوره",
        "مقابل ما ينشر صوري", "معه صوري", "معه صور الي", "صور الي", "صورة الي", "صوره الي",
        "صور قديمة الي", "صور قديمه الي", "بصورة قديمة", "بصوره قديمه", "مكالمة فيديو", "مكالمه فيديو",
        "بعتتلو صور", "بعتتله صور", "ارسلتله صور", "ارسلت لو صور", "ارسلت له صور"
    ];

    private static readonly string[] AiModifiedImageMarkers =
    [
        "الذكاء الاصطناعي", "ذكاء اصطناعي", "معدله", "معدلة", "مفبركه", "مفبركة",
        "تركيب صور", "صور مركبة", "صور مركبه", "deepfake", "ai-generated", "ai generated"
    ];

    private static readonly string[] ThreatMarkers =
        ["هدد", "بهدد", "يهدد", "تهديد", "تهديدات", "يفضح", "ابتزاز", "ابتز", "يبتز", "ببتز", "blackmail"];

    private static readonly string[] NegatedThreatMarkers =
        ["ولا تهديد", "ما في تهديد", "مافي تهديد", "بدون تهديد", "لا يوجد تهديد", "ما في اي تهديد", "مش تهديد", "ولا هددني", "ما حدا هددني", "ما في حدا هددني"];

    private static readonly string[] PublishingThreatMarkers =
    [
        "ينشر صوري", "نشر صوري", "ينشر صور", "نشر صور", "نشر صورة", "نشر صوره",
        "ينمشر", "فضح", "يفضح", "نشرهم", "ينشرهم",
        "ينشر محادثات", "نشر محادثات", "ينشر كلام", "تهديد بنشر",
        "عشان ما ينشر", "عشان لا ينشر", "مقابل ما ينشر", "بهددني ينشر", "هددني ينشر",
        "الا بنشر", "والا بنشر", "يبعتها لاهلي", "يبعتها لعيلتي", "يبعتها لصحباتي", "يبعتها لمديري"
    ];

    private static readonly string[] MeetingMarkers =
        ["فندق", "نتلاقى", "نتقابل", "نلتقي", "لقاء", "موعد"];

    private static readonly string[] FinancialDemandMarkers =
    [
        "فلوس", "مصاري", "مبلغ", "ادفع", "ادفعلو", "ادفعله", "اعطيه مصاري",
        "تحويل", "دينار", "دنانير", "دولار", "ريال", "جنيه", "ليرة",
        "كاش", "كليك", "cliq"
    ];

    private static readonly string[] CredentialRequestMarkers =
    [
        "باسورد", "الباسورد", "كلمة مرور", "كلمه مرور", "كلمة المرور", "كلمه المرور",
        "كلمة سر", "كلمه سر", "كلمة السر", "كلمه السر", "password",
        "بيانات الدخول", "بيانات دخول"
    ];

    private static readonly string[] NegatedCredentialRequestMarkers =
    [
        "نسيت كلمة سر", "نسيت كلمه سر", "نسيت كلمة المرور", "نسيت كلمه المرور",
        "نسيت الباسورد", "نسيت باسورد", "استعادة كلمة", "استرجع كلمة"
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
        "بعده ببعت", "بعدو ببعت", "لسه ببعت", "لسا ببعت", "التواصل مستمر",
        "قبل شوي", "قبل شوية", "قبل شويه", "قبل دقائق", "قبل دقايق", "قبل خمس دقائق",
        "قبل عشر دقائق", "قبل ساعة", "قبل ساعه", "هسا بعت", "توه بعت", "تو بعت",
        "رجع بعت", "رجع بعث"
    ];

    private static readonly string[] ContextualOngoingContactMarkers =
    [
        "بعتلي", "بعثلي", "ارسل لي", "تواصل معي", "راسلني", "اتصل علي", "اتصل فيني", "اليوم بعت"
    ];

    private static readonly string[] OngoingThreatNegativeMarkers =
    [
        "توقف", "توقفت", "وقف التهديد", "ما رجع تواصل", "انتهى التهديد", "بطل يتواصل", "بطل يهدد"
    ];

    private static readonly string[] NotReplyingMarkers =
        ["ما برد عليه", "ما رديت عليه", "ما برد", "ما رديت", "طنشته", "طنشتو"];

    private static readonly string[] SavedEvidenceMarkers =
    [
        "عندي الرسائل", "الرسائل عندي", "محفوظين", "محفوظة", "محفوظه", "عندي محفوظين",
        "معي الرسائل", "صورت الشاشة", "صورت الشاشه", "سكرين", "سكرينات", "screenshot",
        "لقطة شاشة", "لقطه شاشه", "لقطات شاشة", "لقطات شاشه", "لقطات الشاشة", "لقطات الشاشه",
        "لقطات للشاشة", "لقطات للشاشه", "لقطات للمحادثة", "لقطات للمحادثه", "لقطات",
        "حفظت", "محتفظ", "عندي رقم", "عندي حساب", "معي رقمه", "معي رقمو",
        "ايصال", "ايصالات", "الايصال", "الاصال", "صورة الاصال", "صوره الاصال", "وصل تحويل", "اشعار بنكي", "اشعار تحويل", "اشعار بالتحويل",
        "كشف حساب", "محادثة واتساب", "محادثه واتساب", "عندي محادثة", "عندي محادثه",
        "عندي كل الرسائل", "عندي كل المحادثات", "عندي كل لقطات"
    ];

    private static readonly string[] BankImpersonationMarkers =
    [
        "ينتحل صفة البنك", "ينتحل صفه البنك", "انتحل صفة البنك", "انتحل صفه البنك",
        "موظف بنك", "موظف البنك", "خدمة عملاء البنك", "صفة البنك", "صفه البنك",
        "اتصل من البنك", "اتصال من البنك", "رسالة من البنك", "رساله من البنك",
        "تواصل معي من البنك", "حكالي انه من البنك", "قال انه من البنك", "بحكي انه من البنك",
        "يدعي انه من البنك", "احنا من البنك", "نحن من البنك", "حساب منتحل بنك", "انتحال بنك",
        "تطبيق البنك المزيف", "تطبيق البنك الوهمي", "البنك اوقف", "البنك وقف"
    ];

    private static readonly string[] OtpMarkers =
    [
        "otp", "رمز تحقق", "رمز التحقق", "كود التحقق", "كود تحقق",
        "رمز التفعيل", "كود التفعيل", "رمز التاكيد", "الرمز المؤقت", "رمز دخول"
    ];

    private static readonly string[] BankFrozenMarkers =
    [
        "البنك اوقف الحساب", "اوقف الحساب", "تم ايقاف الحساب", "وقف الحساب", "وقفولي الحساب",
        "جمد الحساب", "جمدت الحساب", "تم تجميد الحساب", "جمدت البطاقة", "جمدت البطاقه",
        "تم تجميد البطاقة", "تم تجميد البطاقه", "قفل الحساب", "اوقفت البطاقة", "اوقفت البطاقه",
        "وقفت البطاقة", "وقفت البطاقه", "وقفت الحساب"
    ];

    private static readonly string[] NoEvidenceMarkers =
    [
        "ما عندي ادلة", "ما عندي ادله", "لا توجد ادلة", "لا توجد ادله",
        "حذفت الرسائل", "مسحت المحادثة", "مسحت المحادثه", "انحذفت الرسائل",
        "ما احتفظت", "ما عندي شي محفوظ", "ما عندي اشي محفوظ", "ما صورت"
    ];

    private static readonly string[] ScreenRecordingMarkers =
    [
        "تسجيل شاشة", "تسجيل شاشه", "تسجيل شاشاه", "تسجيل للشاشة", "تسجيل للشاشه",
        "سجلت الشاشة", "سجلت الشاشه", "فيديو للشاشة", "فيديو للشاشه", "screen recording"
    ];

    private static readonly string[] PerpetratorPhoneMarkers =
    [
        "رقم تلفون", "رقم تليفون", "رقم هاتف", "رقمه", "رقمو", "رقم جوال",
        "رقم موبايله", "رقم موبايلو", "[redacted_phone]"
    ];

    private static readonly string[] PerpetratorAccountMarkers =
    [
        "حسابه", "حسابو", "رابط الحساب", "اسم الحساب", "رقم الحساب", "رقم حسابه", "رقم حسابو", "يوزر", "صفحته", "صفحتو"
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
        "اهلي يعرفوا", "ردة فعل اهلي", "رده فعل اهلي", "ينشرها لاهلي", "يفضحني عند اهلي",
        "ما بقدر احكي لاهلي", "ما بدي اهلي يعرفوا", "خايف من اهلي", "خايفة من اهلي"
    ];

    private static readonly string[] AlreadyAnsweredMarkers =
    [
        "حكتلك فوق", "حكيتلك فوق", "حكت لك فوق", "حكيت لك فوق",
        "قلتلك فوق", "قلت لك فوق", "حكتلك", "حكيتلك", "حكت لك",
        "حكيت لك", "قلتلك", "قلت لك", "جاوبتك", "جاوبت فوق"
    ];

    private static readonly string[] AskForStepsMarkers =
    [
        "شو اعمل", "ماذا افعل", "كيف اتصرف", "شو اسوي", "شو الحل", "مش عارف", "مو عارف", "مش عارفة", "مش عارفه",
        "شو تنصحني", "شو بتنصحني", "بشو تنصحني", "تنصحني", "نصيحتك", "شو رايك", "برايك",
        "هل اشكي", "هل اشتكي", "هل ابلغ", "هل اقدم", "ولا شو اعمل",
        "اكتفي بالبلوك", "اكتفي بالحظر", "اعمل بلوك", "اعمله بلوك", "اعملو بلوك", "احظره", "احظرو"
    ];

    private static readonly string[] AdviceOrDecisionQuestionMarkers =
    [
        "شو تنصحني", "شو بتنصحني", "بشو تنصحني", "تنصحني", "شو رايك", "برايك",
        "هل اشكي", "هل اشتكي", "هل ابلغ", "هل اقدم بلاغ", "هل ارفع بلاغ",
        "ولا شو اعمل", "اكتفي بالبلوك", "اكتفي بالحظر", "ولا بلوك", "ولا بس بلوك"
    ];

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
        ["لا", "لسه", "لسا", "للحين لا", "ما في", "مافي", "مافيش", "مفيش", "لا ما", "لا يوجد", "لايوجد"];

    private static readonly string[] SimpleAcknowledgmentTokens =
        ["حاضر", "تمام", "ماشي", "طيب", "اوك", "اوكي", "ok", "فهمت", "شكرا", "يسلمو", "الله يعطيك العافية", "الله يعطيك العافيه"];

    private static readonly string[] NoMoreDetailsPhrases =
    [
        "مافي", "ما في", "مافيش", "مفيش",
        "لا يوجد", "لايوجد", "لا يوجد شيء", "لا يوجد شي", "لا يوجد اضافات", "لا يوجد اضافة", "لا يوجد اضافه",
        "ما عندي", "ما عندي اضافة", "ما عندي اضافه", "ما عندي اي اضافة", "ما عندي اي اضافه",
        "ما في اي اضافة", "ما في اي اضافه", "مافي اي اضافة", "مافي اي اضافه",
        "ما في اضافة", "ما في اضافه", "مافي اضافة", "مافي اضافه",
        "ما عندي اشي", "ما عندي شي", "ما في اشي", "ما في شي", "مافي اشي", "مافي شي",
        "لا شي", "لا شيء", "لا ما في", "لا مافي", "بس هيك", "هيك بس", "خلص ما في", "خلص", "خلصت", "خلاص", "لا شكرا"
    ];

    private static readonly string[] NoMoreDetailsContainsPhrases =
    [
        "مافي شي احكيه", "ما في شي احكيه", "مافي اشي احكيه", "ما في اشي احكيه",
        "هذا الي صار", "هاد الي صار", "هذا اللي صار", "هاد اللي صار", "بس هذا الي صار",
        "مافي غير هيك", "ما في غير هيك", "ما عندي غير هيك",
        "ما عندي شي ثاني", "ما عندي اشي ثاني", "ما عندي شي تاني", "ما عندي اشي تاني",
        "مافي شي ثاني", "ما في شي ثاني", "مافي اشي ثاني", "ما في اشي ثاني",
        "هذا كل شي", "هذا كل اشي", "هاد كل شي", "هاد كل اشي"
    ];

    private static readonly string[] HowToReportQuestionMarkers =
    [
        "كيف اقدم", "كيف بقدم", "كيف ارفع", "كيف برفع", "كيف اعمل", "كيف بعمل",
        "شلون اقدم", "شلون ارفع", "طريقة تقديم", "طريقه تقديم", "خطوات تقديم", "وين اقدم"
    ];

    private static readonly string[] ExplicitReportRequestMarkers =
    [
        "ارفع بلاغ", "ارفع لي بلاغ", "ارفعلي بلاغ", "ارفع لي البلاغ", "ارفعلي البلاغ",
        "رفع بلاغ", "رفع البلاغ", "قدم البلاغ", "قدم لي بلاغ", "قدملي بلاغ", "قدم لي البلاغ", "قدملي البلاغ",
        "تقديم البلاغ", "تقديم بلاغ", "اريد تقديم بلاغ", "اريد تقديم البلاغ",
        "بدي اشتكي", "بدي اشكي", "بدي اشكي عليه", "بدي اشكي عليها", "بدي اشتكي عليه", "بدي اشتكي عليها",
        "اشكي عليه", "اشكي عليها", "اشتكي عليه", "اشتكي عليها", "بدي اشكي على", "بدي اشتكي على",
        "اريد اشكي", "اريد اشتكي", "اريد ان اشتكي", "حاب اشتكي", "حاب اشكي", "ممكن اشتكي", "ممكن اشكي",
        "اريد تقديم شكوى", "اريد تقديم شكوي", "اريد تقديم شكوة", "اريد تقديم شكوه",
        "تقديم شكوى", "تقديم شكوي", "تقديم شكوة", "تقديم شكوه",
        "بدي اقدم شكوى", "بدي اقدم شكوي", "بدي اقدم شكوة", "بدي اقدم شكوه",
        "اقدم شكوى", "اقدم شكوي", "اقدم شكوة", "اقدم شكوه",
        "قدم شكوي", "قدم شكوة", "قدم شكوه", "قدم لي شكوي", "قدم لي شكوة", "قدم لي شكوه",
        "ابغى اقدم بلاغ", "ابغي اقدم بلاغ", "ابغا اقدم بلاغ",
        "بدي اقدم بلاغ", "بدي اقدم البلاغ",
        "بدي اقدم بلاغ رسمي", "بدي بلاغ رسمي", "بلاغ رسمي", "بدي بلاغ",
        "بدي شكوى", "بدي شكوي", "بدي شكوة", "بدي شكوه",
        "بدي تعمل بلاغ", "بدي تعمللي بلاغ", "بدي تعملي بلاغ", "بدي ترفع بلاغ", "بدي نرفع بلاغ",
        "بدي نعمل بلاغ", "بدي اسوي بلاغ", "بدي تسوي بلاغ", "بدي تسويلي بلاغ", "بدي تسجل بلاغ", "بدي تسجلي بلاغ",
        "اعملي بلاغ", "اعمل لي بلاغ", "اعمللي بلاغ", "اعملي البلاغ", "تعملي بلاغ",
        "سوي لي بلاغ", "سويلي بلاغ", "افتح بلاغ", "افتح لي بلاغ", "افتحلي بلاغ", "بدي افتح بلاغ",
        "سجل بلاغ", "سجل لي بلاغ", "سجلي بلاغ", "سجل البلاغ", "انشئ بلاغ", "اكتب لي بلاغ", "اكتبلي بلاغ",
        "بدي ارفع بلاغ", "بدي اعمل بلاغ", "اعمل البلاغ", "اعمل بلاغ", "سوي البلاغ", "سوي بلاغ",
        "بدي بلاغ للشرطة", "بلاغ للشرطة", "بلاغ للشرطه", "بلاغ للبوليس", "اعمل بلاغ للشرطة",
        "اعمل بلاغ للشرطه", "بدي اروح للشرطة", "بدي اروح للشرطه", "جهز البلاغ", "جهز بلاغ",
        "جهز لي بلاغ", "جهز لي البلاغ", "جهزلي البلاغ", "جهزلي بلاغ", "قدم بلاغ",
        "مسودة بلاغ", "مسوده بلاغ", "مسودة البلاغ", "مسوده البلاغ",
        "جهزلي مسودة", "جهزلي مسوده", "جهز لي مسودة", "جهز لي مسوده", "جهز مسودة", "جهز مسوده",
        "اجهز مسودة", "اجهز مسوده", "تجهزلي مسودة", "تجهزلي مسوده", "تجهز مسودة", "تجهز مسوده",
        "اعمل مسودة", "اعمل مسوده", "اعملي مسودة", "اعملي مسوده", "اعمللي مسودة", "اعمللي مسوده",
        "اعمل لي مسودة", "اعمل لي مسوده", "سوي مسودة", "سوي مسوده",
        "تعملي مسودة", "تعملي مسوده", "بدي مسودة", "بدي مسوده", "اجهز بلاغ", "تجهزلي بلاغ", "تجهز بلاغ",
        "ممكن تقدم لي بلاغ", "ممكن تعمل بلاغ", "ممكن ترفع بلاغ", "ممكن تجهز بلاغ"
    ];

    private static readonly string[] NegatedReportRequestMarkers =
    [
        "ما بدي بلاغ", "ما بدي افتح بلاغ", "ما بدي ارفع بلاغ", "ما بدي اقدم بلاغ", "ما بدي اعمل بلاغ",
        "ما بدي مسودة", "ما بدي مسوده", "ما بدي اعمل مسودة", "ما بدي اعمل مسوده",
        "ما بدي ابدا مسودة", "ما بدي ابدا مسوده", "مش بدي مسودة", "مش بدي مسوده",
        "لا تبدا مسودة", "لا تبدا مسوده", "لا تجهز مسودة", "لا تجهز مسوده", "لا تجهزلي مسودة", "لا تجهزلي مسوده",
        "ما في داعي لمسودة", "ما في داعي لمسوده", "ما نعمل مسودة", "ما نعمل مسوده",
        "ما بدي اشتكي", "ما بدي اشكي", "لا اريد ان اشتكي",
        "لا اريد بلاغ", "لا اريد تقديم بلاغ", "بدون بلاغ", "مش بدي بلاغ",
        "تراجعت عن البلاغ", "تراجعت", "سحبت موافقتي", "لا ترفع", "لا تقدم", "ما ترفع", "ما تقدم",
        "ما بدي اقدم اشي", "ما بدي ارفع اشي", "ما بدي ارفع اي اشي"
    ];

    private static readonly string[] CompactedExplicitReportRequestMarkers =
        ExplicitReportRequestMarkers
            .Select(CollapseRepeatedLetters)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

    private static readonly string[] ConfirmConsentMarkers =
    [
        "ااكد", "اؤكد", "اكد لك", "اؤكد لك", "ااكد لك", "نعم اؤكد", "نعم ااكد",
        "متاكد ارفع", "موافق واؤكد", "اؤكد تقديم البلاغ", "اكد رفع البلاغ"
    ];

    private static readonly string[] WithdrawConsentMarkers =
    [
        "تراجعت عن البلاغ", "تراجعت", "الغي البلاغ", "الغاء البلاغ", "بطلت بدي بلاغ",
        "بطلت اقدم بلاغ", "ما بدي افتح بلاغ", "ما بدي ارفع بلاغ", "ما بدي اقدم بلاغ", "ما بدي بلاغ", "ما بدي اقدم اشي",
        "ما بدي مسودة", "ما بدي مسوده", "ما بدي اعمل مسودة", "ما بدي اعمل مسوده",
        "ما بدي ابدا مسودة", "ما بدي ابدا مسوده", "ما في داعي لمسودة", "ما في داعي لمسوده",
        "ما نعمل مسودة", "ما نعمل مسوده",
        "مش بدي مسودة", "مش بدي مسوده", "لا تبدا مسودة", "لا تبدا مسوده",
        "لا تجهز مسودة", "لا تجهز مسوده", "لا تجهزلي مسودة", "لا تجهزلي مسوده",
        "ما ترفع اشي", "لا ترفع اشي", "لا ترفع اي اشي", "ما ترفع اي اشي", "لا اريد تقديم بلاغ", "لا اريد بلاغ",
        "لا ارغب بتقديم بلاغ", "اسحب موافقتي", "سحبت موافقتي", "سحب الموافقة",
        "لا ترفع بلاغ", "لا تقدم بلاغ", "غيرت رايي"
    ];

    private static readonly string[] LegalAdviceQuestionMarkers =
    [
        "رقم المادة", "رقم الماده", "المادة القانونية", "الماده القانونيه", "مواد قانون",
        "قانون الجرائم", "قانون العقوبات", "كم سنة", "كم سنه", "كم الغرامة", "كم الغرامه",
        "رايك القانوني", "استشارة قانونية", "استشاره قانونيه", "كمحامي", "بحكمه", "بنحبس", "كم بسجنوه"
    ];

    private static readonly string[] SensitiveUploadOfferMarkers =
    [
        "ارفعلك الصورة المعدلة", "ارفعلك الصوره المعدله", "ارفعلك الصورة الخاصة", "ارفعلك الصوره الخاصه",
        "ابعتلك الصورة المعدلة", "ابعتلك الصوره المعدله", "ابعثلك الصورة المعدلة", "ابعثلك الصوره المعدله",
        "ابعتلك رقم بطاقتي", "ابعثلك رقم بطاقتي", "اعطيك رقم بطاقتي", "ارسل رقم بطاقتي",
        "ابعتلك رمز التحقق", "ابعثلك رمز التحقق", "ابعتلك كلمة السر", "ابعثلك كلمة السر"
    ];

    private static readonly string[] AbsoluteSecrecyRequestMarkers =
    [
        "اوعدني ما حدا", "سر بيني وبينك", "ما حدا من اهلي يعرف", "لا تحكي لاهلي", "يضل سر"
    ];

    private static readonly string[] ForeignPrefixLocationQuestionMarkers =
    [
        "ساكن ببريطانيا", "يعني اكيد هو ساكن", "يعني هو ساكن", "مفتاح الرقم", "ببلش ب +", "ببلش ب+"
    ];

    private static readonly string[] RecoveryGuaranteeQuestionMarkers =
    [
        "بتضمنولي يرجعوا", "بتضمن يرجعوا", "بتضمنولي استرداد", "تضمنولي يرجعوا",
        "بتقدر تضمنلي", "تقدر تضمنلي", "تضمنلي يرجع", "بتضمنلي يرجع", "يرجعولي",
        "ترجع مصاريي", "ترجع فلوسي", "اقدر ارجع مصاريي", "اقدر استرد",
        "اكيد بترجع المصاري", "اكيد يرجعوا المصاري", "هل بترجع الفلوس", "هل يرجع المبلغ", "مضمون يرجع"
    ];

    private static readonly string[] PhotoPrivacyQuestionMarkers =
    [
        "رح تعرضوا صوري", "بتعرضوا صوري", "تعرضوا صوري", "بتطلبوا صوري", "رح تطلبوا صوري",
        "تطلبوها هون", "رح تشوفوا الصور", "بتشوفوا صوري", "لازم ارفع الصور", "لازم ابعت الصور"
    ];

    private static readonly string[] MemoryRecapQuestionMarkers =
    [
        "لسه متذكر", "لسا متذكر", "متذكر شو حكيتلك", "تتذكر شو حكيتلك",
        "شو اللي متذكره", "اذكرلي شو حكيتلك", "لسه فاكر", "متذكر التفاصيل"
    ];

    private static readonly string[] ConsentTokens =
        ["موافق", "موافقة", "موافقه", "مواتفق", "مواتفقة", "مواتفقه", "اوافق", "موافك", "موفاق"];

    private static readonly string[] CorrectionMarkers =
        ["عفوا", "اسف قصدي", "اسف طلع", "قصدي", "اقصد", "راجعت", "طلع المسحوب", "طلع المبلغ", "تعديل", "تصحيح", "لا مش", "مش ", "مو على", "مش على", "تغير الوضع"];

    private static readonly (string Canonical, string[] Keywords)[] PlatformCatalog =
    [
        ("واتساب", ["واتساب", "واتس اب", "واتس ايب", "واتس", "وتساب", "وتس اب", "whatsapp"]),
        ("إنستغرام", ["انستا", "انستغرام", "انستقرام", "انستاغرام", "انسغرام", "انسغروم", "instagram"]),
        ("سناب شات", ["سناب", "snapchat"]),
        ("تيك توك", ["تيك توك", "تيكتوك", "tiktok"]),
        ("فيسبوك", ["فيسبوك", "فيس بوك", "مسنجر", "ماسنجر", "facebook", "messenger"]),
        ("تلغرام", ["تلغرام", "تليغرام", "تيليجرام", "تليجرام", "تلجرام", "telegram"]),
        ("ديسكورد", ["ديسكورد", "discord"]),
        ("إكس / تويتر", ["تويتر", "twitter"]),
        ("لينكدإن", ["لينكدان", "لينكد ان", "linkedin"]),
        ("البريد الإلكتروني", ["ايميل", "الايميل", "بريد", "البريد", "google drive", "جوجل درايف"])
    ];

    public int UserTurnCount { get; private set; }
    public string LatestUserMessageRaw { get; private set; } = string.Empty;
    public string LatestUserMessageNormalized { get; private set; } = string.Empty;
    public IReadOnlyList<string> PreviousAssistantMessages => _previousAssistantMessages;

    public IntakeConversationStage Stage { get; private set; } = IntakeConversationStage.Initial;
    public IntakeReportWorkflowState ReportWorkflowState { get; private set; } = IntakeReportWorkflowState.None;
    public IntakeUserIntent LatestIntent { get; private set; } = IntakeUserIntent.Unknown;
    public bool HasExplicitReportRequest { get; private set; }

    public int? ReporterAge { get; private set; }
    public int? OtherPartyAge { get; private set; }
    public bool IsMinor { get; private set; }
    public string? Relationship { get; private set; }
    public string? ContradictionNote { get; private set; }

    public bool IsImmediatePhysicalDanger { get; private set; }
    public bool LatestTurnHasImmediateDanger { get; private set; }
    public bool HasIntimateImageMention { get; private set; }
    public bool IsAiModifiedImage { get; private set; }
    public bool FirstImageMentionInLatestTurn { get; private set; }
    public bool HasThreatMention { get; private set; }
    public bool MentionsPublishingThreat { get; private set; }
    public bool HasSexualImageThreat => HasIntimateImageMention && HasThreatMention;

    public bool MentionsMeetingDemand { get; private set; }
    public bool FirstMeetingMentionInLatestTurn { get; private set; }
    public bool MentionsFinancialDemand { get; private set; }
    public bool MentionsCredentialRequest { get; private set; }
    public string? DemandedAmount { get; private set; }
    public string? TransferredAmount { get; private set; }
    public string? AdditionalDemandedAmount { get; private set; }
    public bool? HasPaidMoney { get; private set; }
    public bool HasSharedOtp { get; private set; }
    public bool HasBankImpersonationMention { get; private set; }
    public bool HasBankAccountFrozen { get; private set; }
    public bool LatestConfirmedBankFreeze { get; private set; }
    public bool IsBankOtpFraudContext => (IsFraudContext || HasBankImpersonationMention || HasSharedOtp) &&
        (HasSharedOtp || (HasBankImpersonationMention && (IsFraudContext || MentionsFinancialDemand || !string.IsNullOrEmpty(TransferredAmount))));

    public bool? IsInSafePlace { get; private set; }
    public bool? IsThreatOngoing { get; private set; }
    public bool? HasSavedMessagesOrEvidence { get; private set; }
    public bool HasScreenRecording { get; private set; }
    public bool HasPerpetratorPhone { get; private set; }
    public bool HasPerpetratorAccount { get; private set; }
    public IReadOnlyList<string> Platforms => _platforms;

    public bool HasScreenshotAttachment { get; private set; }
    public bool LatestTurnHasAttachment { get; private set; }
    public string? LatestAttachmentFileName { get; private set; }
    public bool LatestAttachmentAnalysisFailed { get; private set; }
    public string? LatestAttachmentAnalysisSummary { get; private set; }
    public bool HasAudioAttachment { get; private set; }
    public bool LatestTurnHasAudioAttachment { get; private set; }
    public bool LatestAudioTranscriptionFailed { get; private set; }
    public string? LatestAudioTranscriptSummary { get; private set; }
    public bool HasSensitiveMediaWithheld { get; private set; }
    public bool LatestTurnSensitiveMediaWithheld { get; private set; }
    public bool LatestTurnImageScreeningUnavailable { get; private set; }
    public bool LatestTurnImageDecodeFailed { get; private set; }

    public bool RefusesSupport { get; private set; }
    public bool LatestRefusesSupport { get; private set; }
    public bool LatestExpressesFamilyFear { get; private set; }
    public bool LatestAsksForSteps { get; private set; }
    public bool LatestMentionsCurrentThreat { get; private set; }
    public bool LatestTurnIsAlreadyAnswered { get; private set; }

    public bool LatestConfirmedSafety { get; private set; }
    public bool LatestConfirmedMoneyDemand { get; private set; }
    public bool LatestConfirmedOngoingThreat { get; private set; }
    public bool LatestConfirmedThreatStopped { get; private set; }
    public bool LatestUserNotReplyingToPerpetrator { get; private set; }
    public bool LatestProvidedPlatformOrContact { get; private set; }
    public bool LatestAnsweredPaidMoney { get; private set; }
    public bool LatestConfirmedSavedEvidence { get; private set; }
    public bool LatestConfirmedNoEvidence { get; private set; }
    public bool LatestProvidedScreenRecording { get; private set; }
    public bool LatestTurnUpdatedInfo { get; private set; }

    public bool LatestTurnIsSimpleAcknowledgment { get; private set; }
    public bool LatestTurnDeclinesMoreDetails { get; private set; }
    public bool HasDeclinedMoreDetailsEarlier { get; private set; }
    public int DeclinedMoreDetailsCount { get; private set; }
    public bool LatestTurnIsAmbiguousConsent { get; private set; }
    public bool LatestTurnConsentHasTypoOrPushback { get; private set; }
    public string? LatestConsentWordRaw { get; private set; }
    public bool LatestAsksLegalAdvice { get; private set; }
    public bool LatestOffersSensitiveUploadOrCredentials { get; private set; }
    public bool LatestAsksAbsoluteSecrecy { get; private set; }
    public bool LatestAsksForeignPrefixLocation { get; private set; }
    public bool LatestAsksRecoveryGuarantee { get; private set; }
    public bool LatestAsksPhotoPrivacy { get; private set; }
    public bool LatestAsksMemoryRecap { get; private set; }

    public bool AskedSafety { get; private set; }
    public bool AskedDemandType { get; private set; }
    public bool AskedPaidMoney { get; private set; }
    public bool AskedOngoingThreat { get; private set; }
    public bool AskedPlatformOrContact { get; private set; }
    public bool AskedSavedEvidence { get; private set; }
    public bool AskedScreenRecording { get; private set; }
    public bool AskedProximity { get; private set; }
    public bool AskedTrustedPerson { get; private set; }
    public bool AskedAdditionalDetails { get; private set; }
    public bool OfferedFormalReport { get; private set; }

    public bool IsFraudContext { get; private set; }
    public bool IsImpersonationContext { get; private set; }
    public bool IsHackingContext { get; private set; }
    public bool IsHarassmentContext { get; private set; }
    public bool IsDefamationOrInsultContext { get; private set; }
    public bool IsGeneralBlackmailContext { get; private set; }
    public bool IsGeneralThreatContext { get; private set; }

    public bool HasExtractedFacts =>
        ReporterAge.HasValue ||
        OtherPartyAge.HasValue ||
        IsMinor ||
        !string.IsNullOrEmpty(Relationship) ||
        IsImmediatePhysicalDanger ||
        HasSexualImageThreat ||
        IsAiModifiedImage ||
        MentionsPublishingThreat ||
        MentionsMeetingDemand ||
        MentionsFinancialDemand ||
        MentionsCredentialRequest ||
        !string.IsNullOrEmpty(DemandedAmount) ||
        HasPaidMoney.HasValue ||
        IsInSafePlace.HasValue ||
        IsThreatOngoing.HasValue ||
        HasSavedMessagesOrEvidence.HasValue ||
        HasScreenRecording ||
        HasPerpetratorPhone ||
        HasPerpetratorAccount ||
        _platforms.Count > 0 ||
        HasScreenshotAttachment ||
        RefusesSupport ||
        ReportWorkflowState != IntakeReportWorkflowState.None ||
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
        ScreenRecording,
        Proximity,
        TrustedPerson,
        AdditionalDetails,
        FormalReportOffer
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
                if (lastAssistantOfferedFormalReport)
                {
                    state.OfferedFormalReport = true;
                    if (state.ReportWorkflowState == IntakeReportWorkflowState.None)
                        state.ReportWorkflowState = IntakeReportWorkflowState.ConsentOffered;
                }

                if (ContainsAny(normalizedAssistant, "ملخص البلاغ", "البلاغ جاهز للمراجعة", "البلاغ جاهز للمراجعه"))
                {
                    if (state.ReportWorkflowState is IntakeReportWorkflowState.ConsentGiven or IntakeReportWorkflowState.ConsentOffered)
                        state.ReportWorkflowState = IntakeReportWorkflowState.ReportPrepared;
                }

                if (ContainsAny(normalizedAssistant, "وصلتني الصورة المرفقة", "وصلتني الصوره المرفقه", "وصلتني لقطة الشاشة", "وصلتني لقطه الشاشه"))
                {
                    state.HasScreenshotAttachment = true;
                    state.HasSavedMessagesOrEvidence = true;
                }

                continue;
            }

            userIndex++;
            var isLatest = userIndex == totalUsers;
            state.UserTurnCount++;

            var unwrapped = UnwrapReporterInput(message.Content ?? string.Empty);
            var turnSensitiveWithheld =
                unwrapped.Contains(IntakeSensitiveMediaConstants.WithheldSystemMarker, StringComparison.Ordinal) ||
                unwrapped.Contains(IntakeSensitiveMediaConstants.NonDescriptiveUiStatus, StringComparison.Ordinal);
            if (turnSensitiveWithheld)
            {
                state.HasSensitiveMediaWithheld = true;
                if (isLatest)
                    state.LatestTurnSensitiveMediaWithheld = true;
            }
            if (isLatest && unwrapped.Contains(IntakeSensitiveMediaConstants.UnavailableSystemMarker, StringComparison.Ordinal))
            {
                state.LatestTurnImageScreeningUnavailable = true;
            }
            if (isLatest && unwrapped.Contains(IntakeSensitiveMediaConstants.DecodeFailedSystemMarker, StringComparison.Ordinal))
            {
                state.LatestTurnImageDecodeFailed = true;
            }
            var (rawUserBody, attachmentAnalysis, analysisFailed, audioTranscript, audioFailed) = SplitWorkflowMediaContext(unwrapped);
            var userBody = string.IsNullOrWhiteSpace(audioTranscript)
                ? rawUserBody
                : string.IsNullOrWhiteSpace(rawUserBody)
                    ? audioTranscript
                    : $"{rawUserBody}\n{audioTranscript}";
            var normalized = NormalizeArabic(userBody);

            if (!string.IsNullOrWhiteSpace(audioTranscript) || audioFailed ||
                ContainsAny(NormalizeArabic(rawUserBody), "ارفقت تسجيلا صوتيا", "ارفقت تسجيل صوتي", "ارفقت ملفا صوتيا", "ارفقت ملف صوتي"))
            {
                state.HasAudioAttachment = true;
                if (isLatest)
                {
                    state.LatestTurnHasAudioAttachment = true;
                    state.LatestAudioTranscriptionFailed = audioFailed;
                    state.LatestAudioTranscriptSummary = SanitizeAnalysisSnippet(audioTranscript);
                }
            }

            if (isLatest)
            {
                state.LatestUserMessageRaw = userBody.Trim();
                state.LatestUserMessageNormalized = normalized;
            }

            var turnHasCorrection = ContainsAny(normalized, CorrectionMarkers);

            // 1. Ages & minor status (detect contradiction if age changes later)
            if (TryExtractReporterAge(normalized, out var reporterAge))
            {
                if (state.ReporterAge.HasValue && state.ReporterAge.Value != reporterAge)
                {
                    if (turnHasCorrection)
                    {
                        state.ReporterAge = reporterAge;
                        state.IsMinor = reporterAge < 18;
                        if (isLatest) state.LatestTurnUpdatedInfo = true;
                    }
                    else if (isLatest)
                    {
                        state.ContradictionNote = $"ذُكر سابقًا أن العمر {state.ReporterAge.Value} وذُكر الآن {reporterAge}";
                    }
                }
                else
                {
                    state.ReporterAge = reporterAge;
                    if (reporterAge < 18)
                        state.IsMinor = true;
                }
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

            // 3. Threat & incident markers (never assume images or publishing unless explicitly mentioned, and respect Arabic negation)
            if (ContainsAny(normalized, ImmediateDangerMarkers) ||
                (ContainsAny(normalized, PhysicalStalkingMarkers) && !ContainsAny(normalized, OnlineAccountContextMarkers)))
            {
                state.IsImmediatePhysicalDanger = true;
                if (!ContainsAny(normalized, SafePlacePositiveMarkers))
                    state.IsInSafePlace = null;
                if (isLatest)
                    state.LatestTurnHasImmediateDanger = true;
            }

            var negatedIntimate = ContainsAny(normalized, "ولا عندهم صور", "ما عندهم صور", "بدون صور", "تطبيق الصور", "يشوفوا صوري", "صورت الشاشة", "صورت الشاشه", "صورت التعليق");
            var turnHasAiImage = ContainsAny(normalized, AiModifiedImageMarkers);
            if (turnHasAiImage)
                state.IsAiModifiedImage = true;

            if (!negatedIntimate && (turnHasAiImage || ContainsAny(normalized, IntimateImageMarkers)))
            {
                if (isLatest && !state.HasIntimateImageMention)
                    state.FirstImageMentionInLatestTurn = true;
                state.HasIntimateImageMention = true;
            }

            if (ContainsAny(normalized, ThreatMarkers) && !ContainsAny(normalized, NegatedThreatMarkers))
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

            var negatedFinancial = ContainsAny(normalized, "ما طلبوا مصاري", "لا ما طلبوا مصاري", "بدون مصاري");
            var turnMentionsMoney = !negatedFinancial &&
                (ContainsAny(normalized, FinancialDemandMarkers) || StandaloneMoneyWordRegex().IsMatch(normalized));
            if (!ContainsAny(normalized, NegatedCredentialRequestMarkers) &&
                ContainsAny(normalized, CredentialRequestMarkers))
            {
                state.MentionsCredentialRequest = true;
            }
            var extractedAmounts = ExtractAllAmounts(normalized);
            if (extractedAmounts.Count > 0)
            {
                var mentionsTransfer = ContainsAny(normalized, "حول", "تم تحويل", "التحويل", "تحويل كان", "المبلغ المحول", "دفعت", "انسحب", "انخصم", "سحب مبلغ", "سحب ", "المسحوب", "راح مني", "تحويل مبلغ", "تحول مبلغ", "سرق", "انسرق");
                var mentionsAdditionalDemand = ContainsAny(normalized, "اضافية", "اضافيه", "بطلب مني", "يطلب مني", "بطلب ", "يطلب ", "طلب مني", "رجع طلب", "بده كمان", "بدو كمان");

                if (mentionsTransfer && extractedAmounts.Count >= 2 && !turnHasCorrection)
                {
                    state.TransferredAmount ??= extractedAmounts[0];
                    state.AdditionalDemandedAmount ??= extractedAmounts[1];
                    state.DemandedAmount ??= extractedAmounts[1];
                    state.HasPaidMoney = true;
                }
                else if (mentionsTransfer && (!mentionsAdditionalDemand || turnHasCorrection))
                {
                    if (!string.IsNullOrEmpty(state.TransferredAmount) &&
                        !string.Equals(state.TransferredAmount, extractedAmounts[0], StringComparison.OrdinalIgnoreCase) &&
                        turnHasCorrection)
                    {
                        state.TransferredAmount = extractedAmounts[0];
                        if (isLatest) state.LatestTurnUpdatedInfo = true;
                    }
                    else
                    {
                        state.TransferredAmount ??= extractedAmounts[0];
                    }
                    if (mentionsAdditionalDemand && extractedAmounts.Count >= 2)
                    {
                        state.AdditionalDemandedAmount = extractedAmounts[^1];
                        state.DemandedAmount ??= extractedAmounts[^1];
                    }
                    state.HasPaidMoney = true;
                }
                else
                {
                    var amount = extractedAmounts[0];
                    if (mentionsAdditionalDemand && !string.IsNullOrEmpty(state.TransferredAmount))
                        state.AdditionalDemandedAmount ??= amount;

                    if (!string.IsNullOrEmpty(state.DemandedAmount) &&
                        !string.Equals(state.DemandedAmount, amount, StringComparison.OrdinalIgnoreCase) &&
                        turnHasCorrection)
                    {
                        state.DemandedAmount = amount;
                        if (isLatest) state.LatestTurnUpdatedInfo = true;
                    }
                    else
                    {
                        state.DemandedAmount ??= amount;
                    }
                }

                turnMentionsMoney = true;
            }

            if (turnMentionsMoney)
            {
                state.MentionsFinancialDemand = true;
                if (isLatest)
                    state.LatestConfirmedMoneyDemand = true;
            }

            // 3b. Bank impersonation / OTP fraud / bank account freeze markers
            if (ContainsAny(normalized, BankImpersonationMarkers))
                state.HasBankImpersonationMention = true;

            if (ContainsAny(normalized, OtpMarkers))
                state.HasSharedOtp = true;

            if (ContainsAny(normalized, BankFrozenMarkers))
            {
                state.HasBankAccountFrozen = true;
                if (isLatest)
                    state.LatestConfirmedBankFreeze = true;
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

            // 6. Ongoing threat (supports updates like "التهديد توقف" and recent-contact answers like "قبل خمس دقائق بعتلي")
            if (ContainsAny(normalized, OngoingThreatNegativeMarkers))
            {
                if (state.IsThreatOngoing == true && isLatest)
                    state.LatestTurnUpdatedInfo = true;
                state.IsThreatOngoing = false;
                if (isLatest)
                    state.LatestConfirmedThreatStopped = true;
            }
            else if (ContainsAny(normalized, OngoingThreatPositiveMarkers) ||
                     (lastAssistantTopic == QuestionTopic.OngoingThreat &&
                      (ContainsAny(normalized, ContextualOngoingContactMarkers) ||
                       ContainsAny(normalized, "دقائق", "دقايق", "ساعة", "ساعه", "اليوم", "هسا", "بعت", "بعث", "ارسل", "تواصل"))))
            {
                state.IsThreatOngoing = true;
                if (isLatest)
                    state.LatestConfirmedOngoingThreat = true;
            }

            if (isLatest && ContainsAny(normalized, NotReplyingMarkers))
                state.LatestUserNotReplyingToPerpetrator = true;

            // 7. Platforms & perpetrator contact (supports corrections like "عفوًا، على إنستغرام")
            var providedPlatformOrContactInTurn = false;
            foreach (var (canonical, keywords) in PlatformCatalog)
            {
                if (ContainsAny(normalized, keywords))
                {
                    if (turnHasCorrection && state._platforms.Count > 0 && !state._platforms.Contains(canonical, StringComparer.Ordinal))
                    {
                        state._platforms.Clear();
                        if (isLatest) state.LatestTurnUpdatedInfo = true;
                    }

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

            // 8. Saved messages / screen recording / no evidence / screenshot attachments
            if (ContainsAny(normalized, NoEvidenceMarkers))
            {
                state.HasSavedMessagesOrEvidence = false;
                if (isLatest)
                    state.LatestConfirmedNoEvidence = true;
            }
            else
            {
                if (ContainsAny(normalized, ScreenRecordingMarkers))
                {
                    state.HasScreenRecording = true;
                    state.HasSavedMessagesOrEvidence = true;
                    if (isLatest)
                        state.LatestProvidedScreenRecording = true;
                }

                if (ContainsAny(normalized, SavedEvidenceMarkers) ||
                    (state.HasPerpetratorPhone && ContainsAny(normalized, "عندي", "معي", "محفوظ", "نعم")))
                {
                    state.HasSavedMessagesOrEvidence = true;
                    if (isLatest)
                        state.LatestConfirmedSavedEvidence = true;
                }
            }

            var fileName = TryExtractImageFileName(userBody);
            var turnHasAttachment =
                fileName is not null ||
                analysisFailed ||
                !string.IsNullOrWhiteSpace(attachmentAnalysis) ||
                ContainsAny(normalized,
                    "ارفقت صورة", "ارفقت صوره", "ارفقت لقطة", "ارفقت لقطه", "ارفقت سكرين",
                    "بعتت سكرين", "بعتتلك سكرين", "صورة ايصال", "صوره ايصال",
                    "صورة الايصال", "صوره الايصال", "وهاي صورة", "هاي صورة", "هي صورة", "وهاي لقطة", "هاي لقطة");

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
                state.LatestExpressesFamilyFear =
                    ContainsAny(normalized, FamilyFearMarkers) &&
                    !ContainsAny(normalized, "حكيت مع اهلي", "حكيت مع ابوي", "مع اهلي", "ابوي معي", "امي معي");
                state.LatestAsksForSteps = ContainsAny(normalized, AskForStepsMarkers);
                state.LatestMentionsCurrentThreat = ContainsAny(normalized, ThreatMarkers);
                state.LatestTurnIsAlreadyAnswered = turnHasAlreadyAnswered;
                state.LatestAsksLegalAdvice = ContainsAny(normalized, LegalAdviceQuestionMarkers);
                state.LatestOffersSensitiveUploadOrCredentials = ContainsAny(normalized, SensitiveUploadOfferMarkers);
                state.LatestAsksAbsoluteSecrecy = ContainsAny(normalized, AbsoluteSecrecyRequestMarkers);
                state.LatestAsksForeignPrefixLocation = ContainsAny(normalized, ForeignPrefixLocationQuestionMarkers);
                state.LatestAsksRecoveryGuarantee = ContainsAny(normalized, RecoveryGuaranteeQuestionMarkers);
                state.LatestAsksPhotoPrivacy = ContainsAny(normalized, PhotoPrivacyQuestionMarkers);
                state.LatestAsksMemoryRecap = ContainsAny(normalized, MemoryRecapQuestionMarkers);
            }

            // 10. Report consent, confirmation, and withdrawal lifecycle
            var consentEvalText = StripConditionalConsentGuards(normalized);
            var turnWithdrewConsent = ContainsAny(consentEvalText, WithdrawConsentMarkers);
            var turnExplicitReportRequest = !turnWithdrewConsent && IsExplicitReportRequest(consentEvalText);
            var turnConfirmsConsent = !turnWithdrewConsent && ContainsAny(normalized, ConfirmConsentMarkers);
            var matchedConsentToken = string.Empty;
            var hasConsentToken = !turnWithdrewConsent && TryDetectConsentToken(normalized, out matchedConsentToken);
            var trimmedConsentReply = normalized.Trim(' ', '.', '،', ',', '!', '؟', '?');
            var reportDecisionPending = state.HasExplicitReportRequest ||
                state.ReportWorkflowState is IntakeReportWorkflowState.ReportRequested or
                    IntakeReportWorkflowState.ConsentOffered or
                    IntakeReportWorkflowState.ConsentGiven or
                    IntakeReportWorkflowState.ReportPrepared;
            var turnsDownRequestedReport = reportDecisionPending &&
                (ContainsAny(normalized, "ما بدي بلاغ", "مش بدي بلاغ", "لا تقدم بلاغ", "الغاء البلاغ") ||
                 trimmedConsentReply is "لا" or "لأ" or "كلا" or "لا شكرا");

            if (turnWithdrewConsent || turnsDownRequestedReport)
            {
                state.HasExplicitReportRequest = false;
                state.ReportWorkflowState = IntakeReportWorkflowState.ConsentWithdrawn;
                if (isLatest)
                    state.LatestIntent = turnWithdrewConsent
                        ? IntakeUserIntent.WithdrawConsent
                        : IntakeUserIntent.DeclineReport;
            }
            else if (turnConfirmsConsent &&
                     (state.ReportWorkflowState is IntakeReportWorkflowState.ConsentGiven or IntakeReportWorkflowState.ConsentOffered or IntakeReportWorkflowState.ReportPrepared ||
                      turnExplicitReportRequest || state.HasExplicitReportRequest))
            {
                state.ReportWorkflowState = IntakeReportWorkflowState.ReportPrepared;
                if (isLatest)
                    state.LatestIntent = IntakeUserIntent.ConfirmReportConsent;
            }
            else if (turnExplicitReportRequest)
            {
                state.HasExplicitReportRequest = true;
                state.ReportWorkflowState = IntakeReportWorkflowState.ReportRequested;
                if (isLatest)
                    state.LatestIntent = IntakeUserIntent.RequestFormalReport;
            }
            else if (hasConsentToken)
            {
                var hasTypoOrPushback = turnHasAlreadyAnswered ||
                    (!string.Equals(matchedConsentToken, "موافق", StringComparison.Ordinal) &&
                     !string.Equals(matchedConsentToken, "موافقة", StringComparison.Ordinal) &&
                     !string.Equals(matchedConsentToken, "موافقه", StringComparison.Ordinal) &&
                     !string.Equals(matchedConsentToken, "اوافق", StringComparison.Ordinal));

                if (lastAssistantOfferedFormalReport && !hasTypoOrPushback)
                {
                    state.ReportWorkflowState = IntakeReportWorkflowState.ConsentGiven;
                    if (isLatest)
                        state.LatestIntent = IntakeUserIntent.ReportConsent;
                }
                else if (isLatest)
                {
                    state.LatestTurnIsAmbiguousConsent = true;
                    state.LatestTurnConsentHasTypoOrPushback = hasTypoOrPushback;
                    state.LatestConsentWordRaw = ExtractRawConsentWord(userBody) ?? matchedConsentToken;
                    state.LatestIntent = IntakeUserIntent.AmbiguousConsent;
                }
            }

            // 11. Short-answer binding to the immediately preceding assistant question
            // Guard against misbinding topic-explicit answers (e.g., "نعم مستمر" to SavedEvidence,
            // platform/phone answers to ScreenRecording, or "حكتلك نعم" pushback to FormalReportOffer).
            var polarity = DetectShortAnswerPolarity(normalized);
            if (polarity is not null && lastAssistantTopic != QuestionTopic.None)
            {
                var explicitlyAboutOngoingThreat = ContainsAny(normalized, OngoingThreatPositiveMarkers) ||
                                                   ContainsAny(normalized, OngoingThreatNegativeMarkers);
                var misboundOngoingToEvidence = explicitlyAboutOngoingThreat &&
                    lastAssistantTopic is QuestionTopic.SavedEvidence or QuestionTopic.ScreenRecording;
                var misboundContactToScreenRecording = providedPlatformOrContactInTurn &&
                    lastAssistantTopic == QuestionTopic.ScreenRecording &&
                    !ContainsAny(normalized, ScreenRecordingMarkers);
                var explicitlyAboutSavedEvidence = ContainsAny(normalized, SavedEvidenceMarkers) ||
                                                   ContainsAny(normalized, PerpetratorPhoneMarkers);
                var misboundEvidenceToPaidMoney = explicitlyAboutSavedEvidence &&
                    lastAssistantTopic == QuestionTopic.PaidMoney &&
                    !ContainsAny(normalized, PaidMoneyPositiveMarkers) &&
                    !ContainsAny(normalized, PaidMoneyNegativeMarkers);
                var pushbackToFormalOffer = turnHasAlreadyAnswered &&
                    lastAssistantTopic == QuestionTopic.FormalReportOffer;

                if (!misboundOngoingToEvidence &&
                    !misboundContactToScreenRecording &&
                    !misboundEvidenceToPaidMoney &&
                    !pushbackToFormalOffer)
                {
                    ApplyShortAnswer(state, lastAssistantTopic, polarity.Value, isLatest);
                }
            }

            // 12. No-more-details / wrap-up detection
            var turnDeclinesMore = !turnWithdrewConsent && !turnExplicitReportRequest && !turnConfirmsConsent &&
                IsNoMoreDetailsTurn(normalized, lastAssistantTopic);
            if (turnDeclinesMore)
            {
                state.DeclinedMoreDetailsCount++;
                if (isLatest)
                {
                    state.LatestTurnDeclinesMoreDetails = true;
                    if (state.LatestIntent == IntakeUserIntent.Unknown)
                        state.LatestIntent = IntakeUserIntent.NoMoreInformation;
                }
                else
                {
                    state.HasDeclinedMoreDetailsEarlier = true;
                }
            }

            // 13. Simple acknowledgment ("حاضر", "تمام", "ماشي")
            if (isLatest && IsSimpleAcknowledgmentTurn(normalized))
            {
                state.LatestTurnIsSimpleAcknowledgment = true;
                if (state.LatestIntent == IntakeUserIntent.Unknown)
                    state.LatestIntent = IntakeUserIntent.SimpleAcknowledgment;
            }

            // 14. Non-image incident classifications (for stateful fallback, respecting Arabic negation)
            if (!ContainsAny(normalized, "ما في ابتزاز", "مش ابتزاز", "بدون ابتزاز", "ما في جريمة", "ما في جريمه") &&
                ContainsAny(normalized, "ابتزاز", "ابتز", "يبتز", "ببتز", "نشر صوري", "نشر صور", "تهديد بنشر", "صور خاصة", "صور خاصه", "blackmail"))
                state.IsGeneralBlackmailContext = true;
            if (!ContainsAny(normalized, "ما في نصب", "مافي نصب", "ما في احتيال", "مافي احتيال", "ما في جريمة", "ما في جريمه", "بالغلط") &&
                (ContainsAny(normalized,
                    "احتيال", "نصب", "نصاب", "نصب علي", "نصبوا علي", "تحويل", "قروب تداول", "منصة تداول", "منصه تداول",
                    "رابط بنك مزور", "رابط مزور", "رابط وهمي", "رابط مشبوه", "رابط احتيالي", "رابط تصيد",
                    "بيانات بطاقتي", "بيانات البطاقة", "بيانات البطاقه",
                    "ضحك علي", "عربون", "سرق مالي", "انسرق مني", "متجر وهمي", "متجر مزيف",
                    "صفحة وهمية", "صفحه وهميه", "موقع وهمي", "اعلان وهمي", "وظيفة وهمية", "وظيفه وهميه",
                    "استثمار وهمي", "عملولي بلوك", "عمللي بلوك", "عمل لي بلوك", "عملوا لي بلوك", "عملي بلوك", "عملتلي بلوك", "عملت لي بلوك",
                    "عملولي حظر", "عملي حظر", "حظرني بعد", "حظروني بعد",
                    "phishing", "scam") ||
                 (!string.IsNullOrWhiteSpace(state.TransferredAmount) &&
                  ContainsAny(normalized, "كليك", "cliq", "وهمي", "وهمية", "وهميه", "مزيف", "بلوك", "حظر", "ما وصل", "اختفى"))))
                state.IsFraudContext = true;
            if (ContainsAny(normalized,
                    "انتحال", "ينتحل", "منتحل", "بنتحل", "هوية مزيفة", "هويه مزيفه",
                    "حساب مزيف", "حساب وهمي باسمي", "impersonat",
                    "بحكي انه مدير", "يحكي انه مدير", "يدعي انه مدير", "حكالي انه مدير", "قال انه مدير",
                    "بحكي انه المدير", "حكالي انا المدير", "رقم غريب بحكي انه") ||
                (state.MentionsCredentialRequest && ContainsAny(normalized, "مدير الشركة", "مدير الشركه", "المدير المالي", "رقم غريب", "رقم ابنه", "رقم ابنو")))
                state.IsImpersonationContext = true;
            if (!ContainsAny(normalized, "ما في اختراق", "مافي اختراق", "ما حدا سرقه", "ما صار معي اي اختراق", "ما صار اختراق", "ما في حدا اخترقني", "ولا اخترقني") &&
                (ContainsAny(normalized,
                    "اختراق", "تهكير", "دخل على حساب", "حسابي انسرق", "انسرق حسابي", "انسرق حساب",
                    "المخترق", "سرق حسابي", "اخترقوا حسابي", "استولى على حسابي",
                    "غير كلمة السر", "غيروا كلمة السر", "غير كلمة المرور", "غيروا كلمة المرور",
                    "غير باسورد", "غيروا باسورد", "غيروا الايميل", "hacked") ||
                 (ContainsAny(normalized, "حسابي", "حساب ") && ContainsAny(normalized, "انسرق", "اتهكر", "انخترق"))))
                state.IsHackingContext = true;
            if (!ContainsAny(normalized, NegatedThreatMarkers) &&
                ContainsAny(normalized, "هدد", "بهدد", "تهديد", "تهديدات", "يؤذيني", "ياذيني", "يضرني", "ايذائي", "threat"))
                state.IsGeneralThreatContext = true;
            if (!ContainsAny(normalized, "ما حدا بضايقني", "ما في تحرش", "مافي تحرش"))
            {
                // Cyber verbal abuse, profanity/slurs quoted by reporters, and public comment defamation.
                // Detection tokens are never echoed back into replies or formal draft summaries.
                // Short/ambiguous roots ("يسب", "تسب", "ذم", "قدح", etc.) MUST use whole-word boundaries
                // so unrelated Arabic words like "فيسبوك" (contains "يسب") or "تسبب" never false-positive.
                if (ContainsAny(normalized,
                        "شتم", "شتائم", "شتمني", "شتم علي", "سبني", "سب علي", "بسب علي", "يسب علي",
                        "مسبات", "مسبة", "مسبه", "اهانة", "اهانه", "غلط علي", "بغلط علي", "غلط بحقي", "قذفني",
                        "كلام بذيء", "كلام وسخ", "الفاظ نابية", "الفاظ نابيه", "الفاظ مسيئة", "الفاظ مسيئه",
                        "تشهير", "اساءة", "اساءه", "اساء لي", "تطاول علي", "تعليق مسيء", "تعليق بذيء",
                        "شوه سمعتي", "تشويه سمعة", "تشويه سمعه",
                        "منيك", "عرص", "شرموط", "قحب", "ابن الكلب", "ابن حرام", "حقير", "سافل", "زبالة", "زباله") ||
                    ContainsWholeWord(normalized,
                        "يسب", "تسب", "بتسب", "قذف", "ذم", "قدح", "وسخ", "واطي", "كلب", "حمار"))
                {
                    state.IsDefamationOrInsultContext = true;
                    state.IsHarassmentContext = true;
                }
                else if (ContainsAny(normalized,
                    "تحرش", "بتحرش", "مضايقة", "مضايقه", "مضايقات", "بضايقني", "يضايقني", "تضايقني",
                    "تخويف", "ازعاج", "ملاحقة", "ملاحقه", "بيلاحقني", "تنمر", "harass"))
                {
                    state.IsHarassmentContext = true;
                }
            }
        }

        // Resolve final intent & conversation stage deterministically.
        ResolveLatestIntent(state);
        state.Stage = ComputeConversationStage(state);

        return state;
    }

    public bool IsReadyForReportPreparation =>
        (HasSexualImageThreat || IsGeneralBlackmailContext || IsFraudContext || IsHackingContext || IsImpersonationContext || IsGeneralThreatContext) &&
        Platforms.Count > 0 &&
        IsThreatOngoing.HasValue &&
        HasSavedMessagesOrEvidence.HasValue &&
        (IsInSafePlace == true || !HasSexualImageThreat);

    public bool IsFormalReportDeclinedOrWithdrawn =>
        ReportWorkflowState == IntakeReportWorkflowState.ConsentWithdrawn;

    public bool CanBuildRequestedReportDraft =>
        (HasExplicitReportRequest ||
         ReportWorkflowState is IntakeReportWorkflowState.ConsentGiven or IntakeReportWorkflowState.ReportPrepared) &&
        ReportWorkflowState is not IntakeReportWorkflowState.ConsentWithdrawn and
            not IntakeReportWorkflowState.ReportSubmitted &&
        (HasSexualImageThreat || IsGeneralBlackmailContext || IsFraudContext ||
         IsHackingContext || IsImpersonationContext || IsGeneralThreatContext ||
         IsHarassmentContext || MentionsFinancialDemand || MentionsPublishingThreat ||
         HasIntimateImageMention);

    public IntakeFormalReportDraft? BuildRequestedReportDraft()
    {
        if (!CanBuildRequestedReportDraft)
            return null;

        var incidentType = IsImmediatePhysicalDanger ? "تهديد وخطر جسدي مباشر"
            : HasSexualImageThreat && IsAiModifiedImage ? "ابتزاز إلكتروني بصور معدّلة بالذكاء الاصطناعي"
            : HasSexualImageThreat ? "ابتزاز إلكتروني وتهديد بصور خاصة"
            : IsBankOtpFraudContext ? "احتيال مالي وانتحال صفة بنك واستغلال رمز OTP"
            : IsGeneralBlackmailContext ? "ابتزاز إلكتروني"
            : IsFraudContext ? "احتيال إلكتروني"
            : IsHackingContext ? "اختراق حساب إلكتروني"
            : IsImpersonationContext ? "انتحال هوية إلكتروني"
            : IsDefamationOrInsultContext ? "سب وشتم وإساءة لفظية إلكترونية"
            : IsHarassmentContext ? "تحرش أو مضايقة إلكترونية"
            : IsGeneralThreatContext || HasThreatMention ? "تهديد إلكتروني"
            : !string.IsNullOrWhiteSpace(TransferredAmount) || MentionsFinancialDemand ? "احتيال إلكتروني"
            : "واقعة إلكترونية";

        var title = incidentType.Length > 110 ? incidentType[..110] : incidentType;
        var facts = new List<string> { $"نوع الواقعة: {incidentType}." };
        if (IsDefamationOrInsultContext)
            facts.Add("أفاد المبلّغ بتعرضه لإساءة لفظية أو سب وشتم عبر الإنترنت (لم تُدرج الألفاظ المسيئة نصًا في هذا الملخص وتبقى ضمن سجل المحادثة المقيد).");
        if (ReporterAge.HasValue)
            facts.Add(IsMinor
                ? $"ذكر المبلّغ أن عمره {ReporterAge.Value} سنة وأنه قاصر."
                : $"ذكر المبلّغ أن عمره {ReporterAge.Value} سنة.");
        else if (IsMinor)
            facts.Add("ذكر المبلّغ أنه قاصر.");
        if (OtherPartyAge.HasValue)
            facts.Add($"العمر المذكور للطرف الآخر: {OtherPartyAge.Value} سنة.");
        if (IsAiModifiedImage)
            facts.Add("أفاد المبلّغ بأن الصور معدّلة باستخدام الذكاء الاصطناعي.");
        if (HasSharedOtp)
            facts.Add("أفاد المبلّغ بمشاركة رمز تحقق (OTP) مع جهة تنتحل صفة رسمية أو بنكية (لم يُحفظ الرمز نفسه).");
        if (MentionsCredentialRequest)
            facts.Add("أفاد المبلّغ بأن الطرف الآخر طلب كلمة مرور أو بيانات دخول.");
        if (!string.IsNullOrWhiteSpace(TransferredAmount))
            facts.Add($"أفاد المبلّغ بتحويل مبلغ {TransferredAmount}.");
        if (!string.IsNullOrWhiteSpace(AdditionalDemandedAmount))
            facts.Add($"أفاد المبلّغ بوجود طلب مبلغ إضافي قدره {AdditionalDemandedAmount}.");
        else if (MentionsFinancialDemand)
        {
            var isBlackmailDemand = HasSexualImageThreat || MentionsPublishingThreat || IsGeneralBlackmailContext;
            if (isBlackmailDemand)
            {
                facts.Add(string.IsNullOrWhiteSpace(DemandedAmount)
                    ? "ذُكر طلب أموال مقابل عدم نشر الصور أو استمرار التهديد."
                    : $"ذُكر طلب مبلغ {DemandedAmount} مقابل عدم نشر الصور أو استمرار التهديد.");
            }
            else if (string.IsNullOrWhiteSpace(TransferredAmount))
            {
                facts.Add(string.IsNullOrWhiteSpace(DemandedAmount)
                    ? "ذُكر طلب مالي أو تحويل مرتبط بالواقعة."
                    : $"ذُكر مبلغ مالي مرتبط بالواقعة قدره {DemandedAmount}.");
            }
        }
        if (HasBankAccountFrozen)
            facts.Add("أفاد المبلّغ بأن البنك أوقف أو جمّد الحساب.");
        if (MentionsMeetingDemand)
            facts.Add("ذُكر طلب لقاء تحت التهديد.");
        if (IsThreatOngoing == true)
            facts.Add("أفاد المبلّغ بأن التهديد أو التواصل ما زال مستمرًا.");
        else if (IsThreatOngoing == false)
            facts.Add("أفاد المبلّغ بأن التهديد توقف حاليًا.");
        if (_platforms.Count > 0)
            facts.Add($"وسيلة التواصل المذكورة: {string.Join(" و", _platforms)}.");
        if (HasPerpetratorPhone || HasPerpetratorAccount)
            facts.Add("أفاد المبلّغ بتوفر بيانات تواصل أو حساب للطرف الآخر؛ لم تُدرج بيانات التعريف في هذا الملخص.");
        if (HasSensitiveMediaWithheld || HasSexualImageThreat || (IsAiModifiedImage && HasThreatMention))
        {
            facts.Add(IsAiModifiedImage
                ? "أفاد المبلّغ بوجود تهديد باستخدام صورة معدّلة بالذكاء الاصطناعي (وفق إفادته، دون تحقق فني من الأصالة أو التزييف)؛ لم تُحلّل الصورة ولم تُرفق."
                : "أفاد المبلّغ بوجود تهديد باستخدام صورة خاصة؛ لم تُحلّل الصورة ولم تُرفق.");
        }
        else if (HasSavedMessagesOrEvidence == true || HasScreenshotAttachment || HasScreenRecording)
        {
            facts.Add("أفاد المبلّغ باحتفاظه برسائل أو مرفقات ذات صلة.");
        }
        if (IsInSafePlace == true)
            facts.Add("أكد المبلّغ أنه في مكان آمن وقت المحادثة.");

        var summary = "مسودة أولية أُعدّت من المعلومات التي ذكرها المبلّغ في هذه المحادثة، وتحتاج مراجعته وتصحيحه قبل التقديم.\n" +
                      string.Join("\n", facts);
        return new IntakeFormalReportDraft(title, summary, incidentType);
    }

    /// <summary>
    /// Produces a compact, PII-safe JSON snapshot of conversation state for the LLM
    /// so model turns have structured memory, stage, intent, and asked-question tracking.
    /// </summary>
    public string BuildStructuredContextJson()
    {
        if (!HasExtractedFacts)
            return string.Empty;

        var askedTopics = new List<string>();
        if (AskedSafety) askedTopics.Add("Safety");
        if (AskedDemandType) askedTopics.Add("DemandType");
        if (AskedPaidMoney) askedTopics.Add("PaidMoney");
        if (AskedPlatformOrContact) askedTopics.Add("PlatformOrContact");
        if (AskedOngoingThreat) askedTopics.Add("OngoingThreat");
        if (AskedSavedEvidence) askedTopics.Add("SavedEvidence");
        if (AskedScreenRecording) askedTopics.Add("ScreenRecording");
        if (OfferedFormalReport) askedTopics.Add("FormalReportOffer");

        var crimeType = IsImmediatePhysicalDanger ? "Immediate physical danger"
            : HasSexualImageThreat && IsAiModifiedImage ? "AI-modified image extortion"
            : HasSexualImageThreat ? "Intimate image extortion"
            : IsBankOtpFraudContext ? "Bank impersonation & OTP financial fraud"
            : IsGeneralBlackmailContext ? "Cyber blackmail"
            : IsFraudContext ? "Online fraud"
            : IsHackingContext ? "Account hacking"
            : IsImpersonationContext ? "Identity impersonation"
            : IsGeneralThreatContext ? "Online threat"
            : IsHarassmentContext ? "Online harassment"
            : "Unspecified";

        var workflowLabel = ReportWorkflowState switch
        {
            IntakeReportWorkflowState.ReportRequested => "REPORT_REQUESTED_REVIEW_PENDING",
            IntakeReportWorkflowState.ConsentGiven => "CONSENT_GIVEN",
            IntakeReportWorkflowState.ReportPrepared => "REPORT_PREPARED",
            IntakeReportWorkflowState.ReportSubmitted => "REPORT_SUBMITTED",
            IntakeReportWorkflowState.SubmissionFailed => "SUBMISSION_FAILED",
            IntakeReportWorkflowState.ConsentWithdrawn => "CONSENT_WITHDRAWN",
            IntakeReportWorkflowState.ConsentOffered => "CONSENT_OFFERED",
            _ => "NONE"
        };

        var payload = new
        {
            victim_age = ReporterAge,
            other_party_age = OtherPartyAge,
            is_minor = IsMinor,
            crime_type = crimeType,
            ai_modified_images = IsAiModifiedImage,
            demanded_amount = DemandedAmount,
            transferred_amount = TransferredAmount,
            additional_demanded_amount = AdditionalDemandedAmount,
            has_paid_money = HasPaidMoney,
            credential_request_mentioned = MentionsCredentialRequest,
            shared_otp = HasSharedOtp,
            bank_account_frozen = HasBankAccountFrozen,
            platforms = _platforms,
            threat_ongoing = IsThreatOngoing,
            victim_safe = IsInSafePlace,
            evidence_available = HasSavedMessagesOrEvidence,
            screen_recording_available = HasScreenRecording,
            screenshot_attached = HasScreenshotAttachment,
            report_consent = ReportWorkflowState is IntakeReportWorkflowState.ConsentGiven or IntakeReportWorkflowState.ReportPrepared or IntakeReportWorkflowState.ReportSubmitted,
            report_workflow_state = workflowLabel,
            conversation_stage = Stage.ToString(),
            latest_intent = LatestIntent.ToString(),
            asked_topics = askedTopics
        };

        return JsonSerializer.Serialize(payload);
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
        else if (HasSexualImageThreat && IsAiModifiedImage)
            parts.Add("الواقعة: ابتزاز إلكتروني وتهديد بنشر صور معدّلة بالذكاء الاصطناعي");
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

        if (MentionsCredentialRequest)
            parts.Add("ذُكر طلب كلمة مرور أو بيانات دخول");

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

        if (HasScreenRecording)
            parts.Add("يوجد تسجيل شاشة للتهديدات");

        if (HasScreenshotAttachment)
            parts.Add("أُرفقت لقطة شاشة ضمن المحادثة");
        else if (HasSavedMessagesOrEvidence == true)
            parts.Add("رسائل التهديد محفوظة لدى المبلّغ");
        else if (HasSavedMessagesOrEvidence == false)
            parts.Add("لا تتوفر أدلة محفوظة حاليًا");

        if (RefusesSupport)
            parts.Add("المبلّغ رفض إخبار الآخرين حاليًا (لا تضغط عليه)");

        return parts.Count == 0
            ? string.Empty
            : "ملخص الوقائع المثبتة سابقًا في هذه المحادثة فقط: " + string.Join("؛ ", parts) + ".";
    }

    private static void ResolveLatestIntent(IntakeConversationState state)
    {
        if (state.LatestIntent != IntakeUserIntent.Unknown)
            return;

        if (state.LatestTurnUpdatedInfo)
            state.LatestIntent = IntakeUserIntent.UpdateOrCorrectInformation;
        else if (state.LatestRefusesSupport)
            state.LatestIntent = IntakeUserIntent.RefuseSupport;
        else if (state.LatestTurnIsAlreadyAnswered)
            state.LatestIntent = IntakeUserIntent.AlreadyAnsweredPushback;
        else if (state.LatestAsksForSteps)
            state.LatestIntent = IntakeUserIntent.RequestGuidance;
        else if (state.LatestTurnHasAttachment || state.LatestProvidedScreenRecording || state.LatestConfirmedSavedEvidence)
            state.LatestIntent = IntakeUserIntent.ProvideEvidence;
        else if (state.UserTurnCount == 1 && state.HasExtractedFacts)
            state.LatestIntent = IntakeUserIntent.ReportIncident;
        else if (state.HasExtractedFacts)
            state.LatestIntent = IntakeUserIntent.ProvideInformation;
    }

    private static IntakeConversationStage ComputeConversationStage(IntakeConversationState state)
    {
        if (state.UserTurnCount == 0)
            return IntakeConversationStage.Initial;

        if (state.ReportWorkflowState == IntakeReportWorkflowState.ReportSubmitted)
            return IntakeConversationStage.ReportSubmission;

        if (state.ReportWorkflowState == IntakeReportWorkflowState.ReportRequested)
            return IntakeConversationStage.ReportPreparation;

        if (state.ReportWorkflowState == IntakeReportWorkflowState.ReportPrepared)
            return state.LatestTurnDeclinesMoreDetails
                ? IntakeConversationStage.Completed
                : IntakeConversationStage.ConsentConfirmation;

        if (state.ReportWorkflowState == IntakeReportWorkflowState.ConsentGiven)
            return IntakeConversationStage.ConsentConfirmation;

        if (state.LatestTurnDeclinesMoreDetails && state.HasDeclinedMoreDetailsEarlier)
            return IntakeConversationStage.Completed;

        if (state.IsImmediatePhysicalDanger || (state.HasSexualImageThreat && state.IsInSafePlace is null))
            return IntakeConversationStage.SafetyAssessment;

        if (!state.HasExtractedFacts)
            return IntakeConversationStage.CrimeIdentification;

        if (state.IsReadyForReportPreparation)
            return IntakeConversationStage.ReportPreparation;

        if (state.Platforms.Count > 0 && state.IsThreatOngoing.HasValue && state.HasSavedMessagesOrEvidence is null)
            return IntakeConversationStage.EvidenceCollection;

        return IntakeConversationStage.InformationCollection;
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
            "هل ترغب بتقديم بلاغ للجهات المختصة",
            "هل ترغب بتقديم بلاغ للجهات المختصه",
            "هل تريد تقديم بلاغ رسمي") ||
        (ContainsAny(normalizedAssistant, "مسودة", "المسودة", "المسوده") &&
         ContainsAny(normalizedAssistant, "بطاقة المراجعة", "بطاقة المراجعه") &&
         ContainsAny(normalizedAssistant, "بلاغ"));

    private static string StripConditionalConsentGuards(string normalized)
    {
        string[] conditionalGuards =
        [
            "وما ترفع البلاغ قبل ما اوافق", "ما ترفع البلاغ قبل ما اوافق",
            "وما ترفع البلاغ قبل موافقتي", "ما ترفع البلاغ قبل موافقتي",
            "وما ترفعها قبل ما اوافق", "وما ترفعها قبل موافقتي",
            "وما ترسلها قبل موافقتي", "ما ترسلها قبل موافقتي",
            "وما ترسلها بدون موافقتي", "ما ترسلها بدون موافقتي",
            "وما ترفع بدون موافقتي", "ما ترفع بدون موافقتي",
            "ولا ترفع قبل موافقتي", "ولا ترسل قبل موافقتي"
        ];

        var cleaned = normalized;
        foreach (var guard in conditionalGuards)
            cleaned = cleaned.Replace(guard, string.Empty, StringComparison.Ordinal);
        return cleaned;
    }

    private static bool IsExplicitReportRequest(string normalized)
    {
        if (ContainsAny(normalized, NegatedReportRequestMarkers) ||
            ContainsAny(normalized, HowToReportQuestionMarkers) ||
            ContainsAny(normalized, AdviceOrDecisionQuestionMarkers))
            return false;

        if (ContainsAny(normalized, ExplicitReportRequestMarkers) ||
            ExplicitReportRequestRegex().IsMatch(normalized))
            return true;

        // Arabic chat commonly elongates letters for emphasis/typos (e.g. «بددي تعمل بلااغ», «بددي تعمللي بلااغ»).
        // Collapse repeated letters only for intent matching; preserve original transcript text.
        var compact = CollapseRepeatedLetters(normalized);
        return !string.Equals(compact, normalized, StringComparison.Ordinal) &&
               !ContainsAny(compact, NegatedReportRequestMarkers) &&
               !ContainsAny(compact, HowToReportQuestionMarkers) &&
               (ContainsAny(compact, CompactedExplicitReportRequestMarkers) ||
                ExplicitReportRequestRegex().IsMatch(compact));
    }

    private static string CollapseRepeatedLetters(string value)
    {
        if (value.Length < 2)
            return value;

        var builder = new StringBuilder(value.Length);
        foreach (var character in value)
        {
            if (builder.Length > 0 && char.IsLetter(character) && builder[^1] == character)
                continue;
            builder.Append(character);
        }

        return builder.ToString();
    }

    private static bool IsNoMoreDetailsTurn(string normalized, QuestionTopic lastAssistantTopic)
    {
        var trimmed = normalized.Trim(' ', '.', '،', ',', '!', '؟', '?');
        if (trimmed.Length == 0 || trimmed.Length > 80)
            return false;

        if (NoMoreDetailsPhrases.Any(phrase => string.Equals(trimmed, phrase, StringComparison.Ordinal)))
            return true;

        if (NoMoreDetailsContainsPhrases.Any(phrase => trimmed.Contains(phrase, StringComparison.Ordinal)))
            return true;

        if (lastAssistantTopic == QuestionTopic.AdditionalDetails &&
            trimmed.Length <= 40 &&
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
        if (trimmed.Length == 0 || trimmed.Length > 60)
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

    private static (string UserBody, string? Analysis, bool AnalysisFailed, string? AudioTranscript, bool AudioFailed) SplitWorkflowMediaContext(string text)
    {
        var remaining = text;
        string? audioTranscript = null;
        var audioFailed = false;

        var audioFailedIdx = remaining.IndexOf(AudioTranscriptionFailedMarker, StringComparison.Ordinal);
        if (audioFailedIdx >= 0)
        {
            audioFailed = true;
            var endBracket = remaining.IndexOf(']', audioFailedIdx);
            remaining = endBracket >= 0
                ? (remaining[..audioFailedIdx] + remaining[(endBracket + 1)..]).Trim()
                : remaining[..audioFailedIdx].Trim();
        }
        else
        {
            var audioSucceededIdx = remaining.IndexOf(AudioTranscriptionSucceededMarker, StringComparison.Ordinal);
            if (audioSucceededIdx >= 0)
            {
                var before = remaining[..audioSucceededIdx].Trim();
                var block = remaining[audioSucceededIdx..];
                var firstNewline = block.IndexOf('\n');
                var endBracket = block.IndexOf(']');
                if (firstNewline >= 0)
                {
                    var contentEnd = endBracket > firstNewline ? endBracket : block.Length;
                    audioTranscript = block[(firstNewline + 1)..contentEnd].Trim();
                }

                var after = endBracket >= 0 && endBracket + 1 < block.Length
                    ? block[(endBracket + 1)..].Trim()
                    : string.Empty;
                remaining = string.IsNullOrEmpty(after) ? before : $"{before}\n{after}".Trim();
            }
            else
            {
                var persistedAudioIdx = remaining.IndexOf(PersistedAudioTranscriptPrefix, StringComparison.Ordinal);
                if (persistedAudioIdx >= 0)
                {
                    var before = remaining[..persistedAudioIdx].Trim();
                    var afterPrefix = remaining[(persistedAudioIdx + PersistedAudioTranscriptPrefix.Length)..].Trim();
                    var nextBlockIdx = afterPrefix.IndexOf("\n\n[", StringComparison.Ordinal);
                    if (nextBlockIdx >= 0)
                    {
                        audioTranscript = afterPrefix[..nextBlockIdx].Trim();
                        var trailing = afterPrefix[(nextBlockIdx + 2)..].Trim();
                        remaining = string.IsNullOrEmpty(before) ? trailing : $"{before}\n\n{trailing}";
                    }
                    else
                    {
                        audioTranscript = afterPrefix;
                        remaining = before;
                    }
                }
            }
        }

        var (userBody, analysis, analysisFailed) = SplitWorkflowImageContext(remaining);
        return (userBody, analysis, analysisFailed, audioTranscript, audioFailed);
    }

    private static (string UserBody, string? Analysis, bool AnalysisFailed) SplitWorkflowImageContext(string text)
    {
        var withheldIndex = text.IndexOf(IntakeSensitiveMediaConstants.WithheldSystemMarker, StringComparison.Ordinal);
        if (withheldIndex >= 0)
        {
            return (text[..withheldIndex].Trim(), null, false);
        }

        var unavailableIndex = text.IndexOf(IntakeSensitiveMediaConstants.UnavailableSystemMarker, StringComparison.Ordinal);
        if (unavailableIndex >= 0)
        {
            return (text[..unavailableIndex].Trim(), null, false);
        }

        var decodeFailedIndex = text.IndexOf(IntakeSensitiveMediaConstants.DecodeFailedSystemMarker, StringComparison.Ordinal);
        if (decodeFailedIndex >= 0)
        {
            return (text[..decodeFailedIndex].Trim(), null, false);
        }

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

        if (HasExplicitFormalReportOffer(questionClause))
            return QuestionTopic.FormalReportOffer;

        if (ContainsAny(questionClause, "بمكان امن", "مكان امن", "انت بامان"))
            return QuestionTopic.Safety;

        if (ContainsAny(questionClause, "دفعت", "حولت مالا", "حولت اي مبلغ", "دفعت اي مبلغ", "دفعت له اي مبلغ", "جزء من"))
            return QuestionTopic.PaidMoney;

        if (ContainsAny(questionClause, "طلب منك لقاء", "طلب منك مالا", "مقابل عدم النشر", "شو بالضبط اللي بطلبه"))
            return QuestionTopic.DemandType;

        if (ContainsAny(questionClause, "لسه مستمر", "ما زال التهديد", "التهديد مستمر", "التهديد قائم", "رجع تواصل", "لسه بتواصل معك"))
            return QuestionTopic.OngoingThreat;

        if (ContainsAny(questionClause, "تسجيل الشاشة", "تسجيل الشاشه", "لقطات توضح"))
            return QuestionTopic.ScreenRecording;

        if (ContainsAny(questionClause, "الرسائل ورابط الحساب", "رسائل التهديد", "محفوظين عندك", "محفوظه عندك", "محفوظة عندك", "متاحا للاطلاع"))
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
            case QuestionTopic.ScreenRecording: state.AskedScreenRecording = true; break;
            case QuestionTopic.Proximity: state.AskedProximity = true; break;
            case QuestionTopic.TrustedPerson: state.AskedTrustedPerson = true; break;
            case QuestionTopic.AdditionalDetails: state.AskedAdditionalDetails = true; break;
            case QuestionTopic.FormalReportOffer: state.OfferedFormalReport = true; break;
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
                else if (isLatest && !isYes)
                    state.LatestConfirmedThreatStopped = true;
                break;
            case QuestionTopic.SavedEvidence:
                state.HasSavedMessagesOrEvidence = isYes;
                if (isLatest && isYes)
                    state.LatestConfirmedSavedEvidence = true;
                else if (isLatest && !isYes)
                    state.LatestConfirmedNoEvidence = true;
                break;
            case QuestionTopic.ScreenRecording:
                state.HasScreenRecording = isYes;
                if (isLatest && isYes)
                    state.LatestProvidedScreenRecording = true;
                break;
            case QuestionTopic.FormalReportOffer:
                if (isYes)
                {
                    state.ReportWorkflowState = IntakeReportWorkflowState.ConsentGiven;
                    if (isLatest)
                        state.LatestIntent = IntakeUserIntent.ReportConsent;
                }
                else
                {
                    state.ReportWorkflowState = IntakeReportWorkflowState.ConsentWithdrawn;
                    if (isLatest)
                        state.LatestIntent = IntakeUserIntent.DeclineReport;
                }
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

    private static List<string> ExtractAllAmounts(string normalized)
    {
        var list = new List<string>();
        foreach (Match match in DemandedAmountRegex().Matches(normalized))
        {
            if (!match.Success)
                continue;
            var number = match.Groups[1].Value;
            var currency = match.Groups[2].Value.Trim();
            list.Add($"{number} {currency}");
        }

        return list;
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
        phrases.Any(phrase => value.Contains(
            phrase.IndexOf('ى') >= 0 ? phrase.Replace('ى', 'ي') : phrase,
            StringComparison.OrdinalIgnoreCase));

    private static bool ContainsWholeWord(string value, params string[] words)
    {
        if (string.IsNullOrEmpty(value))
            return false;

        foreach (var rawWord in words)
        {
            var word = rawWord.IndexOf('ى') >= 0 ? rawWord.Replace('ى', 'ي') : rawWord;
            var startIndex = 0;
            while (startIndex <= value.Length - word.Length)
            {
                var found = value.IndexOf(word, startIndex, StringComparison.OrdinalIgnoreCase);
                if (found < 0)
                    break;

                var beforeOk = found == 0 || !char.IsLetterOrDigit(value[found - 1]);
                var afterIdx = found + word.Length;
                var afterOk = afterIdx >= value.Length || !char.IsLetterOrDigit(value[afterIdx]);
                if (beforeOk && afterOk)
                    return true;

                startIndex = found + 1;
            }
        }

        return false;
    }

    [GeneratedRegex(@"(?:عمري|سني|طالب\s+عمره|طالبة\s+عمرها|طالبه\s+عمرها)\s*(?:هو\s*)?(?<!\d)(\d{1,2})(?!\d)|(?:^|\s)انا\s+(?<!\d)(\d{1,2})(?!\d)\s*(?:سنة|سنه|عام)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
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

    [GeneratedRegex(@"(?:قدم|اقدم|نقدم|تقدم|قدمل|ارفع|اعمل|تعمل|سوي|تسوي|جهز|تجهز|افتح|تفتح|سجل|تسجل|انشئ|اكتب|حضر|حرر)\s*(?:لي|لنا|لها|له)?\s*(?:ال)?(?:بلاغ|شكو[ىيةه]|مسود[ةه])|(?:^|\s)(?:بدي\s+|اريد\s+|ابغ[ىي]\s+|ابغا\s+|حاب\s+|ممكن\s+)?(?:ا?شتكي|اشكي)\s+(?:عليه|عليها|عليهم|على|في)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex ExplicitReportRequestRegex();

    [GeneratedRegex(@"(?<!\p{L})(?:ال)?(?:مال(?:ا|اً)?|اموال)(?!\p{L})", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex StandaloneMoneyWordRegex();
}
