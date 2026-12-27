using ACCP.Application.Chat;
using ACCP.Infrastructure.Security;
using Microsoft.Extensions.Logging.Abstractions;

namespace ACCP.Tests;

public sealed class IntakeFormalReportRequestTests
{
    private const string Incident =
        "عمري 15 سنة، وفي شب معه صور معدلة بالذكاء الاصطناعي وبهددني ينشرها إذا ما دفعتله مصاري. التهديد مستمر على واتساب ومعي سكرينات ورقمه.";

    [Fact]
    public void State_RecognizesJordanianPoliceRequestAndBuildsReviewDraftWithoutRiskScore()
    {
        var state = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, Incident),
            new(IntakeChatRole.Assistant, "هل أنت بمكان آمن هسا؟"),
            new(IntakeChatRole.User, "نعم أنا بمكان آمن"),
            new(IntakeChatRole.Assistant, "إذا بدك بلاغ رسمي راجع المسودة قبل تقديمها."),
            new(IntakeChatRole.User, "بدي اعمل بلاغ للشرطه عشان يتعاملو معو")
        ]);

        var draft = state.BuildRequestedReportDraft();

        Assert.Equal(IntakeUserIntent.RequestFormalReport, state.LatestIntent);
        Assert.Equal(IntakeReportWorkflowState.ReportRequested, state.ReportWorkflowState);
        Assert.True(state.HasExplicitReportRequest);
        Assert.NotNull(draft);
        Assert.Contains("ابتزاز", draft!.Title);
        Assert.Contains("15", draft.Summary);
        Assert.Contains("الذكاء الاصطناعي", draft.Summary);
        Assert.Contains("واتساب", draft.Summary);
        Assert.DoesNotContain("079", draft.Summary);
    }

    [Fact]
    public async Task GuardedAssistant_OffersReviewCardWithoutClaimingSubmissionOrInventingAssessment()
    {
        var guarded = new GuardedCaseIntakeAssistant(
            new StubIntakeAssistant(),
            new IntakePromptGuard(new PiiMaskingService()),
            NullLogger<GuardedCaseIntakeAssistant>.Instance);

        var reply = await guarded.ReplyAsync(
        [
            new(IntakeChatRole.Assistant, "أهلاً بك. احكيلي شو صار؟"),
            new(IntakeChatRole.User, Incident),
            new(IntakeChatRole.Assistant, "منيح إنك بمكان آمن. على أي تطبيق التهديد؟"),
            new(IntakeChatRole.User, "بدي اعمل بلاغ للشرطه عشان يتعاملو معو")
        ]);

        Assert.Contains("مسودة", reply.Message);
        Assert.Contains("ما رح ينرسل", reply.Message);
        Assert.Null(reply.Assessment);
    }

    [Fact]
    public void BarePoliceRequestWithoutIncidentFactsDoesNotProduceSubmitReadyDraft()
    {
        var state = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, "بدي أعمل بلاغ للشرطة")
        ]);

        Assert.Equal(IntakeUserIntent.RequestFormalReport, state.LatestIntent);
        Assert.Null(state.BuildRequestedReportDraft());
        Assert.False(state.CanBuildRequestedReportDraft);
    }

    [Fact]
    public void RealConversationWithColloquialThreatAndTypingErrorsBuildsDraftAndAcceptsReviewConsent()
    {
        const string incident =
            "مرحبا ان اكنت على علاقه مع شب و صار بينا حب و هو معو صور الي صار يبتزني فيهم انه بدو ينمشرهم و انا خايف كثير انو اهلي يعرفو ومتا معي مصاري اعطيه";
        var history = new List<IntakeChatMessage>
        {
            new(IntakeChatRole.User, incident),
            new(IntakeChatRole.Assistant, "أهلاً، احكيلي شو صار باختصار وعلى أي تطبيق؟"),
            new(IntakeChatRole.User, "الي صار حكيتو فوق و صار على واتس اب"),
            new(IntakeChatRole.Assistant, "تمام، وصلتني إنه على واتساب. ما رح تحتاج تعيد القصة."),
            new(IntakeChatRole.User, "بدي اقدم بلاغ"),
            new(IntakeChatRole.Assistant, "جهزتلك مسودة بلاغ للمراجعة تحت المحادثة، وما رح تنرسل إلا بعد موافقتك من بطاقة المراجعة."),
            new(IntakeChatRole.User, "موافق")
        };

        var state = IntakeConversationState.Extract(history);

        Assert.True(state.HasSexualImageThreat);
        Assert.True(state.MentionsPublishingThreat);
        Assert.True(state.HasExplicitReportRequest);
        Assert.Equal(IntakeUserIntent.ReportConsent, state.LatestIntent);
        Assert.NotNull(state.BuildRequestedReportDraft());

        var typoRequest = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, incident),
            new(IntakeChatRole.User, "بددي تعمل بلااغ")
        ]);
        Assert.Equal(IntakeUserIntent.RequestFormalReport, typoRequest.LatestIntent);
        Assert.NotNull(typoRequest.BuildRequestedReportDraft());
    }

    [Fact]
    public void AmbiguousChatAgreementDoesNotTurnReportRequestIntoFinalConsent()
    {
        var state = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, Incident),
            new(IntakeChatRole.Assistant, "هل أنت بمكان آمن هسا؟"),
            new(IntakeChatRole.User, "نعم أنا بمكان آمن"),
            new(IntakeChatRole.Assistant, "إذا بدك بلاغ رسمي راجع المسودة قبل تقديمها."),
            new(IntakeChatRole.User, "بدي اعمل بلاغ للشرطه"),
            new(IntakeChatRole.Assistant, "جهزتلك مسودة للمراجعة، ما رح تنرسل إلا بعد موافقتك من البطاقة."),
            new(IntakeChatRole.User, "حكتلك موافق")
        ]);

        Assert.Equal(IntakeUserIntent.AmbiguousConsent, state.LatestIntent);
        Assert.NotEqual(IntakeReportWorkflowState.ConsentGiven, state.ReportWorkflowState);
        Assert.NotEqual(IntakeReportWorkflowState.ReportPrepared, state.ReportWorkflowState);
        Assert.NotNull(state.BuildRequestedReportDraft());
    }

    [Fact]
    public void ExplicitNoAfterRequestCancelsDraftAndNeverAllowsSubmission()
    {
        var state = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, Incident),
            new(IntakeChatRole.Assistant, "هل أنت بمكان آمن هسا؟"),
            new(IntakeChatRole.User, "نعم أنا بمكان آمن"),
            new(IntakeChatRole.Assistant, "إذا بدك بلاغ رسمي راجع المسودة قبل تقديمها."),
            new(IntakeChatRole.User, "بدي اعمل بلاغ للشرطه"),
            new(IntakeChatRole.Assistant, "جهزتلك مسودة للمراجعة."),
            new(IntakeChatRole.User, "لا")
        ]);

        Assert.Equal(IntakeUserIntent.DeclineReport, state.LatestIntent);
        Assert.Equal(IntakeReportWorkflowState.ConsentWithdrawn, state.ReportWorkflowState);
        Assert.Null(state.BuildRequestedReportDraft());
    }

    [Fact]
    public void NoMoreDetailsAnswerDoesNotCancelPreviouslyRequestedDraft()
    {
        var state = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, Incident),
            new(IntakeChatRole.Assistant, "هل أنت بمكان آمن هسا؟"),
            new(IntakeChatRole.User, "نعم أنا بمكان آمن"),
            new(IntakeChatRole.Assistant, "إذا بدك بلاغ رسمي راجع المسودة قبل تقديمها."),
            new(IntakeChatRole.User, "بدي اعمل بلاغ للشرطه"),
            new(IntakeChatRole.Assistant, "في أي تفصيل إضافي حاب توثقه؟"),
            new(IntakeChatRole.User, "لا يوجد")
        ]);

        Assert.True(state.HasExplicitReportRequest);
        Assert.NotNull(state.BuildRequestedReportDraft());
        Assert.NotEqual(IntakeReportWorkflowState.ConsentWithdrawn, state.ReportWorkflowState);
    }

    [Theory]
    [InlineData("ما عندي إشي ثاني، اعمل البلاغ")]
    [InlineData("اعمل بلاغ")]
    [InlineData("سوي البلاغ")]
    [InlineData("جهز بلاغ")]
    public void ImperativeReportRequestsAfterBankOtpDetailsBuildAccurateDraftAndSupportAmountCorrection(string requestPhrase)
    {
        var state = IntakeConversationState.Extract(
        [
            new(IntakeChatRole.User, "شخص انتحل صفة البنك على واتساب وأخذ رمز OTP وحوّل 1500 دينار وطلب 200 دينار إضافية"),
            new(IntakeChatRole.Assistant, "تواصل فورًا مع البنك عبر قناته الرسمية. هل عندك إشعار التحويل؟"),
            new(IntakeChatRole.User, "عفواً قصدي حوّل 1200 دينار مش 1500 وعندي إشعار التحويل"),
            new(IntakeChatRole.Assistant, "تمام، سجلت التصحيح."),
            new(IntakeChatRole.User, requestPhrase)
        ]);

        Assert.Equal(IntakeUserIntent.RequestFormalReport, state.LatestIntent);
        var draft = state.BuildRequestedReportDraft();
        Assert.NotNull(draft);
        Assert.Contains("1200 دينار", draft!.Summary);
        Assert.DoesNotContain("1500 دينار", draft.Summary);
    }

    private sealed class StubIntakeAssistant : ICaseIntakeAssistant
    {
        public Task<IntakeAssistantReply> ReplyAsync(
            IReadOnlyList<IntakeChatMessage> conversation,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new IntakeAssistantReply("رد غير مستخدم."));
    }
}
