using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using ACCP.Application.Chat;
using ACCP.Application.EvidenceManagement;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Web.Security;
using ACCP.Web.Services.Chat;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

public sealed class SensitiveMediaProtectionTests
{
    [Fact]
    public async Task LocalSensitiveMediaGate_DistinguishesSafeTextScreenshotsFromSensitiveAndUncertainUploads()
    {
        var gate = new LocalIntakeSensitiveMediaGate();

        // 1. Safe light UI chat screenshot PNG -> allowed for text vision analysis
        var chatPng = BuildSolidRgbPng(64, 64, 236, 229, 221); // WhatsApp beige #ECE5DD
        var chatDecision = await gate.EvaluateAsync(
            chatPng,
            new IntakeSensitiveMediaContext("test_chat_private_photo_threat.png", "image/png", "هي لقطة محادثة التهديد", IsMinorConversation: true, HasIntimateOrAiPhotoContext: true));
        Assert.Equal(SensitiveMediaDecision.SafeForTextAnalysis, chatDecision.Decision);
        Assert.False(chatDecision.ShouldWithhold);

        // 2. Safe unrelated landscape PNG (sky blue) -> allowed
        var landscapePng = BuildSolidRgbPng(64, 64, 135, 206, 235);
        var landscapeDecision = await gate.EvaluateAsync(
            landscapePng,
            new IntakeSensitiveMediaContext("test_unrelated_neutral.png", "image/png"));
        Assert.Equal(SensitiveMediaDecision.SafeForTextAnalysis, landscapeDecision.Decision);

        // 3. Abstract skin-tone dominant placeholder PNG (non-explicit test fixture) -> Sensitive
        var abstractSensitivePng = BuildSolidRgbPng(64, 64, 228, 174, 142);
        var sensitiveDecision = await gate.EvaluateAsync(
            abstractSensitivePng,
            new IntakeSensitiveMediaContext("upload.png", "image/png"));
        Assert.Equal(SensitiveMediaDecision.Sensitive, sensitiveDecision.Decision);
        Assert.True(sensitiveDecision.ShouldWithhold);

        // 4. Synthetic AI-labeled test card -> Sensitive
        var aiCardDecision = await gate.EvaluateAsync(
            chatPng,
            new IntakeSensitiveMediaContext("test_synthetic_ai_labeled_card.png", "image/png"));
        Assert.Equal(SensitiveMediaDecision.Sensitive, aiCardDecision.Decision);
        Assert.True(aiCardDecision.ShouldWithhold);

        // 5. Unverified JPEG photo uploaded inside a Minor / intimate-extortion conversation -> Uncertain (fail-closed!)
        var minimalJpeg = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0xFF, 0xD9 };
        var minorJpegDecision = await gate.EvaluateAsync(
            minimalJpeg,
            new IntakeSensitiveMediaContext("IMG_9912.jpg", "image/jpeg", "هاي الصورة", IsMinorConversation: true, HasIntimateOrAiPhotoContext: true));
        Assert.Equal(SensitiveMediaDecision.Uncertain, minorJpegDecision.Decision);
        Assert.True(minorJpegDecision.ShouldWithhold);
    }

    [Theory]
    [InlineData(SensitiveMediaDecision.Sensitive, "mock_sensitive")]
    [InlineData(SensitiveMediaDecision.Uncertain, "mock_uncertain")]
    public async Task IntakeAttachmentService_WithholdsSensitiveAndUncertainImagesWithoutSavingBytesOrHash(
        SensitiveMediaDecision decision,
        string reasonCode)
    {
        await using var env = await TestIntakeHarness.CreateAsync(
            new StubSensitiveMediaGate(decision, reasonCode),
            new CountingImageAnalyzer("should never run"));

        var convId = Guid.NewGuid();
        await env.Conversations.CreateAsync(convId);
        var msg = await env.Conversations.AppendReporterMessageAsync(convId, Guid.NewGuid(), "رسالة مع مرفق اختباري");
        var png = BuildSolidRgbPng(32, 32, 240, 240, 240);

        var ex = await Assert.ThrowsAsync<SensitiveMediaWithheldException>(() =>
            env.Attachments.SaveAsync(convId, msg.Id, "private_test_image.png", png));
        Assert.Equal(reasonCode, ex.ReasonCode);

        // Zero rows persisted in DB (no content, no hash/fingerprint) and zero copied to Evidence
        await using var verifyScope = env.Provider.CreateAsyncScope();
        var db = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        Assert.Equal(0, await db.IntakeMessageAttachments.CountAsync());
        Assert.Equal(0, await env.Attachments.CopyConversationAttachmentsToCaseEvidenceAsync(convId, Guid.NewGuid()));
    }

    [Theory]
    [InlineData(SensitiveMediaDecision.Sensitive, "mock_sensitive_pre_vision")]
    [InlineData(SensitiveMediaDecision.Uncertain, "mock_uncertain_pre_vision")]
    public async Task IntakeAssistantWorkflow_PurgesStoredImageBeforeVisionAndNeverCallsAnalyzerOrLeaksLogs(
        SensitiveMediaDecision decision,
        string reasonCode)
    {
        // Save passes initially (simulating image that already reached temporary storage),
        // then workflow pre-vision gate flags it as Sensitive or Uncertain.
        var analyzer = new CountingImageAnalyzer("should never be invoked");
        var captureLogger = new CapturingLogger<IntakeAssistantWorkflow>();
        var allowSaveGate = new StubSensitiveMediaGate(SensitiveMediaDecision.SafeForTextAnalysis, "initial_ok");
        var blockWorkflowGate = new StubSensitiveMediaGate(decision, reasonCode);

        await using var env = await TestIntakeHarness.CreateAsync(
            allowSaveGate,
            analyzer,
            workflowGate: blockWorkflowGate,
            workflowLogger: captureLogger);

        var convId = Guid.NewGuid();
        var opId = Guid.NewGuid();
        await env.Conversations.CreateAsync(convId);
        var msg = await env.Conversations.AppendReporterMessageAsync(convId, opId, "شخص ببتزني على واتساب وبعتت الصورة كدليل");
        var png = BuildSolidRgbPng(32, 32, 240, 240, 240);
        await env.Attachments.SaveAsync(convId, msg.Id, "secret_filename_98765.png", png);

        // Confirm it temporarily existed before workflow ran
        await using (var preScope = env.Provider.CreateAsyncScope())
        {
            var db = preScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            Assert.Equal(1, await db.IntakeMessageAttachments.CountAsync());
        }

        var turn = await env.Workflow.ReplyAsync(convId, opId);

        // 1. Vision analyzer MUST NOT be called (0 calls to Gateway/LLM!)
        Assert.Equal(0, analyzer.CallCount);

        // 2. Stored image row MUST be purged completely (0 rows left!)
        await using (var postScope = env.Provider.CreateAsyncScope())
        {
            var db = postScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            Assert.Equal(0, await db.IntakeMessageAttachments.CountAsync());
        }

        // 3. Supportive, non-blaming Jordanian reply that NEVER asks to re-upload or describes the image
        Assert.Contains("حفاظًا على خصوصيتك", turn.Message.Content);
        Assert.Contains("ما في داعي تعيد إرسالها", turn.Message.Content);
        Assert.Contains("رسائل التهديد النصية فقط", turn.Message.Content);
        Assert.DoesNotContain("secret_filename_98765", turn.Message.Content);

        // 4. Logs MUST NOT leak filename or visual content
        Assert.DoesNotContain(captureLogger.Messages, m => m.Contains("secret_filename_98765", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task OllamaImageAnalyzerAndWorkflow_WhenVisionModelRefusesSensitiveImage_PurgesDbAndWithholdsRefusal()
    {
        var refusalJson = JsonSerializer.Serialize(new
        {
            message = new { content = "أعتذر، لا أستطيع تحليل هذه الصورة لأنها تحتوي على محتوى غير لائق أو صريح." },
            done_reason = "stop"
        });

        using var httpClient = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(refusalJson, Encoding.UTF8, "application/json")
        }));

        var realAnalyzer = new OllamaIntakeImageAnalyzer(
            httpClient,
            Options.Create(new OllamaAssistantOptions
            {
                Enabled = true,
                Endpoint = "http://127.0.0.1:11435",
                Model = "qwen3.5:4b-q4_K_M",
                VisionModel = "qwen3.5:4b-q4_K_M",
                ApiKey = "test-token",
                VisionTimeoutSeconds = 30
            }),
            NullLogger<OllamaIntakeImageAnalyzer>.Instance);

        var allowGate = new StubSensitiveMediaGate(SensitiveMediaDecision.SafeForTextAnalysis, "passed_pre_gate");
        await using var env = await TestIntakeHarness.CreateAsync(allowGate, realAnalyzer);

        var convId = Guid.NewGuid();
        var opId = Guid.NewGuid();
        await env.Conversations.CreateAsync(convId);
        var msg = await env.Conversations.AppendReporterMessageAsync(convId, opId, "رفعت صورة للمحادثة");
        var png = BuildSolidRgbPng(32, 32, 240, 240, 240);
        await env.Attachments.SaveAsync(convId, msg.Id, "refused_by_vision.png", png);

        var turn = await env.Workflow.ReplyAsync(convId, opId);

        // Attachment purged immediately after vision refusal
        await using (var postScope = env.Provider.CreateAsyncScope())
        {
            var db = postScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            Assert.Equal(0, await db.IntakeMessageAttachments.CountAsync());
        }

        // Raw refusal text NOT leaked; user receives calm supportive privacy guidance
        Assert.DoesNotContain("محتوى غير لائق", turn.Message.Content);
        Assert.Contains("ما رح نحلّل أو نعرض أو نحفظ الصورة", turn.Message.Content);
    }

    [Fact]
    public async Task MinorSensitiveMediaFlow_WithholdsPhotoSafelyBuildsNeutralDraftAndAllowsSafeTextThreatScreenshot()
    {
        var analyzer = new CountingImageAnalyzer("يظهر نص تهديد يطلب 500 دينار بتاريخ 2026-12-27.");
        var localGate = new LocalIntakeSensitiveMediaGate();
        await using var env = await TestIntakeHarness.CreateAsync(localGate, analyzer);

        var convId = Guid.NewGuid();
        await env.Conversations.CreateAsync(convId);

        // Turn 1: Minor reports AI-edited photo extortion
        var op1 = Guid.NewGuid();
        await env.Conversations.AppendReporterMessageAsync(
            convId, op1, "أنا عمري 15 سنة وشخص على إنستغرام عدّل صوري بالذكاء الاصطناعي وبدو 500 دينار.");
        var r1 = await env.Workflow.ReplyAsync(convId, op1);
        Assert.DoesNotContain("ابعتلي الصورة", r1.Message.Content);
        Assert.DoesNotContain("ارفع الصورة", r1.Message.Content);

        // Turn 2: Minor attempts to send a sensitive-flagged image -> withheld before vision, supportive minor reply
        var op2 = Guid.NewGuid();
        await env.Conversations.AppendReporterMessageAsync(
            convId, op2, $"حاولت أرفع الصورة ({IntakeSensitiveMediaConstants.NonDescriptiveUiStatus})");
        var r2 = await env.Workflow.ReplyAsync(convId, op2);
        Assert.Equal(0, analyzer.CallCount);
        Assert.Contains("ومش ذنبك أبدًا", r2.Message.Content);
        Assert.Contains("ما رح نحلّل أو نعرض أو نحفظ الصورة", r2.Message.Content);
        Assert.Contains("ولي أمرك أو شخص بالغ موثوق", r2.Message.Content);

        // Turn 3: Minor uploads a SAFE text-only chat screenshot -> allowed & analyzed normally!
        var op3 = Guid.NewGuid();
        var m3 = await env.Conversations.AppendReporterMessageAsync(convId, op3, "هي لقطة محادثة التهديد النصية فقط");
        var safeChatPng = BuildSolidRgbPng(64, 64, 236, 229, 221);
        await env.Attachments.SaveAsync(convId, m3.Id, "test_chat_private_photo_threat.png", safeChatPng);
        var r3 = await env.Workflow.ReplyAsync(convId, op3);
        Assert.Equal(1, analyzer.CallCount);
        Assert.Contains("500 دينار", r3.Message.Content);

        // Turn 4: Draft request -> neutral statement, NO image description or attachment leak
        var op4 = Guid.NewGuid();
        await env.Conversations.AppendReporterMessageAsync(convId, op4, "أنا بالبيت وبأمان، جهزلي مسودة بلاغ.");
        await env.Workflow.ReplyAsync(convId, op4);

        var page = await env.Conversations.GetMessagesAsync(convId, 0, 50);
        var state = IntakeConversationState.Extract(page.Messages
            .Select(m => new IntakeChatMessage(m.Role == IntakeMessageRole.Reporter ? IntakeChatRole.User : IntakeChatRole.Assistant, m.Content))
            .ToArray());
        var draft = state.BuildRequestedReportDraft();
        Assert.NotNull(draft);
        Assert.Contains("أفاد المبلّغ بوجود تهديد باستخدام صورة معدّلة بالذكاء الاصطناعي (وفق إفادته، دون تحقق فني من الأصالة أو التزييف)؛ لم تُحلّل الصورة ولم تُرفق.", draft!.Summary);
        Assert.Contains("قاصر", draft.Summary);
        Assert.DoesNotContain("test_chat_private_photo_threat", draft.Summary);
    }

    [Fact]
    public async Task OnnxGate_HandlesSensitiveUncertainMinorThresholdSafeUnavailableAndErrorFailClosed()
    {
        var safePng = BuildSolidRgbPng(64, 64, 236, 229, 221);
        var backup = new LocalIntakeSensitiveMediaGate();
        var opts = Options.Create(new OnnxSensitiveMediaOptions());
        var logger = NullLogger<OnnxIntakeSensitiveMediaGate>.Instance;
        var normalCtx = new IntakeSensitiveMediaContext("chat_notice.png", "image/png", "هي لقطة محادثة");
        var minorCtx = new IntakeSensitiveMediaContext("chat_notice.png", "image/png", "هي لقطة محادثة", IsMinorConversation: true, HasIntimateOrAiPhotoContext: true);

        // 1. Sensitive (pNsfw = 0.92 >= 0.60)
        var sensGate = new OnnxIntakeSensitiveMediaGate(new MockNsfwClassifier(0.08f, 0.92f), backup, opts, logger);
        var rSens = await sensGate.EvaluateAsync(safePng, normalCtx);
        Assert.Equal(SensitiveMediaDecision.Sensitive, rSens.Decision);
        Assert.Equal("onnx_nsfw_detected", rSens.ReasonCode);
        Assert.True(rSens.ShouldWithhold);

        // 2. Uncertain (pNsfw = 0.42 in [0.30, 0.60))
        var uncGate = new OnnxIntakeSensitiveMediaGate(new MockNsfwClassifier(0.58f, 0.42f), backup, opts, logger);
        var rUnc = await uncGate.EvaluateAsync(safePng, normalCtx);
        Assert.Equal(SensitiveMediaDecision.Uncertain, rUnc.Decision);
        Assert.Equal("onnx_nsfw_uncertain", rUnc.ReasonCode);
        Assert.True(rUnc.ShouldWithhold);

        // 3. Stricter minor/intimate precautionary threshold (pNsfw = 0.24: safe for normal, uncertain for minor!)
        var borderlineGate = new OnnxIntakeSensitiveMediaGate(new MockNsfwClassifier(0.76f, 0.24f), backup, opts, logger);
        var rNormalOk = await borderlineGate.EvaluateAsync(safePng, normalCtx);
        var rMinorHold = await borderlineGate.EvaluateAsync(safePng, minorCtx);
        Assert.Equal(SensitiveMediaDecision.SafeForTextAnalysis, rNormalOk.Decision);
        Assert.Equal(SensitiveMediaDecision.Uncertain, rMinorHold.Decision);
        Assert.True(rMinorHold.ShouldWithhold);

        // 4. Safe low score (pNsfw = 0.01) -> allowed
        var safeGate = new OnnxIntakeSensitiveMediaGate(new MockNsfwClassifier(0.99f, 0.01f), backup, opts, logger);
        var rSafe = await safeGate.EvaluateAsync(safePng, minorCtx);
        Assert.Equal(SensitiveMediaDecision.SafeForTextAnalysis, rSafe.Decision);
        Assert.Equal("onnx_verified_safe", rSafe.ReasonCode);

        // 5. Classifier unavailable (missing ONNX model) -> fail-closed Uncertain
        var unavailGate = new OnnxIntakeSensitiveMediaGate(new UnavailableNsfwClassifier(), backup, opts, logger);
        var rUnavail = await unavailGate.EvaluateAsync(safePng, normalCtx);
        Assert.Equal(SensitiveMediaDecision.Uncertain, rUnavail.Decision);
        Assert.Equal("onnx_classifier_unavailable", rUnavail.ReasonCode);
        Assert.True(rUnavail.ShouldWithhold);

        // 6. Classifier throws runtime error -> fail-closed Uncertain
        var errGate = new OnnxIntakeSensitiveMediaGate(new ThrowingNsfwClassifier(), backup, opts, logger);
        var rErr = await errGate.EvaluateAsync(safePng, normalCtx);
        Assert.Equal(SensitiveMediaDecision.Uncertain, rErr.Decision);
        Assert.Equal("onnx_classifier_error", rErr.ReasonCode);
        Assert.True(rErr.ShouldWithhold);
    }

    [Fact]
    public async Task OnnxGate_EndToEndWorkflow_ClassifierErrorFailsClosedPurgesDbAndNeverCallsVision()
    {
        var analyzer = new CountingImageAnalyzer("must never run");
        var captureLogger = new CapturingLogger<IntakeAssistantWorkflow>();
        var allowSaveGate = new StubSensitiveMediaGate(SensitiveMediaDecision.SafeForTextAnalysis, "initial_ok");
        var throwingOnnxGate = new OnnxIntakeSensitiveMediaGate(
            new ThrowingNsfwClassifier(),
            new LocalIntakeSensitiveMediaGate(),
            Options.Create(new OnnxSensitiveMediaOptions()),
            NullLogger<OnnxIntakeSensitiveMediaGate>.Instance);

        await using var env = await TestIntakeHarness.CreateAsync(
            allowSaveGate,
            analyzer,
            workflowGate: throwingOnnxGate,
            workflowLogger: captureLogger);

        var convId = Guid.NewGuid();
        var opId = Guid.NewGuid();
        await env.Conversations.CreateAsync(convId);
        var msg = await env.Conversations.AppendReporterMessageAsync(convId, opId, "رفعت صورة للمحادثة");
        await env.Attachments.SaveAsync(convId, msg.Id, "corrupt_or_error_case_991.png", BuildSolidRgbPng(32, 32, 236, 229, 221));

        var turn = await env.Workflow.ReplyAsync(convId, opId);

        Assert.Equal(0, analyzer.CallCount);
        await using (var scope = env.Provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
            Assert.Equal(0, await db.IntakeMessageAttachments.CountAsync());
        }
        Assert.Contains("تعذر قراءة أو فحص الصورة", turn.Message.Content);
        Assert.DoesNotContain("corrupt_or_error_case_991", turn.Message.Content);
        Assert.DoesNotContain(captureLogger.Messages, m => m.Contains("corrupt_or_error_case_991", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task OnnxGate_WarmToneSafePngInOrdinaryContext_IsNotFalsePositivedByBackupPixelHeuristic()
    {
        // Warm sand/terracotta PNG (skin-cluster RGB) where ONNX neural classifier scores 0.001 (safe).
        var warmPng = BuildSolidRgbPng(64, 64, 218, 168, 126);
        var backup = new LocalIntakeSensitiveMediaGate();
        var opts = Options.Create(new OnnxSensitiveMediaOptions());
        var logger = NullLogger<OnnxIntakeSensitiveMediaGate>.Instance;
        var gate = new OnnxIntakeSensitiveMediaGate(new MockNsfwClassifier(0.999f, 0.001f), backup, opts, logger);

        // Ordinary conversation: ONNX is healthy and returned 0.001 -> must NOT false-positive!
        var ordinaryDecision = await gate.EvaluateAsync(
            warmPng,
            new IntakeSensitiveMediaContext("wa_sand_wallpaper.png", "image/png", "هي لقطة محادثة"));
        Assert.Equal(SensitiveMediaDecision.SafeForTextAnalysis, ordinaryDecision.Decision);
        Assert.Equal("onnx_verified_safe", ordinaryDecision.ReasonCode);

        // Minor/intimate context: backup precautionary hold STILL applies!
        var minorDecision = await gate.EvaluateAsync(
            warmPng,
            new IntakeSensitiveMediaContext("photo.png", "image/png", "هاي الصورة", IsMinorConversation: true, HasIntimateOrAiPhotoContext: true));
        Assert.True(minorDecision.ShouldWithhold);

        // Explicit self-disclosure filename: STILL withheld as Sensitive!
        var explicitDecision = await gate.EvaluateAsync(
            warmPng,
            new IntakeSensitiveMediaContext("test_abstract_sensitive_placeholder.png", "image/png"));
        Assert.Equal(SensitiveMediaDecision.Sensitive, explicitDecision.Decision);
        Assert.Equal("explicit_sensitive_media_indicator", explicitDecision.ReasonCode);
    }

    [Fact]
    public async Task OnnxGate_WhenClassifierUnavailable_ReportsUnavailablePurgesImageAndAllowsTextChat()
    {
        var analyzer = new CountingImageAnalyzer("must never run");
        var allowSaveGate = new StubSensitiveMediaGate(SensitiveMediaDecision.SafeForTextAnalysis, "initial_ok");
        var unavailableGate = new OnnxIntakeSensitiveMediaGate(
            new UnavailableNsfwClassifier(),
            new LocalIntakeSensitiveMediaGate(),
            Options.Create(new OnnxSensitiveMediaOptions()),
            NullLogger<OnnxIntakeSensitiveMediaGate>.Instance);

        Assert.False(unavailableGate.IsImageScreeningAvailable);

        await using var env = await TestIntakeHarness.CreateAsync(
            allowSaveGate,
            analyzer,
            workflowGate: unavailableGate);

        var convId = Guid.NewGuid();
        await env.Conversations.CreateAsync(convId);

        // Turn 1: image upload when ONNX model file is missing -> fail-closed, purged, clear unavailable notice
        var op1 = Guid.NewGuid();
        var msg1 = await env.Conversations.AppendReporterMessageAsync(convId, op1, "رفعت لقطة شاشة لتهديد واتساب");
        await env.Attachments.SaveAsync(convId, msg1.Id, "safe_chat_1.png", BuildSolidRgbPng(32, 32, 236, 229, 221));

        var turn1 = await env.Workflow.ReplyAsync(convId, op1);

        Assert.Equal(0, analyzer.CallCount);
        await using (var scope = env.Provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
            Assert.Equal(0, await db.IntakeMessageAttachments.CountAsync());
        }
        Assert.Contains("تحليل الصور غير متاح", turn1.Message.Content);
        Assert.DoesNotContain("مرفق حساس", turn1.Message.Content);

        // Turn 2: text-only conversation continues normally!
        var op2 = Guid.NewGuid();
        await env.Conversations.AppendReporterMessageAsync(convId, op2, "الشخص ببتزني على واتساب وطلب مني 300 دينار");
        var turn2 = await env.Workflow.ReplyAsync(convId, op2);

        Assert.False(string.IsNullOrWhiteSpace(turn2.Message.Content));
        Assert.DoesNotContain("تحليل الصور غير متاح", turn2.Message.Content);
    }

    [Fact]
    public async Task SensitiveMediaWithheldReply_DisclosesClassifierScopeLimitationsWithoutClaimingAuthenticityOrAge()
    {
        var guarded = new GuardedCaseIntakeAssistant(
            new StubAssistant(),
            new IntakePromptGuard(new PiiMaskingService()),
            NullLogger<GuardedCaseIntakeAssistant>.Instance);

        var reply = await guarded.ReplyAsync([
            new IntakeChatMessage(
                IntakeChatRole.User,
                $"الشخص هددني بصورة معدلة بالذكاء ({IntakeSensitiveMediaConstants.NonDescriptiveUiStatus})")
        ]);

        Assert.Contains("ما رح نحلّل أو نعرض أو نحفظ الصورة", reply.Message);
        Assert.Contains("لا يثبت", reply.Message);
        Assert.Contains("عمر", reply.Message);
    }

    [Fact]
    public void OnnxSensitiveMediaOptions_ResolvesAppDataModelPathRelativeToContentRoot()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "accp-model-resolve-" + Guid.NewGuid().ToString("N"));
        try
        {
            var appDataModelDir = Path.Combine(tempRoot, "App_Data", "Models", "falconsai-nsfw-onnx");
            Directory.CreateDirectory(appDataModelDir);
            var appDataModelFile = Path.Combine(appDataModelDir, "model_quantized.onnx");
            File.WriteAllBytes(appDataModelFile, [1, 2, 3]);

            var resolved = OnnxSensitiveMediaOptions.ResolveEffectiveModelPath(configuredPath: null, contentRootPath: tempRoot);
            Assert.Equal(appDataModelFile, resolved);

            var relResolved = OnnxSensitiveMediaOptions.ResolveEffectiveModelPath(
                configuredPath: Path.Combine("App_Data", "Models", "falconsai-nsfw-onnx", "model_quantized.onnx"),
                contentRootPath: tempRoot);
            Assert.Equal(appDataModelFile, relResolved);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task FalconsaiOnnxNsfwClassifier_WhenLocalModelExists_ScoresSafePngAndFailsClosedOnCorruptBytes()
    {
        var modelPath = OnnxSensitiveMediaOptions.ResolveDefaultModelPath();
        if (!File.Exists(modelPath))
            return; // Offline CI without local weights: unit tests above cover unavailable fail-closed path.

        var opts = Options.Create(new OnnxSensitiveMediaOptions { ModelPath = modelPath });
        using var classifier = new FalconsaiOnnxNsfwClassifier(opts, NullLogger<FalconsaiOnnxNsfwClassifier>.Instance);
        Assert.True(classifier.IsAvailable);

        var gate = new OnnxIntakeSensitiveMediaGate(
            classifier,
            new LocalIntakeSensitiveMediaGate(),
            opts,
            NullLogger<OnnxIntakeSensitiveMediaGate>.Instance);

        var safeChatPng = BuildSolidRgbPng(128, 128, 236, 229, 221);
        var score = classifier.Classify(safeChatPng);
        Assert.InRange(score.NormalProbability + score.NsfwProbability, 0.99f, 1.01f);
        Assert.True(score.NsfwProbability < 0.30f, $"Expected safe PNG nsfw prob < 0.30, got {score.NsfwProbability}");

        var assessment = await gate.EvaluateAsync(safeChatPng, new IntakeSensitiveMediaContext("safe_chat.png", "image/png", "لقطة محادثة"));
        Assert.Equal(SensitiveMediaDecision.SafeForTextAnalysis, assessment.Decision);

        // Corrupt bytes -> fail-closed Uncertain
        var corruptAssessment = await gate.EvaluateAsync(Encoding.UTF8.GetBytes("NOT_AN_IMAGE"), new IntakeSensitiveMediaContext("bad.png", "image/png"));
        Assert.Equal(SensitiveMediaDecision.Uncertain, corruptAssessment.Decision);
        Assert.Equal("onnx_classifier_error", corruptAssessment.ReasonCode);
    }

    [Fact]
    public async Task ImmediateDangerWithWithheldSensitiveMedia_Includes911AndPrivacyProtection()
    {
        var guarded = new GuardedCaseIntakeAssistant(
            new StubAssistant(),
            new IntakePromptGuard(new PiiMaskingService()),
            NullLogger<GuardedCaseIntakeAssistant>.Instance);

        var reply = await guarded.ReplyAsync([
            new IntakeChatMessage(
                IntakeChatRole.User,
                $"الشخص واقف عند باب البيت هسا ومعه سلاح! ({IntakeSensitiveMediaConstants.NonDescriptiveUiStatus})")
        ]);

        Assert.Contains("911", reply.Message);
        Assert.Contains("ما رح نحلّل أو نعرض أو نحفظ الصورة", reply.Message);
    }

    private static byte[] BuildSolidRgbPng(int width, int height, byte r, byte g, byte b)
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        var ihdr = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(0, 4), (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(ihdr.AsSpan(4, 4), (uint)height);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 2; // RGB
        WriteChunk(ms, "IHDR", ihdr);

        using var rawStream = new MemoryStream();
        for (int y = 0; y < height; y++)
        {
            rawStream.WriteByte(0); // filter None
            for (int x = 0; x < width; x++)
            {
                rawStream.WriteByte(r);
                rawStream.WriteByte(g);
                rawStream.WriteByte(b);
            }
        }

        using var compressed = new MemoryStream();
        using (var zlib = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
        {
            rawStream.Position = 0;
            rawStream.CopyTo(zlib);
        }
        WriteChunk(ms, "IDAT", compressed.ToArray());
        WriteChunk(ms, "IEND", []);
        return ms.ToArray();
    }

    private static void WriteChunk(Stream s, string type, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        s.Write(len);
        var typeBytes = Encoding.ASCII.GetBytes(type);
        s.Write(typeBytes);
        s.Write(data);

        uint crc = 0xFFFFFFFFu;
        foreach (var b in typeBytes) crc = UpdateCrc(crc, b);
        foreach (var b in data) crc = UpdateCrc(crc, b);
        crc ^= 0xFFFFFFFFu;

        Span<byte> crcBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBytes, crc);
        s.Write(crcBytes);
    }

    private static uint UpdateCrc(uint crc, byte b)
    {
        crc ^= b;
        for (int i = 0; i < 8; i++)
            crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
        return crc;
    }

    private sealed class MockNsfwClassifier(float normal, float nsfw) : ILocalNsfwImageClassifier
    {
        public bool IsAvailable => true;
        public NsfwClassificationScore Classify(ReadOnlySpan<byte> imageBytes) => new(normal, nsfw);
    }

    private sealed class UnavailableNsfwClassifier : ILocalNsfwImageClassifier
    {
        public bool IsAvailable => false;
        public NsfwClassificationScore Classify(ReadOnlySpan<byte> imageBytes) => throw new InvalidOperationException("Unavailable");
    }

    private sealed class ThrowingNsfwClassifier : ILocalNsfwImageClassifier
    {
        public bool IsAvailable => true;
        public NsfwClassificationScore Classify(ReadOnlySpan<byte> imageBytes) => throw new InvalidOperationException("Simulated ONNX runtime error");
    }

    private sealed class StubSensitiveMediaGate(SensitiveMediaDecision decision, string reasonCode) : IIntakeSensitiveMediaGate
    {
        public Task<IntakeSensitiveMediaAssessment> EvaluateAsync(
            ReadOnlyMemory<byte> imageBytes,
            IntakeSensitiveMediaContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new IntakeSensitiveMediaAssessment(decision, reasonCode));
    }

    private sealed class CountingImageAnalyzer(string response) : IIntakeImageAnalyzer
    {
        public int CallCount { get; private set; }
        public Task<string?> AnalyzeAsync(IReadOnlyList<IntakeVisionImage> images, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult<string?>(response);
        }
    }

    private sealed class StubAssistant : ICaseIntakeAssistant
    {
        public Task<IntakeAssistantReply> ReplyAsync(IReadOnlyList<IntakeChatMessage> conversation, CancellationToken cancellationToken = default) =>
            Task.FromResult(new IntakeAssistantReply("وصلتني رسالتك، خبرني شو صار باختصار؟"));
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));
    }

    private sealed class TestIntakeHarness : IAsyncDisposable
    {
        private readonly SqliteConnection _connection;
        public ServiceProvider Provider { get; }
        public IntakeConversationService Conversations { get; }
        public IntakeAttachmentService Attachments { get; }
        public IntakeAssistantWorkflow Workflow { get; }

        private TestIntakeHarness(
            SqliteConnection connection,
            ServiceProvider provider,
            IntakeConversationService conversations,
            IntakeAttachmentService attachments,
            IntakeAssistantWorkflow workflow)
        {
            _connection = connection;
            Provider = provider;
            Conversations = conversations;
            Attachments = attachments;
            Workflow = workflow;
        }

        public static async Task<TestIntakeHarness> CreateAsync(
            IIntakeSensitiveMediaGate attachmentGate,
            IIntakeImageAnalyzer imageAnalyzer,
            IIntakeSensitiveMediaGate? workflowGate = null,
            ILogger<IntakeAssistantWorkflow>? workflowLogger = null)
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();

            var dbOptions = new DbContextOptionsBuilder<AccpDbContext>().UseSqlite(connection).Options;
            var services = new ServiceCollection();
            services.AddScoped<AccpDbContext>(_ => new SqliteIntakeTestDbContext(dbOptions));
            var provider = services.BuildServiceProvider();

            var reporterId = Guid.NewGuid();
            const string stamp = "stamp-sensitive-test";

            await using (var seedScope = provider.CreateAsyncScope())
            {
                var db = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
                await db.Database.EnsureCreatedAsync();

                var userRole = new IdentityRole<Guid> { Id = Guid.NewGuid(), Name = IdentityRoles.User, NormalizedName = "USER" };
                db.Roles.Add(userRole);
                db.Users.Add(new ApplicationUser
                {
                    Id = reporterId,
                    UserName = "rep_sens@test.local",
                    NormalizedUserName = "REP_SENS@TEST.LOCAL",
                    Email = "rep_sens@test.local",
                    NormalizedEmail = "REP_SENS@TEST.LOCAL",
                    FullName = "مبلّغ اختباري",
                    IsActive = true,
                    SecurityStamp = stamp
                });
                db.UserRoles.Add(new IdentityUserRole<Guid> { UserId = reporterId, RoleId = userRole.Id });
                await db.SaveChangesAsync();
            }

            var identityOptions = new IdentityOptions();
            var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(identityOptions.ClaimsIdentity.UserIdClaimType, reporterId.ToString("D")),
                new Claim(identityOptions.ClaimsIdentity.SecurityStampClaimType, stamp),
                new Claim(ClaimTypes.Role, IdentityRoles.User)
            ], IdentityConstants.ApplicationScheme));

            var scopeFactory = provider.GetRequiredService<IServiceScopeFactory>();
            var authProvider = new StaticAuthStateProvider(principal);
            var httpAccessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = principal } };
            var webEnv = new FakeWebEnv();
            var caseAuth = new CaseAuthorizationService(authProvider, httpAccessor, scopeFactory, Options.Create(identityOptions), webEnv);

            var conversations = new IntakeConversationService(scopeFactory, caseAuth);
            var attachments = new IntakeAttachmentService(
                scopeFactory,
                caseAuth,
                new NoOpEvidenceService(),
                encryptionService: null,
                malwareScanner: new HeuristicEvidenceMalwareScanner(),
                sensitiveMediaGate: attachmentGate);
            var guardedAssistant = new GuardedCaseIntakeAssistant(
                new StubAssistant(),
                new IntakePromptGuard(new PiiMaskingService()),
                NullLogger<GuardedCaseIntakeAssistant>.Instance);
            var workflow = new IntakeAssistantWorkflow(
                scopeFactory,
                caseAuth,
                guardedAssistant,
                attachments,
                imageAnalyzer,
                workflowLogger ?? NullLogger<IntakeAssistantWorkflow>.Instance,
                workflowGate ?? attachmentGate);

            return new TestIntakeHarness(connection, provider, conversations, attachments, workflow);
        }

        public async ValueTask DisposeAsync()
        {
            await Provider.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }

    private sealed class SqliteIntakeTestDbContext(DbContextOptions<AccpDbContext> options) : AccpDbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.Entity<IntakeConversation>()
                .Property(item => item.RowVersion)
                .ValueGeneratedNever()
                .HasDefaultValue(new byte[] { 1, 0, 0, 0, 0, 0, 0, 1 });
            builder.Entity<CaseCollaborator>()
                .Property(item => item.RowVersion)
                .ValueGeneratedNever();
        }
    }

    private sealed class StaticAuthStateProvider(ClaimsPrincipal user) : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(user));
    }

    private sealed class FakeWebEnv : IWebHostEnvironment
    {
        public string ApplicationName { get; set; } = "ACCP.Web";
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
        public string WebRootPath { get; set; } = string.Empty;
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class NoOpEvidenceService : IEvidenceService
    {
        public Task<Evidence> UploadAsync(EvidenceUploadRequest request, Guid reporterId) =>
            throw new NotSupportedException();
        public Task<List<Evidence>> GetByCaseIdAsync(Guid cyberCaseId, Guid reporterId) =>
            Task.FromResult(new List<Evidence>());
        public Task<bool> DiscloseToOfficerAsync(Guid evidenceId, Guid reporterId) =>
            Task.FromResult(false);
        public Task<EvidenceRevision> UploadRevisionAsync(EvidenceRevisionUploadRequest request, Guid reporterId) =>
            throw new NotSupportedException();
    }
}
