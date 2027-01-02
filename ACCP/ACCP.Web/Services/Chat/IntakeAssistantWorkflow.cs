using System.Data;
using System.Security.Cryptography;
using ACCP.Application.Chat;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Web.Security;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Services.Chat;

public sealed class IntakeAssistantWorkflow : IIntakeAssistantWorkflow
{
    private readonly IServiceScopeFactory _scopes;
    private readonly CaseAuthorizationService _authorization;
    private readonly ICaseIntakeAssistant _assistant;
    private readonly IIntakeAttachmentService _attachments;
    private readonly IIntakeImageAnalyzer _imageAnalyzer;
    private readonly IIntakeAudioTranscriber? _audioTranscriber;
    private readonly IIntakeSensitiveMediaGate _sensitiveMediaGate;
    private readonly IPiiMaskingService _piiMasking;
    private readonly ILogger<IntakeAssistantWorkflow> _logger;

    public IntakeAssistantWorkflow(
        IServiceScopeFactory scopes,
        CaseAuthorizationService authorization,
        ICaseIntakeAssistant assistant,
        IIntakeAttachmentService attachments,
        IIntakeImageAnalyzer imageAnalyzer,
        ILogger<IntakeAssistantWorkflow> logger,
        IIntakeSensitiveMediaGate? sensitiveMediaGate = null,
        IPiiMaskingService? piiMasking = null,
        IIntakeAudioTranscriber? audioTranscriber = null)
    {
        _scopes = scopes;
        _authorization = authorization;
        _assistant = assistant;
        _attachments = attachments;
        _imageAnalyzer = imageAnalyzer;
        _audioTranscriber = audioTranscriber;
        _logger = logger;
        _sensitiveMediaGate = sensitiveMediaGate ?? new LocalIntakeSensitiveMediaGate();
        _piiMasking = piiMasking ?? new PiiMaskingService();
    }

    public async Task<IntakeAssistantTurn> ReplyAsync(
        Guid conversationId,
        Guid operationId,
        CancellationToken cancellationToken = default)
    {
        RequireId(operationId);

        var snapshot = await ExecuteAsync(
            conversationId,
            async (db, conversation, reporterId, ct) =>
            {
                var messages = await db.IntakeConversationMessages
                    .AsNoTracking()
                    .Where(x => x.ConversationId == conversationId)
                    .OrderBy(x => x.SequenceNumber)
                    .Take(401)
                    .ToListAsync(ct);

                var reporterMessage = messages.SingleOrDefault(x =>
                    x.OperationId == operationId &&
                    x.Role == IntakeMessageRole.Reporter &&
                    x.AuthorUserId == reporterId);

                if (reporterMessage is null)
                    throw new InvalidOperationException(
                        "احفظ رسالتك قبل طلب رد المساعد.");

                var cached = await FindReplyAsync(
                    db, reporterMessage, ct);

                if (cached is not null)
                    return new ReplySnapshot(
                        reporterId, reporterMessage.Id, 0, [], [], cached);

                RequireOpen(conversation);
                RequireLatestReporter(messages, reporterMessage);

                if (messages.Count >= 400)
                    throw new InvalidOperationException(
                        "وصلت المحادثة للحد المتاح من الرسائل.");

                if (messages.Any(x => x.Role is not (
                    IntakeMessageRole.Reporter or
                    IntakeMessageRole.Assistant)))
                    throw new InvalidOperationException(
                        "هذه المحادثة غير متاحة للمساعد الآلي.");

                var history = messages.Select(x =>
                    new IntakeChatMessage(
                        x.Role == IntakeMessageRole.Reporter
                            ? IntakeChatRole.User
                            : IntakeChatRole.Assistant,
                        x.Content))
                    .ToArray();

                return new ReplySnapshot(
                    reporterId,
                    reporterMessage.Id,
                    reporterMessage.SequenceNumber,
                    conversation.RowVersion.ToArray(),
                    history,
                    null);
            },
            cancellationToken);

        if (snapshot.Cached is not null)
            return snapshot.Cached;

        var historyWithImageContext = await AddCurrentMessageImageContextAsync(
            conversationId,
            snapshot.ReporterMessageId,
            snapshot.History,
            cancellationToken);

        var (historyWithMediaContext, sanitizedAudioTranscript) = await AddCurrentMessageAudioContextAsync(
            conversationId,
            snapshot.ReporterMessageId,
            historyWithImageContext,
            cancellationToken);

        // استدعاء المساعد خارج معاملة قاعدة البيانات.
        var reply = await _assistant.ReplyAsync(
            historyWithMediaContext,
            cancellationToken);

        cancellationToken.ThrowIfCancellationRequested();

        if (reply is null)
            throw new InvalidOperationException(
                "لم يُرجع المساعد ردًا صالحًا.");

        var content = ValidateContent(reply.Message);

        return await ExecuteAsync(
            conversationId,
            async (db, conversation, reporterId, ct) =>
            {
                if (reporterId != snapshot.ReporterId)
                    throw NoAccess();

                var reporterMessage = await db.IntakeConversationMessages
                    .SingleOrDefaultAsync(x =>
                        x.ConversationId == conversationId &&
                        x.OperationId == operationId &&
                        x.Role == IntakeMessageRole.Reporter &&
                        x.AuthorUserId == reporterId, ct);

                if (reporterMessage is null)
                    throw NoAccess();

                var cached = await FindReplyAsync(
                    db, reporterMessage, ct);

                if (cached is not null)
                    return cached;

                RequireOpen(conversation);

                var lastSequence = await db.IntakeConversationMessages
                    .Where(x => x.ConversationId == conversationId)
                    .Select(x => (long?)x.SequenceNumber)
                    .MaxAsync(ct) ?? 0;

                if (lastSequence != snapshot.BasedOnSequenceNumber ||
                    reporterMessage.SequenceNumber !=
                        snapshot.BasedOnSequenceNumber ||
                    !conversation.RowVersion.SequenceEqual(
                        snapshot.RowVersion))
                    throw new InvalidOperationException(
                        "تغيرت المحادثة أثناء توليد الرد. " +
                        "حدّث المحادثة ثم أعد المحاولة.");

                if (await db.IntakeConversationMessages.CountAsync(
                    x => x.ConversationId == conversationId, ct) >= 400)
                    throw new InvalidOperationException(
                        "وصلت المحادثة للحد المتاح من الرسائل.");

                var now = DateTime.UtcNow;

                var message = new IntakeConversationMessage
                {
                    ConversationId = conversationId,
                    OperationId = operationId,
                    SequenceNumber = checked(lastSequence + 1),
                    Role = IntakeMessageRole.Assistant,
                    AuthorUserId = null,
                    Content = content,
                    CreatedAtUtc = now
                };

                // Persist the PII-masked, injection-neutralized audio transcript on the reporter
                // message so multi-turn memory, formal draft preparation, and officer review see
                // spoken facts without re-transcribing on every turn.
                if (!string.IsNullOrWhiteSpace(sanitizedAudioTranscript) &&
                    !reporterMessage.Content.Contains(
                        IntakeConversationState.PersistedAudioTranscriptPrefix,
                        StringComparison.Ordinal))
                {
                    var appended = $"{reporterMessage.Content}\n\n{IntakeConversationState.PersistedAudioTranscriptPrefix}{sanitizedAudioTranscript}";
                    if (appended.Length > 3800)
                        appended = appended[..3800].TrimEnd();
                    reporterMessage.Content = appended;
                }

                db.IntakeConversationMessages.Add(message);

                var intakeState = IntakeConversationState.Extract(
                    historyWithMediaContext);

                IntakeRiskAssessment? assessment = null;

                if (reply.Assessment is { } result &&
                    !(intakeState.IsFormalReportDeclinedOrWithdrawn && result.ShouldOfferFormalReport))
                {
                    assessment = new IntakeRiskAssessment(
                        conversationId,
                        message.Id,
                        reporterMessage.SequenceNumber,
                        result.Title,
                        result.Summary,
                        result.IncidentType,
                        decimal.Round(
                            result.RiskPercentage,
                            26,
                            MidpointRounding.ToEven),
                        result.RiskExplanation);

                    db.IntakeRiskAssessments.Add(assessment);

                    conversation.Title = assessment.Title;
                }

                conversation.UpdatedAtUtc = now;

                conversation.Status =
                    !intakeState.IsFormalReportDeclinedOrWithdrawn &&
                    (assessment?.ShouldOfferFormalReport == true ||
                     intakeState.CanBuildRequestedReportDraft)
                        ? IntakeConversationStatus.AwaitingReportDecision
                        : IntakeConversationStatus.Assistant;

                // حفظ الرد والتقييم وحالة المحادثة معًا.
                await db.SaveChangesAsync(ct);

                return new IntakeAssistantTurn(
                    ToMessage(message),
                    assessment is null
                        ? null
                        : ToAssessment(assessment));
            },
            cancellationToken);
    }

    private async Task<IReadOnlyList<IntakeChatMessage>> AddCurrentMessageImageContextAsync(
        Guid conversationId,
        Guid reporterMessageId,
        IReadOnlyList<IntakeChatMessage> history,
        CancellationToken cancellationToken)
    {
        var current = history[^1];
        var convState = IntakeConversationState.Extract(history);

        // If the UI pre-upload gate already withheld a sensitive image for this turn,
        // purge any stray image bytes and never invoke the multimodal vision model.
        if (current.Content.Contains(IntakeSensitiveMediaConstants.WithheldSystemMarker, StringComparison.Ordinal) ||
            current.Content.Contains(IntakeSensitiveMediaConstants.NonDescriptiveUiStatus, StringComparison.Ordinal))
        {
            await SafePurgeMessageImagesAsync(conversationId, reporterMessageId, cancellationToken);
            if (!current.Content.Contains(IntakeSensitiveMediaConstants.WithheldSystemMarker, StringComparison.Ordinal))
            {
                var flagged = history.ToArray();
                flagged[^1] = current with { Content = current.Content + "\n\n" + IntakeSensitiveMediaConstants.WithheldSystemMarker };
                return flagged;
            }
            return history;
        }

        string? analysis = null;
        bool sensitiveWithheld = false;
        string? withheldReasonCode = null;

        try
        {
            var images = await _attachments.ReadImagesForMessageAsync(
                conversationId,
                reporterMessageId,
                cancellationToken);

            if (images.Count == 0)
                return history;

            // Pre-vision local gate with full conversation context (minor / intimate-photo state).
            foreach (var image in images)
            {
                var assessment = await _sensitiveMediaGate.EvaluateAsync(
                    image.Data,
                    new IntakeSensitiveMediaContext(
                        image.OriginalFileName,
                        image.ContentType,
                        current.Content,
                        convState.IsMinor,
                        convState.HasIntimateImageMention || convState.IsAiModifiedImage),
                    cancellationToken);

                if (assessment.ShouldWithhold)
                {
                    sensitiveWithheld = true;
                    withheldReasonCode = assessment.ReasonCode;
                    _logger.LogInformation(
                        "Sensitive intake media withheld before vision analysis. Decision: {Decision}, ReasonCode: {ReasonCode}.",
                        assessment.Decision,
                        assessment.ReasonCode);
                    break;
                }
            }

            if (sensitiveWithheld)
            {
                ZeroImageBuffers(images);
                await SafePurgeMessageImagesAsync(conversationId, reporterMessageId, cancellationToken);
            }
            else
            {
                analysis = await _imageAnalyzer.AnalyzeAsync(images, cancellationToken);
                if (string.Equals(analysis, IntakeSensitiveMediaConstants.VisionRefusalSentinel, StringComparison.Ordinal))
                {
                    sensitiveWithheld = true;
                    withheldReasonCode = "vision_refusal";
                    analysis = null;
                    ZeroImageBuffers(images);
                    await SafePurgeMessageImagesAsync(conversationId, reporterMessageId, cancellationToken);
                    _logger.LogInformation("Vision model refused sensitive intake media; purged stored image bytes.");
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (UnauthorizedAccessException)
        {
            throw;
        }
        catch (SensitiveMediaWithheldException ex)
        {
            sensitiveWithheld = true;
            withheldReasonCode = ex.ReasonCode;
            await SafePurgeMessageImagesAsync(conversationId, reporterMessageId, cancellationToken);
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                "Image context is unavailable for the current intake message. Error type: {ErrorType}.",
                exception.GetType().Name);
        }

        var sanitizedAnalysis = sensitiveWithheld
            ? string.Empty
            : SanitizeOcrAnalysis(analysis, _piiMasking);

        var context = sensitiveWithheld
            ? IntakeSensitiveMediaConstants.IsClassifierUnavailableReason(withheldReasonCode)
                ? IntakeSensitiveMediaConstants.UnavailableSystemMarker
                : IntakeSensitiveMediaConstants.IsDecodeOrGateErrorReason(withheldReasonCode)
                    ? IntakeSensitiveMediaConstants.DecodeFailedSystemMarker
                    : IntakeSensitiveMediaConstants.WithheldSystemMarker
            : string.IsNullOrWhiteSpace(sanitizedAnalysis)
                ? "[ملاحظة نظام: أُرفقت صورة، لكن تعذّر تحليلها آلياً. لا تخمّن محتواها؛ اطلب من المبلّغ وصف النص أو التفاصيل الظاهرة عند الحاجة.]"
                : "[تحليل آلي غير مؤكد للصورة — قد يخطئ النموذج؛ تعامل معه كقرينة أولية فقط ولا تعتبره حقيقة مؤكدة ولا تستنتج منه عمرًا أو هوية أو أصالة/تزييف الصورة أو ذنباً.\n" + sanitizedAnalysis + "\n]";

        var updated = history.ToArray();
        updated[^1] = current with { Content = current.Content + "\n\n" + context };
        return updated;
    }

    private async Task<(IReadOnlyList<IntakeChatMessage> History, string? SanitizedTranscript)> AddCurrentMessageAudioContextAsync(
        Guid conversationId,
        Guid reporterMessageId,
        IReadOnlyList<IntakeChatMessage> history,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<IntakeAudioAttachment> audioClips;
        try
        {
            audioClips = await _attachments.ReadAudioForMessageAsync(
                conversationId,
                reporterMessageId,
                cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (UnauthorizedAccessException)
        {
            throw;
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                "Reading audio attachments for the current intake message failed. Error type: {ErrorType}.",
                exception.GetType().Name);
            return (history, null);
        }

        if (audioClips.Count == 0)
            return (history, null);

        string? rawTranscript = null;
        try
        {
            if (_audioTranscriber is not null)
            {
                rawTranscript = await _audioTranscriber.TranscribeAsync(audioClips, cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            _logger.LogWarning(
                "Audio transcription is unavailable for the current intake message. Error type: {ErrorType}.",
                exception.GetType().Name);
        }
        finally
        {
            ZeroAudioBuffers(audioClips);
        }

        var sanitizedTranscript = IntakePromptGuard.NeutralizeUntrustedAudioTranscript(
            rawTranscript,
            _piiMasking);

        var context = string.IsNullOrWhiteSpace(sanitizedTranscript)
            ? IntakeConversationState.AudioTranscriptionFailedMarker + "]"
            : IntakeConversationState.AudioTranscriptionSucceededMarker + "\n" + sanitizedTranscript + "\n]";

        var current = history[^1];
        var updated = history.ToArray();
        updated[^1] = current with { Content = current.Content + "\n\n" + context };
        return (updated, string.IsNullOrWhiteSpace(sanitizedTranscript) ? null : sanitizedTranscript);
    }

    private static void ZeroAudioBuffers(IReadOnlyList<IntakeAudioAttachment> clips)
    {
        foreach (var clip in clips)
        {
            if (clip.Data is { Length: > 0 })
                CryptographicOperations.ZeroMemory(clip.Data);
        }
    }

    public static string SanitizeOcrAnalysis(
        string? analysis,
        IPiiMaskingService? piiMasking = null) =>
        IntakePromptGuard.NeutralizeUntrustedOcrText(analysis, piiMasking);

    private static void ZeroImageBuffers(IReadOnlyList<IntakeVisionImage> images)
    {
        foreach (var img in images)
        {
            if (img.Data is { Length: > 0 })
                CryptographicOperations.ZeroMemory(img.Data);
        }
    }

    private async Task SafePurgeMessageImagesAsync(
        Guid conversationId,
        Guid reporterMessageId,
        CancellationToken cancellationToken)
    {
        try
        {
            await _attachments.PurgeMessageImagesAsync(conversationId, reporterMessageId, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Purging sensitive intake image encountered error category: {ErrorType}.", ex.GetType().Name);
        }
    }

    public Task<IntakeAssessmentInfo?> GetCurrentAssessmentAsync(
        Guid conversationId,
        CancellationToken cancellationToken = default) =>
        ExecuteAsync<IntakeAssessmentInfo?>(
            conversationId,
            async (db, conversation, _, ct) =>
            {
                if (!IsOpen(conversation))
                    return null;

                var last = await db.IntakeConversationMessages
                    .AsNoTracking()
                    .Where(x => x.ConversationId == conversationId)
                    .OrderByDescending(x => x.SequenceNumber)
                    .FirstOrDefaultAsync(ct);

                if (last?.Role != IntakeMessageRole.Assistant)
                    return null;

                var reporterSequence = await db.IntakeConversationMessages
                    .Where(x =>
                        x.ConversationId == conversationId &&
                        x.Role == IntakeMessageRole.Reporter)
                    .Select(x => (long?)x.SequenceNumber)
                    .MaxAsync(ct);

                var assessment = await db.IntakeRiskAssessments
                    .AsNoTracking()
                    .SingleOrDefaultAsync(x =>
                        x.ConversationId == conversationId &&
                        x.AssistantMessageId == last.Id &&
                        x.BasedOnSequenceNumber == reporterSequence, ct);

                return assessment is null
                    ? null
                    : ToAssessment(assessment);
            },
            cancellationToken);

    private static async Task<IntakeAssistantTurn?> FindReplyAsync(
        AccpDbContext db,
        IntakeConversationMessage reporterMessage,
        CancellationToken ct)
    {
        var message = await db.IntakeConversationMessages
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.ConversationId == reporterMessage.ConversationId &&
                x.OperationId == reporterMessage.OperationId &&
                x.Role == IntakeMessageRole.Assistant, ct);

        if (message is null)
            return null;

        if (message.SequenceNumber <= reporterMessage.SequenceNumber)
            throw new InvalidOperationException(
                "ترتيب رسائل المحادثة غير صالح.");

        var assessment = await db.IntakeRiskAssessments
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.ConversationId == message.ConversationId &&
                x.AssistantMessageId == message.Id, ct);

        if (assessment is not null &&
            assessment.BasedOnSequenceNumber !=
                reporterMessage.SequenceNumber)
            throw new InvalidOperationException(
                "التقييم غير مرتبط بالرسالة المطلوبة.");

        return new IntakeAssistantTurn(
            ToMessage(message),
            assessment is null
                ? null
                : ToAssessment(assessment));
    }

    private async Task<T> ExecuteAsync<T>(
        Guid conversationId,
        Func<
            AccpDbContext,
            IntakeConversation,
            Guid,
            CancellationToken,
            Task<T>> action,
        CancellationToken ct)
    {
        RequireId(conversationId);

        for (var attempt = 0; ; attempt++)
        {
            ct.ThrowIfCancellationRequested();

            try
            {
                await using var scope = _scopes.CreateAsyncScope();

                var db = scope.ServiceProvider
                    .GetRequiredService<AccpDbContext>();

                return await db.Database
                    .CreateExecutionStrategy()
                    .ExecuteAsync(async () =>
                    {
                        await using var transaction =
                            await db.Database.BeginTransactionAsync(
                                IsolationLevel.Serializable,
                                ct);

                        db.ChangeTracker.Clear();

                        var reporterId = await RequireReporterAsync(
                            db, ct);

                        var conversation = await db.IntakeConversations
                            .SingleOrDefaultAsync(x =>
                                x.Id == conversationId &&
                                x.ReporterId == reporterId, ct);

                        if (conversation is null)
                            throw NoAccess();

                        var result = await action(
                            db,
                            conversation,
                            reporterId,
                            ct);

                        await transaction.CommitAsync(ct);

                        return result;
                    });
            }
            catch (Exception exception) when (
                attempt < 2 && IsRetryableConflict(exception))
            {
                await Task.Delay(
                    TimeSpan.FromMilliseconds(40 * (attempt + 1)),
                    ct);
            }
        }
    }

    private async Task<Guid> RequireReporterAsync(
        AccpDbContext db,
        CancellationToken ct)
    {
        var actor = await _authorization.GetCurrentActorAsync(ct);

        if (actor is null || !actor.HasRole(IdentityRoles.User))
            throw NoAccess();

        var account = await db.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(x => x.Id == actor.UserId, ct);

        var roles = await db.UserRoles
            .Where(x => x.UserId == actor.UserId)
            .Join(
                db.Roles,
                x => x.RoleId,
                x => x.Id,
                (_, role) => role.Name)
            .ToListAsync(ct);

        if (account is null ||
            !account.IsActive ||
            (account.LockoutEnabled &&
             account.LockoutEnd > DateTimeOffset.UtcNow) ||
            roles.Count != 1 ||
            roles[0] != IdentityRoles.User)
            throw NoAccess();

        var confirmed = await _authorization.GetCurrentActorAsync(ct);

        if (confirmed?.UserId != actor.UserId ||
            !confirmed.HasRole(IdentityRoles.User))
            throw NoAccess();

        return actor.UserId;
    }

    private static void RequireLatestReporter(
        IReadOnlyList<IntakeConversationMessage> messages,
        IntakeConversationMessage reporterMessage)
    {
        if (messages.Count == 0 ||
            messages[^1].Id != reporterMessage.Id)
            throw new InvalidOperationException(
                "يمكن توليد رد جديد لآخر رسالة فقط. " +
                "حدّث المحادثة ثم أعد المحاولة.");
    }

    private static bool IsOpen(IntakeConversation conversation) =>
        conversation.CyberCaseId is null &&
        conversation.FormalReportConsentAtUtc is null &&
        conversation.Status is (
            IntakeConversationStatus.Assistant or
            IntakeConversationStatus.AwaitingReportDecision);

    private static void RequireOpen(
        IntakeConversation conversation)
    {
        if (!IsOpen(conversation))
            throw new InvalidOperationException(
                "هذه المحادثة غير متاحة للمساعد الآلي.");
    }

    private static string ValidateContent(string? value)
    {
        var text = value?.Trim() ?? string.Empty;

        if (text.Length is < 1 or > 6000 ||
            text.Any(c =>
                char.IsControl(c) &&
                c is not ('\r' or '\n' or '\t')))
            throw new InvalidOperationException(
                "لم يُرجع المساعد ردًا صالحًا للحفظ.");

        return text;
    }

    private static bool IsRetryableConflict(Exception exception) =>
        exception is DbUpdateConcurrencyException ||
        exception is SqlException
        {
            Number: 1205 or 2601 or 2627
        } ||
        exception is DbUpdateException
        {
            InnerException: SqlException
            {
                Number: 1205 or 2601 or 2627
            }
        };

    private static void RequireId(Guid id)
    {
        if (id == Guid.Empty)
            throw new ArgumentException(
                "معرّف الطلب غير صالح.");
    }

    private static UnauthorizedAccessException NoAccess() =>
        new("تعذر الوصول إلى المحادثة.");

    private static IntakeMessageInfo ToMessage(
        IntakeConversationMessage item) =>
        new(
            item.Id,
            item.SequenceNumber,
            item.Role,
            item.Content,
            item.OperationId,
            item.CreatedAtUtc);

    private static IntakeAssessmentInfo ToAssessment(
        IntakeRiskAssessment item) =>
        new(
            item.Id,
            item.AssistantMessageId,
            item.BasedOnSequenceNumber,
            new CaseRiskAssessment(
                item.Title,
                item.Summary,
                item.IncidentType,
                item.RiskPercentage,
                item.RiskExplanation),
            item.CreatedAtUtc);

    private sealed record ReplySnapshot(
        Guid ReporterId,
        Guid ReporterMessageId,
        long BasedOnSequenceNumber,
        byte[] RowVersion,
        IReadOnlyList<IntakeChatMessage> History,
        IntakeAssistantTurn? Cached);
}
