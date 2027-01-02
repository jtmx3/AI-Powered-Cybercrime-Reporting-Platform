using System.Data;
using System.Security.Cryptography;
using ACCP.Application.Chat;
using ACCP.Application.EvidenceManagement;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Web.Security;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace ACCP.Web.Services.Chat;

public sealed class IntakeAttachmentService : IIntakeAttachmentService
{
    public const long MaximumFileSizeBytes = 10 * 1024 * 1024;
    private const int MaximumAttachmentsPerConversation = 25;

    private readonly IServiceScopeFactory _scopes;
    private readonly CaseAuthorizationService _authorization;
    private readonly IEvidenceService _evidenceService;
    private readonly IDataEncryptionService? _encryptionService;
    private readonly IEvidenceMalwareScanner _malwareScanner;
    private readonly IIntakeSensitiveMediaGate _sensitiveMediaGate;
    private readonly ILogger<IntakeAttachmentService>? _logger;

    public IntakeAttachmentService(
        IServiceScopeFactory scopes,
        CaseAuthorizationService authorization,
        IEvidenceService evidenceService,
        IDataEncryptionService? encryptionService = null,
        IEvidenceMalwareScanner? malwareScanner = null,
        IIntakeSensitiveMediaGate? sensitiveMediaGate = null,
        ILogger<IntakeAttachmentService>? logger = null)
    {
        _scopes = scopes;
        _authorization = authorization;
        _evidenceService = evidenceService;
        _encryptionService = encryptionService;
        _malwareScanner = malwareScanner ?? new HeuristicEvidenceMalwareScanner();
        _sensitiveMediaGate = sensitiveMediaGate ?? new LocalIntakeSensitiveMediaGate();
        _logger = logger;
    }

    public async Task<IntakeAttachmentInfo> SaveAsync(
        Guid conversationId,
        Guid messageId,
        string originalFileName,
        byte[] data,
        int? durationSeconds = null,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty || messageId == Guid.Empty)
        {
            throw new ArgumentException("معرّف المحادثة أو الرسالة غير صالح.");
        }

        if (data is null || data.Length == 0 || data.LongLength > MaximumFileSizeBytes)
        {
            throw new InvalidOperationException("الملف فارغ أو يتجاوز الحد الأقصى المسموح (10 ميغابايت).");
        }

        var safeFileName = IntakeAttachmentDownloadHandler.SanitizeDownloadFileName(originalFileName, string.Empty);
        if (string.IsNullOrWhiteSpace(safeFileName) || safeFileName.Length > 260)
        {
            throw new InvalidOperationException("اسم الملف غير صالح.");
        }

        var extension = Path.GetExtension(safeFileName).ToLowerInvariant();
        var (kind, contentType) = DetectAndValidateFile(data, extension);

        // فحص المرفق ضد البرمجيات الخبيثة والسكربتات المضمّنة، وإزالة بيانات EXIF/GPS ومحتوى PDF النشط.
        var scanResult = await _malwareScanner.ScanAsync(data, extension, cancellationToken);
        if (!scanResult.IsClean)
        {
            throw new InvalidOperationException(scanResult.Reason ?? "تم رفض الملف بعد الفحص الأمني.");
        }

        var sanitizedBytes = EvidenceMetadataSanitizer.SanitizeAndValidate(data, extension);

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        var reporterId = await RequireReporterAsync(db, cancellationToken);

        var targetMessage = await db.IntakeConversationMessages
            .AsNoTracking()
            .Where(
                x => x.Id == messageId
                    && x.ConversationId == conversationId
                    && x.Role == IntakeMessageRole.Reporter
                    && x.AuthorUserId == reporterId
                    && x.Conversation.ReporterId == reporterId)
            .Select(x => new
            {
                x.Id,
                x.SequenceNumber,
                x.Content
            })
            .SingleOrDefaultAsync(cancellationToken);

        if (targetMessage is null)
        {
            CryptographicOperations.ZeroMemory(sanitizedBytes);
            throw new UnauthorizedAccessException("تعذر التحقق من الرسالة أو ملكية المحادثة.");
        }

        var existingCount = await db.IntakeMessageAttachments
            .AsNoTracking()
            .CountAsync(x => x.ConversationId == conversationId, cancellationToken);

        if (existingCount >= MaximumAttachmentsPerConversation)
        {
            CryptographicOperations.ZeroMemory(sanitizedBytes);
            throw new InvalidOperationException("وصلت المحادثة للحد الأقصى من المرفقات المحفوظة.");
        }

        // بوابة فحص محلية قبل الحفظ أو التحليل مع سياق المحادثة الكامل وتقييد عدد الصور لكل رسالة:
        // في حال تجاوز الحد أو الاشتباه بمحتوى حساس أو عدم اليقين، تُصفّر البايتات فورًا ولا يُحفظ المرفق.
        if (kind == IntakeAttachmentKind.Image)
        {
            var existingMessageImageCount = await db.IntakeMessageAttachments
                .AsNoTracking()
                .CountAsync(
                    x => x.ConversationId == conversationId
                        && x.MessageId == messageId
                        && x.ReporterId == reporterId
                        && x.Kind == IntakeAttachmentKind.Image,
                    cancellationToken);

            if (existingMessageImageCount >= IntakeVisionImageLimits.MaximumImages)
            {
                CryptographicOperations.ZeroMemory(sanitizedBytes);
                throw new InvalidOperationException(
                    $"لا يمكن إرفاق أكثر من {IntakeVisionImageLimits.MaximumImages} صور في الرسالة الواحدة.");
            }

            var historyRows = await db.IntakeConversationMessages
                .AsNoTracking()
                .Where(
                    x => x.ConversationId == conversationId
                        && x.SequenceNumber <= targetMessage.SequenceNumber
                        && (x.Role == IntakeMessageRole.Reporter || x.Role == IntakeMessageRole.Assistant))
                .OrderByDescending(x => x.SequenceNumber)
                .Take(400)
                .Select(x => new { x.Role, x.Content })
                .ToListAsync(cancellationToken);

            historyRows.Reverse();

            var history = historyRows
                .Select(x => new IntakeChatMessage(
                    x.Role == IntakeMessageRole.Reporter ? IntakeChatRole.User : IntakeChatRole.Assistant,
                    x.Content))
                .ToArray();

            var conversationState = IntakeConversationState.Extract(history);

            var screening = await _sensitiveMediaGate.EvaluateAsync(
                sanitizedBytes,
                new IntakeSensitiveMediaContext(
                    safeFileName,
                    contentType,
                    targetMessage.Content,
                    conversationState.IsMinor,
                    conversationState.HasIntimateImageMention || conversationState.IsAiModifiedImage),
                cancellationToken);

            if (screening.ShouldWithhold)
            {
                CryptographicOperations.ZeroMemory(sanitizedBytes);
                throw new SensitiveMediaWithheldException(screening.ReasonCode);
            }
        }

        var hash = Convert.ToHexString(SHA256.HashData(sanitizedBytes));
        var safeDuration = kind == IntakeAttachmentKind.Audio && durationSeconds is > 0
            ? Math.Min(durationSeconds.Value, 3600)
            : (int?)null;

        // تشفير المرفق (صور/تسجيلات صوتية/PDF) بـ AES-256-GCM قبل حفظه في قاعدة البيانات.
        var storedBytes = _encryptionService is not null
            ? _encryptionService.EncryptBytes(sanitizedBytes, AesGcmDataEncryptionService.IntakeAttachmentPurpose)
            : sanitizedBytes;

        // NEW-M-05: إعادة التحقق من السقف وإدراج المرفق ذرياً داخل معاملة Serializable
        // لمنع تجاوز حد الصورتين للرسالة أو 25 مرفقاً للمحادثة عبر طلبات متزامنة (TOCTOU).
        for (var attempt = 0; ; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                await using var writeScope = _scopes.CreateAsyncScope();
                var writeDb = writeScope.ServiceProvider.GetRequiredService<AccpDbContext>();

                return await writeDb.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
                {
                    await using var transaction = await writeDb.Database.BeginTransactionAsync(
                        IsolationLevel.Serializable,
                        cancellationToken);

                    writeDb.ChangeTracker.Clear();

                    var confirmedReporterId = await RequireReporterAsync(writeDb, cancellationToken);
                    if (confirmedReporterId != reporterId)
                    {
                        throw new UnauthorizedAccessException("تعذر التحقق من الرسالة أو ملكية المحادثة.");
                    }

                    var messageStillValid = await writeDb.IntakeConversationMessages
                        .AsNoTracking()
                        .AnyAsync(
                            x => x.Id == messageId
                                && x.ConversationId == conversationId
                                && x.Role == IntakeMessageRole.Reporter
                                && x.AuthorUserId == reporterId
                                && x.Conversation.ReporterId == reporterId,
                            cancellationToken);

                    if (!messageStillValid)
                    {
                        throw new UnauthorizedAccessException("تعذر التحقق من الرسالة أو ملكية المحادثة.");
                    }

                    var currentConversationCount = await writeDb.IntakeMessageAttachments
                        .AsNoTracking()
                        .CountAsync(x => x.ConversationId == conversationId, cancellationToken);

                    if (currentConversationCount >= MaximumAttachmentsPerConversation)
                    {
                        throw new InvalidOperationException("وصلت المحادثة للحد الأقصى من المرفقات المحفوظة.");
                    }

                    if (kind == IntakeAttachmentKind.Image)
                    {
                        var currentMessageImageCount = await writeDb.IntakeMessageAttachments
                            .AsNoTracking()
                            .CountAsync(
                                x => x.ConversationId == conversationId
                                    && x.MessageId == messageId
                                    && x.ReporterId == reporterId
                                    && x.Kind == IntakeAttachmentKind.Image,
                                cancellationToken);

                        if (currentMessageImageCount >= IntakeVisionImageLimits.MaximumImages)
                        {
                            throw new InvalidOperationException(
                                $"لا يمكن إرفاق أكثر من {IntakeVisionImageLimits.MaximumImages} صور في الرسالة الواحدة.");
                        }
                    }

                    var entity = new IntakeMessageAttachment
                    {
                        Id = Guid.NewGuid(),
                        ConversationId = conversationId,
                        MessageId = messageId,
                        ReporterId = reporterId,
                        Kind = kind,
                        OriginalFileName = safeFileName,
                        ContentType = contentType,
                        FileSizeBytes = sanitizedBytes.LongLength,
                        DurationSeconds = safeDuration,
                        Sha256Hash = hash,
                        Data = storedBytes,
                        CreatedAtUtc = DateTime.UtcNow
                    };

                    writeDb.IntakeMessageAttachments.Add(entity);
                    await writeDb.SaveChangesAsync(cancellationToken);
                    await transaction.CommitAsync(cancellationToken);

                    return ToInfo(entity);
                });
            }
            catch (Exception ex) when (attempt < 2 && IsRetryableSqlConflict(ex))
            {
                await Task.Delay(TimeSpan.FromMilliseconds(40 * (attempt + 1)), cancellationToken);
            }
        }
    }

    private static bool IsRetryableSqlConflict(Exception exception) =>
        exception is DbUpdateConcurrencyException ||
        exception is SqlException { Number: 1205 or 2601 or 2627 } ||
        exception is DbUpdateException { InnerException: SqlException { Number: 1205 or 2601 or 2627 } };

    public async Task<IReadOnlyList<IntakeVisionImage>> ReadImagesForMessageAsync(
        Guid conversationId,
        Guid messageId,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty || messageId == Guid.Empty)
            return [];

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var reporterId = await RequireReporterAsync(db, cancellationToken);

        var ownsReporterMessage = await db.IntakeConversationMessages
            .AsNoTracking()
            .AnyAsync(x =>
                x.Id == messageId &&
                x.ConversationId == conversationId &&
                x.Role == IntakeMessageRole.Reporter &&
                x.AuthorUserId == reporterId &&
                x.Conversation.ReporterId == reporterId,
                cancellationToken);

        if (!ownsReporterMessage)
            throw new UnauthorizedAccessException("تعذر التحقق من الرسالة أو ملكية المحادثة.");

        var imagesQuery = db.IntakeMessageAttachments
            .AsNoTracking()
            .Where(x =>
                x.ConversationId == conversationId &&
                x.MessageId == messageId &&
                x.ReporterId == reporterId &&
                x.Kind == IntakeAttachmentKind.Image);

        var imageCount = await imagesQuery.CountAsync(cancellationToken);
        if (imageCount > IntakeVisionImageLimits.MaximumImages)
            throw new InvalidOperationException("تجاوزت الرسالة حد الصور المسموح للتحليل.");

        if (imageCount == 0)
            return [];

        var attachments = await imagesQuery
            .OrderBy(x => x.CreatedAtUtc)
            .Select(x => new
            {
                x.ContentType,
                x.OriginalFileName,
                x.FileSizeBytes,
                x.Sha256Hash,
                x.Data
            })
            .ToListAsync(cancellationToken);

        if (attachments.Sum(x => x.FileSizeBytes) > IntakeVisionImageLimits.MaximumTotalBytes)
            throw new InvalidOperationException("تجاوزت صور الرسالة الحد الإجمالي المسموح للتحليل.");

        var result = new List<IntakeVisionImage>(attachments.Count);
        foreach (var attachment in attachments)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var plainBytes = _encryptionService is not null
                ? _encryptionService.DecryptBytes(
                    attachment.Data,
                    AesGcmDataEncryptionService.IntakeAttachmentPurpose)
                : attachment.Data;

            if (plainBytes.Length == 0 ||
                plainBytes.LongLength != attachment.FileSizeBytes ||
                plainBytes.Length > IntakeVisionImageLimits.MaximumTotalBytes ||
                !CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(attachment.Sha256Hash),
                    SHA256.HashData(plainBytes)))
                throw new InvalidDataException("تعذر التحقق من سلامة الصورة المرفقة.");

            var extension = Path.GetExtension(attachment.OriginalFileName).ToLowerInvariant();
            var (kind, contentType) = DetectAndValidateFile(plainBytes, extension);
            if (kind != IntakeAttachmentKind.Image ||
                !string.Equals(contentType, attachment.ContentType, StringComparison.Ordinal))
                throw new InvalidDataException("محتوى الصورة المرفقة غير صالح للتحليل.");

            result.Add(new IntakeVisionImage(contentType, plainBytes, attachment.OriginalFileName));
        }

        return result;
    }

    public async Task<IReadOnlyList<IntakeAudioAttachment>> ReadAudioForMessageAsync(
        Guid conversationId,
        Guid messageId,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty || messageId == Guid.Empty)
            return [];

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var reporterId = await RequireReporterAsync(db, cancellationToken);

        var ownsReporterMessage = await db.IntakeConversationMessages
            .AsNoTracking()
            .AnyAsync(x =>
                x.Id == messageId &&
                x.ConversationId == conversationId &&
                x.Role == IntakeMessageRole.Reporter &&
                x.AuthorUserId == reporterId &&
                x.Conversation.ReporterId == reporterId,
                cancellationToken);

        if (!ownsReporterMessage)
            throw new UnauthorizedAccessException("تعذر التحقق من الرسالة أو ملكية المحادثة.");

        var audioQuery = db.IntakeMessageAttachments
            .AsNoTracking()
            .Where(x =>
                x.ConversationId == conversationId &&
                x.MessageId == messageId &&
                x.ReporterId == reporterId &&
                x.Kind == IntakeAttachmentKind.Audio);

        var attachments = await audioQuery
            .OrderBy(x => x.CreatedAtUtc)
            .Take(IntakeAudioLimits.MaximumAudioClips)
            .Select(x => new
            {
                x.ContentType,
                x.OriginalFileName,
                x.FileSizeBytes,
                x.DurationSeconds,
                x.Sha256Hash,
                x.Data
            })
            .ToListAsync(cancellationToken);

        if (attachments.Count == 0)
            return [];

        var result = new List<IntakeAudioAttachment>(attachments.Count);
        long totalBytes = 0;

        foreach (var attachment in attachments)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (attachment.FileSizeBytes <= 0 ||
                checked(totalBytes + attachment.FileSizeBytes) > IntakeAudioLimits.MaximumTotalBytes)
                continue;

            var plainBytes = _encryptionService is not null
                ? _encryptionService.DecryptBytes(
                    attachment.Data,
                    AesGcmDataEncryptionService.IntakeAttachmentPurpose)
                : attachment.Data;

            if (plainBytes.Length == 0 ||
                plainBytes.LongLength != attachment.FileSizeBytes ||
                !CryptographicOperations.FixedTimeEquals(
                    Convert.FromHexString(attachment.Sha256Hash),
                    SHA256.HashData(plainBytes)))
            {
                CryptographicOperations.ZeroMemory(plainBytes);
                throw new InvalidDataException("تعذر التحقق من سلامة الملف الصوتي المرفق.");
            }

            var extension = Path.GetExtension(attachment.OriginalFileName).ToLowerInvariant();
            var (kind, contentType) = DetectAndValidateFile(plainBytes, extension);
            if (kind != IntakeAttachmentKind.Audio ||
                !string.Equals(contentType, attachment.ContentType, StringComparison.Ordinal))
            {
                CryptographicOperations.ZeroMemory(plainBytes);
                throw new InvalidDataException("محتوى الملف الصوتي المرفق غير صالح للتفريغ.");
            }

            totalBytes += plainBytes.LongLength;
            result.Add(new IntakeAudioAttachment(
                contentType,
                plainBytes,
                attachment.OriginalFileName,
                attachment.DurationSeconds));
        }

        return result;
    }

    public async Task<int> PurgeMessageImagesAsync(
        Guid conversationId,
        Guid messageId,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty || messageId == Guid.Empty)
            return 0;

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var reporterId = await RequireReporterAsync(db, cancellationToken);

        var items = await db.IntakeMessageAttachments
            .Where(x =>
                x.ConversationId == conversationId &&
                x.MessageId == messageId &&
                x.ReporterId == reporterId &&
                x.Kind == IntakeAttachmentKind.Image)
            .ToListAsync(cancellationToken);

        if (items.Count == 0)
            return 0;

        foreach (var item in items)
        {
            if (item.Data is { Length: > 0 })
                CryptographicOperations.ZeroMemory(item.Data);
            db.IntakeMessageAttachments.Remove(item);
        }

        await db.SaveChangesAsync(cancellationToken);
        return items.Count;
    }

    public async Task<IReadOnlyList<IntakeAttachmentInfo>> ListByConversationAsync(
        Guid conversationId,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty)
        {
            return [];
        }

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        var reporterId = await RequireReporterAsync(db, cancellationToken);

        var ownsConversation = await db.IntakeConversations
            .AsNoTracking()
            .AnyAsync(x => x.Id == conversationId && x.ReporterId == reporterId, cancellationToken);

        if (!ownsConversation)
        {
            throw new UnauthorizedAccessException("تعذر الوصول إلى المحادثة.");
        }

        return await db.IntakeMessageAttachments
            .AsNoTracking()
            .Where(x => x.ConversationId == conversationId && x.ReporterId == reporterId)
            .OrderBy(x => x.CreatedAtUtc)
            .Select(x => new IntakeAttachmentInfo(
                x.Id,
                x.ConversationId,
                x.MessageId,
                x.Kind,
                x.OriginalFileName,
                x.ContentType,
                x.FileSizeBytes,
                x.DurationSeconds,
                x.CreatedAtUtc))
            .ToListAsync(cancellationToken);
    }

    public async Task<int> CopyConversationAttachmentsToCaseEvidenceAsync(
        Guid conversationId,
        Guid cyberCaseId,
        CancellationToken cancellationToken = default)
    {
        if (conversationId == Guid.Empty || cyberCaseId == Guid.Empty)
        {
            return 0;
        }

        await using var scope = _scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        var reporterId = await RequireReporterAsync(db, cancellationToken);

        var items = await db.IntakeMessageAttachments
            .AsNoTracking()
            .Where(x => x.ConversationId == conversationId && x.ReporterId == reporterId)
            .OrderBy(x => x.CreatedAtUtc)
            .ToListAsync(cancellationToken);

        int uploaded = 0;
        foreach (var item in items)
        {
            try
            {
                var plainBytes = _encryptionService is not null
                    ? _encryptionService.DecryptBytes(item.Data, AesGcmDataEncryptionService.IntakeAttachmentPurpose)
                    : item.Data;

                // L-03: Verify stored SHA-256 digest in constant time before copying attachment to case evidence.
                var expectedHash = Convert.FromHexString(item.Sha256Hash);
                var actualHash = SHA256.HashData(plainBytes);
                if (!CryptographicOperations.FixedTimeEquals(expectedHash, actualHash))
                {
                    _logger?.LogWarning(
                        "Skipped copying intake attachment {AttachmentId} to case {CaseId}: SHA-256 integrity mismatch.",
                        item.Id,
                        cyberCaseId);
                    continue;
                }

                using var stream = new MemoryStream(plainBytes, writable: false);
                await _evidenceService.UploadAsync(new EvidenceUploadRequest
                {
                    CyberCaseId = cyberCaseId,
                    OriginalFileName = item.OriginalFileName,
                    ContentType = item.ContentType,
                    FileSizeBytes = plainBytes.LongLength,
                    Content = stream,
                    IsRestricted = true
                }, reporterId);
                uploaded++;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // L-03: Log failure category + identifiers without exposing file bytes or reporter PII.
                _logger?.LogWarning(
                    "Failed to copy intake attachment {AttachmentId} to case {CaseId}. Failure category: {FailureCategory}.",
                    item.Id,
                    cyberCaseId,
                    ex.GetType().Name);
            }
        }

        return uploaded;
    }

    public static (IntakeAttachmentKind Kind, string ContentType) DetectAndValidateFile(
        byte[] fileBytes,
        string extension)
    {
        bool isPng = fileBytes.Length >= 8
            && fileBytes[0] == 0x89 && fileBytes[1] == 0x50 && fileBytes[2] == 0x4E && fileBytes[3] == 0x47
            && fileBytes[4] == 0x0D && fileBytes[5] == 0x0A && fileBytes[6] == 0x1A && fileBytes[7] == 0x0A;
        bool isJpeg = fileBytes.Length >= 3
            && fileBytes[0] == 0xFF && fileBytes[1] == 0xD8 && fileBytes[2] == 0xFF;
        bool isRiff = fileBytes.Length >= 12
            && fileBytes[0] == 0x52 && fileBytes[1] == 0x49 && fileBytes[2] == 0x46 && fileBytes[3] == 0x46;
        bool isWebp = isRiff
            && fileBytes[8] == 0x57 && fileBytes[9] == 0x45 && fileBytes[10] == 0x42 && fileBytes[11] == 0x50;
        bool isPdf = fileBytes.Length >= 4
            && fileBytes[0] == 0x25 && fileBytes[1] == 0x50 && fileBytes[2] == 0x44 && fileBytes[3] == 0x46;
        bool isMp3 = (fileBytes.Length >= 3 && fileBytes[0] == 0x49 && fileBytes[1] == 0x44 && fileBytes[2] == 0x33)
            || (fileBytes.Length >= 2 && fileBytes[0] == 0xFF && (fileBytes[1] & 0xE0) == 0xE0);
        bool isWav = isRiff
            && fileBytes[8] == 0x57 && fileBytes[9] == 0x41 && fileBytes[10] == 0x56 && fileBytes[11] == 0x45;
        bool isOgg = fileBytes.Length >= 4
            && fileBytes[0] == 0x4F && fileBytes[1] == 0x67 && fileBytes[2] == 0x67 && fileBytes[3] == 0x53;
        bool isWebm = fileBytes.Length >= 4
            && fileBytes[0] == 0x1A && fileBytes[1] == 0x45 && fileBytes[2] == 0xDF && fileBytes[3] == 0xA3;
        bool isM4a = fileBytes.Length >= 8
            && fileBytes[4] == 0x66 && fileBytes[5] == 0x74 && fileBytes[6] == 0x79 && fileBytes[7] == 0x70;

        if (extension == ".png" && isPng) return (IntakeAttachmentKind.Image, "image/png");
        if ((extension == ".jpg" || extension == ".jpeg") && isJpeg) return (IntakeAttachmentKind.Image, "image/jpeg");
        if (extension == ".webp" && isWebp) return (IntakeAttachmentKind.Image, "image/webp");
        if (extension == ".pdf" && isPdf) return (IntakeAttachmentKind.Document, "application/pdf");
        if (extension == ".mp3" && isMp3) return (IntakeAttachmentKind.Audio, "audio/mpeg");
        if (extension == ".wav" && isWav) return (IntakeAttachmentKind.Audio, "audio/wav");
        if ((extension == ".ogg" || extension == ".oga") && isOgg) return (IntakeAttachmentKind.Audio, "audio/ogg");
        if (extension == ".webm" && isWebm) return (IntakeAttachmentKind.Audio, "audio/webm");
        if (extension == ".m4a" && isM4a) return (IntakeAttachmentKind.Audio, "audio/mp4");

        throw new InvalidOperationException("نوع الملف غير مسموح أو محتواه لا يطابق امتداده.");
    }

    private async Task<Guid> RequireReporterAsync(AccpDbContext db, CancellationToken ct)
    {
        var actor = await _authorization.GetCurrentActorAsync(ct);
        if (actor is null || !actor.HasRole(IdentityRoles.User))
        {
            throw new UnauthorizedAccessException("تعذر الوصول إلى المحادثة.");
        }

        var user = await db.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(x => x.Id == actor.UserId, ct);

        if (user is null || !user.IsActive || (user.LockoutEnabled && user.LockoutEnd > DateTimeOffset.UtcNow))
        {
            throw new UnauthorizedAccessException("تعذر الوصول إلى المحادثة.");
        }

        return actor.UserId;
    }

    private static IntakeAttachmentInfo ToInfo(IntakeMessageAttachment item) =>
        new(
            item.Id,
            item.ConversationId,
            item.MessageId,
            item.Kind,
            item.OriginalFileName,
            item.ContentType,
            item.FileSizeBytes,
            item.DurationSeconds,
            item.CreatedAtUtc);
}
