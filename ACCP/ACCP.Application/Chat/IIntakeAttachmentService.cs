using ACCP.Domain.Entities;

namespace ACCP.Application.Chat;

public sealed record IntakeAttachmentInfo(
    Guid Id,
    Guid ConversationId,
    Guid MessageId,
    IntakeAttachmentKind Kind,
    string OriginalFileName,
    string ContentType,
    long FileSizeBytes,
    int? DurationSeconds,
    DateTime CreatedAtUtc);

public sealed record IntakeVisionImage(string ContentType, byte[] Data, string OriginalFileName = "");

public static class IntakeVisionImageLimits
{
    public const int MaximumImages = 2;
    public const int MaximumTotalBytes = 4 * 1024 * 1024;
}

public interface IIntakeAttachmentService
{
    Task<IntakeAttachmentInfo> SaveAsync(
        Guid conversationId,
        Guid messageId,
        string originalFileName,
        byte[] data,
        int? durationSeconds = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<IntakeAttachmentInfo>> ListByConversationAsync(
        Guid conversationId,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<IntakeVisionImage>> ReadImagesForMessageAsync(
        Guid conversationId,
        Guid messageId,
        CancellationToken cancellationToken = default);

    Task<int> PurgeMessageImagesAsync(
        Guid conversationId,
        Guid messageId,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(0);

    Task<int> CopyConversationAttachmentsToCaseEvidenceAsync(
        Guid conversationId,
        Guid cyberCaseId,
        CancellationToken cancellationToken = default);
}
