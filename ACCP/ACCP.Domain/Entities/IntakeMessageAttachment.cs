using System.ComponentModel.DataAnnotations;

namespace ACCP.Domain.Entities;

public enum IntakeAttachmentKind
{
    Image = 0,
    Audio = 1,
    Document = 2
}

public sealed class IntakeMessageAttachment
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid ConversationId { get; set; }

    public IntakeConversation Conversation { get; set; } = null!;

    public Guid MessageId { get; set; }

    public IntakeConversationMessage Message { get; set; } = null!;

    public Guid ReporterId { get; set; }

    public IntakeAttachmentKind Kind { get; set; }

    [Required]
    [MaxLength(260)]
    public string OriginalFileName { get; set; } = string.Empty;

    [Required]
    [MaxLength(100)]
    public string ContentType { get; set; } = string.Empty;

    public long FileSizeBytes { get; set; }

    public int? DurationSeconds { get; set; }

    [Required]
    [MaxLength(64)]
    public string Sha256Hash { get; set; } = string.Empty;

    [Required]
    public byte[] Data { get; set; } = [];

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}
