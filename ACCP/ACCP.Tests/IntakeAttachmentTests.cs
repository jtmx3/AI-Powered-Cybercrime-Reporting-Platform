using System.Security.Cryptography;
using ACCP.Domain.Entities;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Web.Services.Chat;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace ACCP.Tests;

public class IntakeAttachmentTests
{
    [Fact]
    public void SqlServerModel_MatchesMigrationsSnapshotWithoutPendingChanges()
    {
        var options = new DbContextOptionsBuilder<AccpDbContext>()
            .UseSqlServer("Server=(localdb)\\mssqllocaldb;Database=AccpModelCheck;Trusted_Connection=True;")
            .Options;

        using var db = new AccpDbContext(options);
        Assert.False(db.Database.HasPendingModelChanges());
    }

    [Fact]
    public async Task IntakeMessageAttachment_PersistsAndReadsVoiceBytesInDatabase()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();

        var options = new DbContextOptionsBuilder<AccpDbContext>()
            .UseSqlite(connection)
            .Options;

        await using var db = new AccpDbContext(options);
        await db.Database.EnsureCreatedAsync();

        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            UserName = "reporter@test.local",
            NormalizedUserName = "REPORTER@TEST.LOCAL",
            Email = "reporter@test.local",
            NormalizedEmail = "REPORTER@TEST.LOCAL",
            FullName = "مستخدم تجريبي",
            IsActive = true
        };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var conversationId = Guid.NewGuid();
        var now = DateTime.UtcNow;
        await db.Database.ExecuteSqlRawAsync(
            """
            INSERT INTO IntakeConversations
                (Id, ReporterId, Title, Status, CreatedAtUtc, UpdatedAtUtc, RowVersion)
            VALUES
                ({0}, {1}, {2}, {3}, {4}, {5}, {6})
            """,
            conversationId,
            user.Id,
            "محادثة صوتية",
            (int)IntakeConversationStatus.Assistant,
            now,
            now,
            new byte[] { 1, 0, 0, 0, 0, 0, 0, 1 });

        var message = new IntakeConversationMessage
        {
            Id = Guid.NewGuid(),
            ConversationId = conversationId,
            SequenceNumber = 1,
            Role = IntakeMessageRole.Reporter,
            AuthorUserId = user.Id,
            Content = "أرفقت تسجيلاً صوتياً.",
            OperationId = Guid.NewGuid()
        };
        db.IntakeConversationMessages.Add(message);

        byte[] wavSample = [0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x41, 0x56, 0x45, 0x66, 0x6D, 0x74, 0x20];
        var attachment = new IntakeMessageAttachment
        {
            Id = Guid.NewGuid(),
            ConversationId = conversationId,
            MessageId = message.Id,
            ReporterId = user.Id,
            Kind = IntakeAttachmentKind.Audio,
            OriginalFileName = "voice-test.wav",
            ContentType = "audio/wav",
            FileSizeBytes = wavSample.Length,
            DurationSeconds = 5,
            Sha256Hash = Convert.ToHexString(SHA256.HashData(wavSample)),
            Data = wavSample
        };
        db.IntakeMessageAttachments.Add(attachment);
        await db.SaveChangesAsync();

        var loaded = await db.IntakeMessageAttachments
            .AsNoTracking()
            .SingleAsync(x => x.Id == attachment.Id);

        Assert.Equal(IntakeAttachmentKind.Audio, loaded.Kind);
        Assert.Equal("audio/wav", loaded.ContentType);
        Assert.Equal(5, loaded.DurationSeconds);
        Assert.Equal(wavSample, loaded.Data);
    }

    [Fact]
    public void DetectAndValidateFile_ValidatesAudioAndImageHeadersAndRejectsSpoofedFiles()
    {
        byte[] wav = [0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x41, 0x56, 0x45];
        byte[] webm = [0x1A, 0x45, 0xDF, 0xA3, 0x01, 0x00];
        byte[] mp3 = [0x49, 0x44, 0x33, 0x03, 0x00];
        byte[] ogg = [0x4F, 0x67, 0x67, 0x53, 0x00];
        byte[] m4a = [0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70];
        byte[] png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] spoofed = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];

        Assert.Equal((IntakeAttachmentKind.Audio, "audio/wav"), IntakeAttachmentService.DetectAndValidateFile(wav, ".wav"));
        Assert.Equal((IntakeAttachmentKind.Audio, "audio/webm"), IntakeAttachmentService.DetectAndValidateFile(webm, ".webm"));
        Assert.Equal((IntakeAttachmentKind.Audio, "audio/mpeg"), IntakeAttachmentService.DetectAndValidateFile(mp3, ".mp3"));
        Assert.Equal((IntakeAttachmentKind.Audio, "audio/ogg"), IntakeAttachmentService.DetectAndValidateFile(ogg, ".ogg"));
        Assert.Equal((IntakeAttachmentKind.Audio, "audio/mp4"), IntakeAttachmentService.DetectAndValidateFile(m4a, ".m4a"));
        Assert.Equal((IntakeAttachmentKind.Image, "image/png"), IntakeAttachmentService.DetectAndValidateFile(png, ".png"));

        Assert.Throws<InvalidOperationException>(() => IntakeAttachmentService.DetectAndValidateFile(spoofed, ".wav"));
        Assert.Throws<InvalidOperationException>(() => IntakeAttachmentService.DetectAndValidateFile(png, ".mp3"));
    }
}
