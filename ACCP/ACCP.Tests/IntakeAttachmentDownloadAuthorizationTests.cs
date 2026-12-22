using System.Security.Claims;
using System.Security.Cryptography;
using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using ACCP.Web.Security;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

public sealed class IntakeAttachmentDownloadAuthorizationTests : IAsyncLifetime
{
    private static readonly byte[] SampleWavBytes =
    [
        0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00,
        0x57, 0x41, 0x56, 0x45, 0x66, 0x6D, 0x74, 0x20,
        0x10, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00
    ];

    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private ServiceProvider _provider = null!;
    private EnvironmentKeyManagementService _kms = null!;
    private AesGcmDataEncryptionService _crypto = null!;

    private ApplicationUser _reporter = null!;
    private ApplicationUser _otherReporter = null!;
    private ApplicationUser _assignedOfficer = null!;
    private ApplicationUser _collaboratorOfficer = null!;
    private ApplicationUser _removedCollaboratorOfficer = null!;
    private ApplicationUser _unrelatedOfficer = null!;
    private ApplicationUser _admin = null!;

    private Guid _conversationId;
    private Guid _attachmentId;
    private string _attachmentSha256 = string.Empty;

    public async Task InitializeAsync()
    {
        await _connection.OpenAsync();

        _kms = new EnvironmentKeyManagementService(RandomNumberGenerator.GetBytes(32));
        _crypto = new AesGcmDataEncryptionService(_kms);

        var dbOptions = new DbContextOptionsBuilder<AccpDbContext>()
            .UseSqlite(_connection)
            .Options;

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddScoped<AccpDbContext>(_ => new SqliteTestContext(dbOptions));
        services.AddSingleton<ISecretKeyProvider>(_kms);
        services.AddSingleton<IDataEncryptionService>(_crypto);
        services.AddScoped<IAuditService, AuditService>();

        _provider = services.BuildServiceProvider();

        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        await db.Database.EnsureCreatedAsync();

        var userRole = new IdentityRole<Guid>(IdentityRoles.User)
        {
            Id = Guid.NewGuid(),
            NormalizedName = IdentityRoles.User
        };
        var officerRole = new IdentityRole<Guid>(IdentityRoles.Officer)
        {
            Id = Guid.NewGuid(),
            NormalizedName = IdentityRoles.Officer
        };
        var adminRole = new IdentityRole<Guid>(IdentityRoles.Admin)
        {
            Id = Guid.NewGuid(),
            NormalizedName = IdentityRoles.Admin
        };
        db.Roles.AddRange(userRole, officerRole, adminRole);

        _reporter = NewUser("reporter@wathiq.test", twoFactorEnabled: false);
        _otherReporter = NewUser("other-reporter@wathiq.test", twoFactorEnabled: false);
        _assignedOfficer = NewUser("assigned-officer@wathiq.test", twoFactorEnabled: true);
        _collaboratorOfficer = NewUser("collab-officer@wathiq.test", twoFactorEnabled: true);
        _removedCollaboratorOfficer = NewUser("removed-collab@wathiq.test", twoFactorEnabled: true);
        _unrelatedOfficer = NewUser("other-officer@wathiq.test", twoFactorEnabled: true);
        _admin = NewUser("admin@wathiq.test", twoFactorEnabled: true);

        db.Users.AddRange(
            _reporter,
            _otherReporter,
            _assignedOfficer,
            _collaboratorOfficer,
            _removedCollaboratorOfficer,
            _unrelatedOfficer,
            _admin);

        db.UserRoles.AddRange(
            new IdentityUserRole<Guid> { UserId = _reporter.Id, RoleId = userRole.Id },
            new IdentityUserRole<Guid> { UserId = _otherReporter.Id, RoleId = userRole.Id },
            new IdentityUserRole<Guid> { UserId = _assignedOfficer.Id, RoleId = officerRole.Id },
            new IdentityUserRole<Guid> { UserId = _collaboratorOfficer.Id, RoleId = officerRole.Id },
            new IdentityUserRole<Guid> { UserId = _removedCollaboratorOfficer.Id, RoleId = officerRole.Id },
            new IdentityUserRole<Guid> { UserId = _unrelatedOfficer.Id, RoleId = officerRole.Id },
            new IdentityUserRole<Guid> { UserId = _admin.Id, RoleId = adminRole.Id });

        _conversationId = Guid.NewGuid();
        var conversation = new IntakeConversation
        {
            Id = _conversationId,
            ReporterId = _reporter.Id,
            Title = "محادثة استقبال",
            Status = IntakeConversationStatus.Assistant,
            CreatedAtUtc = DateTime.UtcNow,
            UpdatedAtUtc = DateTime.UtcNow,
            RowVersion = [1, 0, 0, 0, 0, 0, 0, 1]
        };
        db.IntakeConversations.Add(conversation);

        var message = new IntakeConversationMessage
        {
            Id = Guid.NewGuid(),
            ConversationId = _conversationId,
            SequenceNumber = 1,
            Role = IntakeMessageRole.Reporter,
            AuthorUserId = _reporter.Id,
            Content = "أرفقت تسجيلاً صوتياً.",
            OperationId = Guid.NewGuid(),
            CreatedAtUtc = DateTime.UtcNow
        };
        db.IntakeConversationMessages.Add(message);

        _attachmentSha256 = Convert.ToHexString(SHA256.HashData(SampleWavBytes));
        var encryptedBytes = _crypto.EncryptBytes(
            SampleWavBytes,
            AesGcmDataEncryptionService.IntakeAttachmentPurpose);

        _attachmentId = Guid.NewGuid();
        db.IntakeMessageAttachments.Add(new IntakeMessageAttachment
        {
            Id = _attachmentId,
            ConversationId = _conversationId,
            MessageId = message.Id,
            ReporterId = _reporter.Id,
            Kind = IntakeAttachmentKind.Audio,
            OriginalFileName = "voice-evidence.wav",
            ContentType = "audio/wav",
            FileSizeBytes = SampleWavBytes.Length,
            DurationSeconds = 4,
            Sha256Hash = _attachmentSha256,
            Data = encryptedBytes,
            CreatedAtUtc = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
    }

    public async Task DisposeAsync()
    {
        await _provider.DisposeAsync();
        _kms.Dispose();
        await _connection.DisposeAsync();
    }

    [Fact]
    public async Task OwningReporter_CanDownloadAttachment_BeforeAndAfterCaseLink()
    {
        var reporterPrincipal = BuildPrincipal(_reporter, includeMfa: false);

        var beforeCase = await ExecuteDownloadAsync(_attachmentId, reporterPrincipal);
        Assert.Equal(StatusCodes.Status200OK, beforeCase.StatusCode);
        Assert.Equal(SampleWavBytes, beforeCase.Body);
        Assert.Equal("audio/wav", beforeCase.ContentType);
        Assert.Equal("default-src 'none'; sandbox", beforeCase.Headers["Content-Security-Policy"].ToString());
        Assert.Equal("nosniff", beforeCase.Headers["X-Content-Type-Options"].ToString());
        Assert.Equal("DENY", beforeCase.Headers["X-Frame-Options"].ToString());
        Assert.Equal("no-referrer", beforeCase.Headers["Referrer-Policy"].ToString());

        await LinkConversationToFormalCaseAsync(
            createCopiedEvidence: true,
            isRestricted: true,
            isDisclosedToOfficer: false);

        var afterCase = await ExecuteDownloadAsync(_attachmentId, reporterPrincipal);
        Assert.Equal(StatusCodes.Status200OK, afterCase.StatusCode);
        Assert.Equal(SampleWavBytes, afterCase.Body);

        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var viewedCount = await db.AuditLogs.CountAsync(
            x => x.Action == AuditAction.EvidenceViewed &&
                 x.EntityType == nameof(IntakeMessageAttachment) &&
                 x.EntityId == _attachmentId &&
                 x.ActorUserId == _reporter.Id &&
                 x.IsSuccessful);
        Assert.Equal(2, viewedCount);
    }

    [Fact]
    public async Task OtherReporter_CannotDownloadAttachment_AndResponseMatchesMissingId()
    {
        var otherPrincipal = BuildPrincipal(_otherReporter, includeMfa: false);

        var existingAttempt = await ExecuteDownloadAsync(_attachmentId, otherPrincipal);
        var missingAttempt = await ExecuteDownloadAsync(Guid.NewGuid(), otherPrincipal);

        Assert.Equal(StatusCodes.Status404NotFound, existingAttempt.StatusCode);
        Assert.Equal(StatusCodes.Status404NotFound, missingAttempt.StatusCode);
        Assert.Empty(existingAttempt.Body);
        Assert.Empty(missingAttempt.Body);

        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var deniedLogged = await db.AuditLogs.AnyAsync(
            x => x.Action == AuditAction.AccessDenied &&
                 x.EntityType == nameof(IntakeMessageAttachment) &&
                 x.EntityId == _attachmentId &&
                 x.ActorUserId == _otherReporter.Id &&
                 !x.IsSuccessful);
        Assert.True(deniedLogged);
    }

    [Fact]
    public async Task Admin_CannotDownloadAttachment_EvenAfterEvidenceIsDisclosed()
    {
        await LinkConversationToFormalCaseAsync(
            createCopiedEvidence: true,
            isRestricted: true,
            isDisclosedToOfficer: true);

        var adminPrincipal = BuildPrincipal(_admin, includeMfa: true);
        var existingAttempt = await ExecuteDownloadAsync(_attachmentId, adminPrincipal);
        var missingAttempt = await ExecuteDownloadAsync(Guid.NewGuid(), adminPrincipal);

        Assert.Equal(StatusCodes.Status404NotFound, existingAttempt.StatusCode);
        Assert.Equal(StatusCodes.Status404NotFound, missingAttempt.StatusCode);
        Assert.Empty(existingAttempt.Body);
        Assert.Empty(missingAttempt.Body);
    }

    [Fact]
    public async Task AssignedOfficer_IsDeniedBeforeFormalReportAndBeforeDisclosure_With404()
    {
        var officerPrincipal = BuildPrincipal(_assignedOfficer, includeMfa: true);

        // 1. Conversation not yet submitted as formal report.
        var unsubmitted = await ExecuteDownloadAsync(_attachmentId, officerPrincipal);
        Assert.Equal(StatusCodes.Status404NotFound, unsubmitted.StatusCode);
        Assert.Empty(unsubmitted.Body);

        // 2. Formal report exists and is assigned to officer, but no evidence copy exists.
        var caseId = await LinkConversationToFormalCaseAsync(
            createCopiedEvidence: false,
            isRestricted: true,
            isDisclosedToOfficer: false);

        var withoutEvidenceCopy = await ExecuteDownloadAsync(_attachmentId, officerPrincipal);
        Assert.Equal(StatusCodes.Status404NotFound, withoutEvidenceCopy.StatusCode);
        Assert.Empty(withoutEvidenceCopy.Body);

        // 3. Copied evidence exists with IsRestricted = true and IsDisclosedToOfficer = false.
        await AddEvidenceForCaseAsync(caseId, isRestricted: true, isDisclosedToOfficer: false);

        var beforeDisclosure = await ExecuteDownloadAsync(_attachmentId, officerPrincipal);
        var missingAttempt = await ExecuteDownloadAsync(Guid.NewGuid(), officerPrincipal);

        Assert.Equal(StatusCodes.Status404NotFound, beforeDisclosure.StatusCode);
        Assert.Equal(StatusCodes.Status404NotFound, missingAttempt.StatusCode);
        Assert.Empty(beforeDisclosure.Body);
        Assert.Empty(missingAttempt.Body);
    }

    [Fact]
    public async Task AssignedOfficerAndActiveCollaborator_CanDownloadAfterDisclosure_WhileUnrelatedOfficersRemainDenied()
    {
        await LinkConversationToFormalCaseAsync(
            createCopiedEvidence: true,
            isRestricted: true,
            isDisclosedToOfficer: true);

        var assignedResult = await ExecuteDownloadAsync(
            _attachmentId,
            BuildPrincipal(_assignedOfficer, includeMfa: true));
        Assert.Equal(StatusCodes.Status200OK, assignedResult.StatusCode);
        Assert.Equal(SampleWavBytes, assignedResult.Body);

        var collaboratorResult = await ExecuteDownloadAsync(
            _attachmentId,
            BuildPrincipal(_collaboratorOfficer, includeMfa: true));
        Assert.Equal(StatusCodes.Status200OK, collaboratorResult.StatusCode);
        Assert.Equal(SampleWavBytes, collaboratorResult.Body);

        var removedCollaboratorResult = await ExecuteDownloadAsync(
            _attachmentId,
            BuildPrincipal(_removedCollaboratorOfficer, includeMfa: true));
        Assert.Equal(StatusCodes.Status404NotFound, removedCollaboratorResult.StatusCode);
        Assert.Empty(removedCollaboratorResult.Body);

        var unrelatedOfficerResult = await ExecuteDownloadAsync(
            _attachmentId,
            BuildPrincipal(_unrelatedOfficer, includeMfa: true));
        Assert.Equal(StatusCodes.Status404NotFound, unrelatedOfficerResult.StatusCode);
        Assert.Empty(unrelatedOfficerResult.Body);
    }

    [Fact]
    public async Task UnauthenticatedAndOfficerWithoutMfa_Receive401_WithoutExistenceLeak()
    {
        await LinkConversationToFormalCaseAsync(
            createCopiedEvidence: true,
            isRestricted: true,
            isDisclosedToOfficer: true);

        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());
        var anonExisting = await ExecuteDownloadAsync(_attachmentId, anonymous);
        var anonMissing = await ExecuteDownloadAsync(Guid.NewGuid(), anonymous);

        Assert.Equal(StatusCodes.Status401Unauthorized, anonExisting.StatusCode);
        Assert.Equal(StatusCodes.Status401Unauthorized, anonMissing.StatusCode);
        Assert.Empty(anonExisting.Body);
        Assert.Empty(anonMissing.Body);

        // Assigned officer missing MFA claim must be rejected with 401 even after disclosure.
        var officerWithoutMfa = BuildPrincipal(_assignedOfficer, includeMfa: false);
        var officerResult = await ExecuteDownloadAsync(_attachmentId, officerWithoutMfa);
        Assert.Equal(StatusCodes.Status401Unauthorized, officerResult.StatusCode);
        Assert.Empty(officerResult.Body);
    }

    private async Task<Guid> LinkConversationToFormalCaseAsync(
        bool createCopiedEvidence,
        bool isRestricted,
        bool isDisclosedToOfficer)
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        var cyberCase = new CyberCase
        {
            Id = Guid.NewGuid(),
            CaseNumber = $"ACCP-TEST-{Guid.NewGuid():N}",
            Title = "بلاغ اختباري",
            Description = "وصف اختباري",
            IncidentType = "Other",
            SeverityLevel = SeverityLevel.High,
            Status = CaseStatus.Assigned,
            Path = CasePath.FormalReport,
            ReporterId = _reporter.Id,
            AssignedOfficerId = _assignedOfficer.Id,
            AssignedOfficerEmail = _assignedOfficer.Email,
            AssignedAtUtc = DateTime.UtcNow,
            CreatedAtUtc = DateTime.UtcNow
        };
        db.CyberCases.Add(cyberCase);

        db.CaseCollaborators.AddRange(
            new CaseCollaborator
            {
                Id = Guid.NewGuid(),
                CyberCaseId = cyberCase.Id,
                SourceRequestId = Guid.NewGuid(),
                OfficerId = _collaboratorOfficer.Id,
                OfficerEmail = _collaboratorOfficer.Email!,
                AddedByAdminId = _admin.Id,
                AddedByAdminEmail = _admin.Email!,
                IsActive = true,
                AddedAtUtc = DateTime.UtcNow,
                RowVersion = [1, 0, 0, 0, 0, 0, 0, 1]
            },
            new CaseCollaborator
            {
                Id = Guid.NewGuid(),
                CyberCaseId = cyberCase.Id,
                SourceRequestId = Guid.NewGuid(),
                OfficerId = _removedCollaboratorOfficer.Id,
                OfficerEmail = _removedCollaboratorOfficer.Email!,
                AddedByAdminId = _admin.Id,
                AddedByAdminEmail = _admin.Email!,
                IsActive = false,
                AddedAtUtc = DateTime.UtcNow,
                RemovedAtUtc = DateTime.UtcNow,
                RowVersion = [1, 0, 0, 0, 0, 0, 0, 2]
            });

        var conversation = await db.IntakeConversations.SingleAsync(x => x.Id == _conversationId);
        conversation.CyberCaseId = cyberCase.Id;
        conversation.Status = IntakeConversationStatus.OfficerActive;

        if (createCopiedEvidence)
        {
            db.EvidenceItems.Add(new Evidence
            {
                Id = Guid.NewGuid(),
                CyberCaseId = cyberCase.Id,
                OriginalFileName = "voice-evidence.wav",
                StorageKey = $"{cyberCase.Id:N}/sample.wav",
                ContentType = "audio/wav",
                FileSizeBytes = SampleWavBytes.Length,
                Type = EvidenceType.Audio,
                Sha256Hash = _attachmentSha256,
                IsRestricted = isRestricted,
                IsDisclosedToOfficer = isDisclosedToOfficer,
                DisclosedByReporterId = isDisclosedToOfficer ? _reporter.Id : null,
                DisclosedToOfficerAtUtc = isDisclosedToOfficer ? DateTime.UtcNow : null,
                UploadedAtUtc = DateTime.UtcNow
            });
        }

        await db.SaveChangesAsync();
        return cyberCase.Id;
    }

    private async Task AddEvidenceForCaseAsync(
        Guid caseId,
        bool isRestricted,
        bool isDisclosedToOfficer)
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        db.EvidenceItems.Add(new Evidence
        {
            Id = Guid.NewGuid(),
            CyberCaseId = caseId,
            OriginalFileName = "voice-evidence.wav",
            StorageKey = $"{caseId:N}/sample.wav",
            ContentType = "audio/wav",
            FileSizeBytes = SampleWavBytes.Length,
            Type = EvidenceType.Audio,
            Sha256Hash = _attachmentSha256,
            IsRestricted = isRestricted,
            IsDisclosedToOfficer = isDisclosedToOfficer,
            DisclosedByReporterId = isDisclosedToOfficer ? _reporter.Id : null,
            DisclosedToOfficerAtUtc = isDisclosedToOfficer ? DateTime.UtcNow : null,
            UploadedAtUtc = DateTime.UtcNow
        });

        await db.SaveChangesAsync();
    }

    private async Task<DownloadResponse> ExecuteDownloadAsync(
        Guid attachmentId,
        ClaimsPrincipal principal)
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var crypto = scope.ServiceProvider.GetRequiredService<IDataEncryptionService>();

        var httpContext = new DefaultHttpContext
        {
            User = principal,
            RequestServices = scope.ServiceProvider
        };
        using var responseStream = new MemoryStream();
        httpContext.Response.Body = responseStream;

        var httpAccessor = new HttpContextAccessor { HttpContext = httpContext };
        var authService = new CaseAuthorizationService(
            new StaticAuthenticationStateProvider(principal),
            httpAccessor,
            _provider.GetRequiredService<IServiceScopeFactory>(),
            Options.Create(new IdentityOptions()),
            new TestWebHostEnvironment());

        var result = await IntakeAttachmentDownloadHandler.HandleAsync(
            attachmentId,
            principal,
            httpContext,
            db,
            authService,
            audit,
            crypto);

        await result.ExecuteAsync(httpContext);

        return new DownloadResponse(
            httpContext.Response.StatusCode,
            httpContext.Response.ContentType,
            responseStream.ToArray(),
            httpContext.Response.Headers);
    }

    private static ApplicationUser NewUser(string email, bool twoFactorEnabled) =>
        new()
        {
            Id = Guid.NewGuid(),
            FullName = email,
            UserName = email,
            NormalizedUserName = email.ToUpperInvariant(),
            Email = email,
            NormalizedEmail = email.ToUpperInvariant(),
            SecurityStamp = Guid.NewGuid().ToString("N"),
            IsActive = true,
            TwoFactorEnabled = twoFactorEnabled
        };

    private static ClaimsPrincipal BuildPrincipal(ApplicationUser user, bool includeMfa)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString("D")),
            new("AspNet.Identity.SecurityStamp", user.SecurityStamp!)
        };

        if (includeMfa)
        {
            claims.Add(new Claim("amr", "mfa"));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, IdentityConstants.ApplicationScheme));
    }

    private sealed record DownloadResponse(
        int StatusCode,
        string? ContentType,
        byte[] Body,
        IHeaderDictionary Headers);

    private sealed class StaticAuthenticationStateProvider(ClaimsPrincipal principal)
        : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(principal));
    }

    private sealed class TestWebHostEnvironment : IWebHostEnvironment
    {
        public string ApplicationName { get; set; } = "ACCP.Tests";
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
        public string WebRootPath { get; set; } = Path.GetTempPath();
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class SqliteTestContext(DbContextOptions<AccpDbContext> options)
        : AccpDbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);

            builder.Entity<IntakeConversation>()
                .Property(item => item.RowVersion)
                .IsRequired()
                .ValueGeneratedNever();

            builder.Entity<CaseCollaborator>()
                .Property(item => item.RowVersion)
                .IsRequired()
                .ValueGeneratedNever();

            builder.Entity<CaseStaffRequest>()
                .Property(item => item.RowVersion)
                .IsRequired()
                .ValueGeneratedNever();
        }
    }
}
