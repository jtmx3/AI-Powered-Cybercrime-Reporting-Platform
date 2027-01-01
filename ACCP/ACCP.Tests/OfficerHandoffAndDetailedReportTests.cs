using System.Security.Claims;
using ACCP.Application.Auditing;
using ACCP.Application.Cases;
using ACCP.Application.Chat;
using ACCP.Application.Notifications;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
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
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

/// <summary>
/// Verifies the full officer handoff & detailed report lifecycle:
/// 1. Submitting a formal report delivers it to officers (queue + notification) and sets Status = AwaitingOfficer.
/// 2. Officer claiming the case transitions ONLY that reporter's conversation to OfficerActive,
///    stopping the AI chatbot strictly for that reporter's conversation while OTHER reporters
///    continue chatting with the AI chatbot uninterrupted.
/// 3. The assigned officer receives a structured, PII-masked DetailedReport + full masked intake transcript,
///    while unassigned officers remain denied.
/// 4. The assigned officer and reporter exchange live direct chat messages via CaseMessages.
/// </summary>
public sealed class OfficerHandoffAndDetailedReportTests
{
    [Fact]
    public async Task OfficerClaim_StopsChatbotOnlyForClaimedReporter_DeliversDetailedPiiMaskedReport_AndEnablesDirectChat()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();

        var dbOptions = new DbContextOptionsBuilder<AccpDbContext>()
            .UseSqlite(connection)
            .Options;

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddScoped<AccpDbContext>(_ => new SqliteRowVersionAccpDbContext(dbOptions));
        services.AddIdentityCore<ApplicationUser>(options =>
            {
                options.Password.RequireDigit = true;
                options.Password.RequireLowercase = true;
                options.Password.RequireUppercase = true;
                options.Password.RequireNonAlphanumeric = true;
                options.Password.RequiredLength = 8;
                options.User.RequireUniqueEmail = true;
            })
            .AddRoles<IdentityRole<Guid>>()
            .AddEntityFrameworkStores<AccpDbContext>();

        await using var provider = services.BuildServiceProvider();

        ApplicationUser reporterA;
        ApplicationUser reporterB;
        ApplicationUser officer1;
        ApplicationUser officer2;

        await using (var initScope = provider.CreateAsyncScope())
        {
            var db = initScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            await db.Database.EnsureCreatedAsync();
            await db.Database.ExecuteSqlRawAsync("""
                CREATE TRIGGER IF NOT EXISTS trg_IntakeConversations_RowVersion_Update
                AFTER UPDATE ON IntakeConversations
                BEGIN
                    UPDATE IntakeConversations SET RowVersion = randomblob(8) WHERE Id = NEW.Id;
                END;
                """);

            var roleManager = initScope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
            foreach (var role in new[] { IdentityRoles.User, IdentityRoles.Officer, IdentityRoles.Admin })
            {
                Assert.True((await roleManager.CreateAsync(new IdentityRole<Guid> { Id = Guid.NewGuid(), Name = role })).Succeeded);
            }

            var userManager = initScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            reporterA = await CreateAccountAsync(userManager, "reporter.a@wathiq.local", "المشتكي أ", IdentityRoles.User, twoFactor: false);
            reporterB = await CreateAccountAsync(userManager, "reporter.b@wathiq.local", "المشتكي ب", IdentityRoles.User, twoFactor: false);
            officer1 = await CreateAccountAsync(userManager, "officer.1@wathiq.local", "الموظف الأول", IdentityRoles.Officer, twoFactor: true);
            officer2 = await CreateAccountAsync(userManager, "officer.2@wathiq.local", "الموظف الثاني", IdentityRoles.Officer, twoFactor: true);
        }

        var scopeFactory = provider.GetRequiredService<IServiceScopeFactory>();
        var identityOptions = Options.Create(new IdentityOptions());
        var env = new TestWebHostEnvironment();

        var guardedBot = new GuardedCaseIntakeAssistant(
            new StubAssistant(_ => new IntakeAssistantReply("وصلتني تفاصيلك الإضافية، هل ما زال يتواصل معك؟")),
            new IntakePromptGuard(new PiiMaskingService()),
            NullLogger<GuardedCaseIntakeAssistant>.Instance);

        (CaseAuthorizationService Auth, IHttpContextAccessor Http) BuildActor(ApplicationUser account, string role, bool mfa)
        {
            var claims = new List<Claim>
            {
                new(identityOptions.Value.ClaimsIdentity.UserIdClaimType, account.Id.ToString("D")),
                new(identityOptions.Value.ClaimsIdentity.SecurityStampClaimType, account.SecurityStamp!),
                new(ClaimTypes.Email, account.Email!),
                new(ClaimTypes.Role, role)
            };
            if (mfa)
                claims.Add(new Claim("amr", "mfa"));

            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, IdentityConstants.ApplicationScheme));
            var authProvider = new StaticAuthStateProvider(principal);
            var httpAccessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = principal } };
            var caseAuth = new CaseAuthorizationService(authProvider, httpAccessor, scopeFactory, identityOptions, env);
            return (caseAuth, httpAccessor);
        }

        // 1. Reporter A chats with the AI chatbot and submits a formal report (with explicit consent)
        var (authA, _) = BuildActor(reporterA, IdentityRoles.User, mfa: false);
        var convSvcA = new IntakeConversationService(scopeFactory, authA);
        var workflowA = new IntakeAssistantWorkflow(
            scopeFactory, authA, guardedBot, new NoOpAttachmentService(), new NoOpImageAnalyzer(), NullLogger<IntakeAssistantWorkflow>.Instance);
        var reportSvcA = new IntakeFormalReportService(scopeFactory, authA);

        var convAId = Guid.NewGuid();
        await convSvcA.CreateAsync(convAId);

        var op1 = Guid.NewGuid();
        await convSvcA.AppendReporterMessageAsync(
            convAId,
            op1,
            "مرحبا، شخص انتحل صفة موظف البنك على واتساب ورقمه 0791234567 وأخذ رمز OTP 482910 وانسحب مني 650 دينار، جمدت البطاقة ومعي سكرينات");
        await workflowA.ReplyAsync(convAId, op1);

        var op2 = Guid.NewGuid();
        await convSvcA.AppendReporterMessageAsync(convAId, op2, "بدي تجهزلي مسودة بلاغ رسمي للمراجعة");
        await workflowA.ReplyAsync(convAId, op2);

        var submittedA = await reportSvcA.SubmitAsync(convAId, null, consent: true);
        Assert.NotEqual(Guid.Empty, submittedA.CaseId);

        // Verify: Officer 1 & Officer 2 received a new-report notification, and Reporter A's conversation is AwaitingOfficer
        await using (var checkScope = provider.CreateAsyncScope())
        {
            var db = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var convA = await db.IntakeConversations.SingleAsync(x => x.Id == convAId);
            Assert.Equal(IntakeConversationStatus.AwaitingOfficer, convA.Status);

            var officerNotifications = await db.UserNotifications
                .Where(n => n.CyberCaseId == submittedA.CaseId && (n.RecipientUserId == officer1.Id || n.RecipientUserId == officer2.Id))
                .ToListAsync();
            Assert.Equal(2, officerNotifications.Count);
            Assert.All(officerNotifications, n => Assert.Contains("بانتظار الاستلام", n.Title));

            var createdCase = await db.CyberCases.SingleAsync(x => x.Id == submittedA.CaseId);
            Assert.Equal(SeverityLevel.High, createdCase.SeverityLevel);
        }

        // 2. Officer 1 clicks "استلام" (AssignToOfficerAsync)
        await using (var claimScope = provider.CreateAsyncScope())
        {
            var db = claimScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var caseSvc = new CaseService(db, new AuditService(db), new NotificationService(db));
            var claimed = await caseSvc.AssignToOfficerAsync(submittedA.CaseId, officer1.Id, officer1.Email!);
            Assert.True(claimed);

            // Second officer cannot hijack the claimed case
            Assert.False(await caseSvc.AssignToOfficerAsync(submittedA.CaseId, officer2.Id, officer2.Email!));
        }

        // Verify: Reporter A's IntakeConversation transitioned to OfficerActive (AI chatbot STOPPED for Reporter A!)
        await using (var statusScope = provider.CreateAsyncScope())
        {
            var db = statusScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var convA = await db.IntakeConversations.SingleAsync(x => x.Id == convAId);
            Assert.Equal(IntakeConversationStatus.OfficerActive, convA.Status);
        }

        // Attempting to continue talking to the AI chatbot on Reporter A's handed-off conversation MUST be blocked!
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            convSvcA.AppendReporterMessageAsync(convAId, Guid.NewGuid(), "مرحبا يا بوت رد علي"));

        // 3. MEANWHILE, Reporter B (a completely different user) chats with the AI chatbot normally — NOT affected!
        var (authB, _) = BuildActor(reporterB, IdentityRoles.User, mfa: false);
        var convSvcB = new IntakeConversationService(scopeFactory, authB);
        var workflowB = new IntakeAssistantWorkflow(
            scopeFactory, authB, guardedBot, new NoOpAttachmentService(), new NoOpImageAnalyzer(), NullLogger<IntakeAssistantWorkflow>.Instance);

        var convBId = Guid.NewGuid();
        await convSvcB.CreateAsync(convBId);
        var opB1 = Guid.NewGuid();
        await convSvcB.AppendReporterMessageAsync(convBId, opB1, "مرحبا، حسابي على إنستغرام انسرق قبل شوي");
        var replyB = await workflowB.ReplyAsync(convBId, opB1);
        Assert.False(string.IsNullOrWhiteSpace(replyB.Message.Content));
        Assert.Equal(IntakeConversationStatus.Assistant, (await convSvcB.GetAsync(convBId))!.Status);

        // 4. Assigned Officer 1 opens the Detailed Report + masked intake transcript; Unassigned Officer 2 is DENIED!
        var (authOff1, httpOff1) = BuildActor(officer1, IdentityRoles.Officer, mfa: true);
        var historySvcOff1 = new StaffIntakeHistoryService(scopeFactory, authOff1, httpOff1, env, new PiiMaskingService());
        var history = await historySvcOff1.GetForCaseAsync(submittedA.CaseId);
        Assert.NotNull(history);
        Assert.NotNull(history!.DetailedReport);

        var detailed = history.DetailedReport!;
        Assert.Equal(submittedA.CaseNumber, detailed.CaseNumber);
        Assert.Equal(IntakeConversationStatus.OfficerActive, detailed.ConversationStatus);
        Assert.Equal(SeverityLevel.High, detailed.SeverityLevel);
        Assert.Contains("واتساب", detailed.Platforms);
        Assert.Equal("650 دينار", detailed.TransferredAmount);
        Assert.True(detailed.HasSharedOtp);
        Assert.True(detailed.HasBankAccountFrozen);
        Assert.True(detailed.HasSavedEvidence);
        Assert.NotEmpty(detailed.OfficerGuidanceNotes);

        // PII masking strictly preserved in BOTH DetailedReport and Messages
        Assert.DoesNotContain("0791234567", detailed.ExecutiveSummary);
        Assert.DoesNotContain("482910", detailed.ExecutiveSummary);
        Assert.DoesNotContain("0791234567", history.Messages[0].Content);
        Assert.DoesNotContain("482910", history.Messages[0].Content);

        var (authOff2, httpOff2) = BuildActor(officer2, IdentityRoles.Officer, mfa: true);
        var historySvcOff2 = new StaffIntakeHistoryService(scopeFactory, authOff2, httpOff2, env, new PiiMaskingService());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => historySvcOff2.GetForCaseAsync(submittedA.CaseId));

        // 5. Assigned Officer 1 opens direct chat & talks with Reporter A, and Reporter A replies directly!
        await using (var chatScope = provider.CreateAsyncScope())
        {
            var db = chatScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var caseSvc = new CaseService(db, new AuditService(db), new NotificationService(db));

            var offMsg = await caseSvc.SendMessageByOfficerAsync(
                submittedA.CaseId,
                "أهلًا بك، أنا الموظف المختص واستلمت بلاغك. وصلني التقرير التفصيلي وسأتابع معك مباشرة.",
                officer1.Id,
                officer1.Email!);
            Assert.NotNull(offMsg);

            // Unassigned Officer 2 CANNOT send messages in this case
            var blockedOff2Msg = await caseSvc.SendMessageByOfficerAsync(
                submittedA.CaseId,
                "رسالة غير مصرح بها",
                officer2.Id,
                officer2.Email!);
            Assert.Null(blockedOff2Msg);

            // Reporter A sees Officer 1's message and replies directly
            var caseForA = await caseSvc.GetByIdForReporterAsync(submittedA.CaseId, reporterA.Id);
            Assert.NotNull(caseForA);
            Assert.Single(caseForA!.Messages);
            Assert.Equal(MessageSenderType.Officer, caseForA.Messages[0].SenderType);

            var repReply = await caseSvc.SendMessageByReporterAsync(
                submittedA.CaseId,
                "شكرًا لك، أنا جاهز أزودك برقم المرجع البنكي.",
                reporterA.Id,
                reporterA.Email!);
            Assert.NotNull(repReply);

            var caseForOfficer1 = await caseSvc.GetByIdForOfficerAsync(submittedA.CaseId, officer1.Id);
            Assert.NotNull(caseForOfficer1);
            Assert.Equal(2, caseForOfficer1!.Messages.Count);
            Assert.Equal(MessageSenderType.User, caseForOfficer1.Messages[1].SenderType);
            // Reporter identity remains masked for officer
            Assert.Equal(Guid.Empty, caseForOfficer1.Messages[1].SenderId);
            Assert.Equal(string.Empty, caseForOfficer1.Messages[1].SenderEmail);
        }
    }

    private static async Task<ApplicationUser> CreateAccountAsync(
        UserManager<ApplicationUser> userManager,
        string email,
        string fullName,
        string role,
        bool twoFactor)
    {
        var user = new ApplicationUser
        {
            Id = Guid.NewGuid(),
            UserName = email,
            Email = email,
            FullName = fullName,
            IsActive = true,
            TwoFactorEnabled = twoFactor
        };
        Assert.True((await userManager.CreateAsync(user, "Wathiq!Test#2027")).Succeeded);
        Assert.True((await userManager.AddToRoleAsync(user, role)).Succeeded);
        return user;
    }

    private sealed class SqliteRowVersionAccpDbContext(DbContextOptions<AccpDbContext> options)
        : AccpDbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.Entity<IntakeConversation>()
                .Property(item => item.RowVersion)
                .HasDefaultValueSql("randomblob(8)");
        }
    }

    private sealed class StubAssistant(Func<IReadOnlyList<IntakeChatMessage>, IntakeAssistantReply> handler) : ICaseIntakeAssistant
    {
        public Task<IntakeAssistantReply> ReplyAsync(
            IReadOnlyList<IntakeChatMessage> conversation,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(handler(conversation));
    }

    private sealed class StaticAuthStateProvider(ClaimsPrincipal user) : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(user));
    }

    private sealed class TestWebHostEnvironment : IWebHostEnvironment
    {
        public string ApplicationName { get; set; } = "ACCP.Web";
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
        public string WebRootPath { get; set; } = string.Empty;
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class NoOpAttachmentService : IIntakeAttachmentService
    {
        public Task<IntakeAttachmentInfo> SaveAsync(Guid conversationId, Guid messageId, string originalFileName, byte[] data, int? durationSeconds = null, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<IReadOnlyList<IntakeAttachmentInfo>> ListByConversationAsync(Guid conversationId, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<IntakeAttachmentInfo>>([]);
        public Task<IReadOnlyList<IntakeVisionImage>> ReadImagesForMessageAsync(Guid conversationId, Guid messageId, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<IntakeVisionImage>>([]);
        public Task<int> CopyConversationAttachmentsToCaseEvidenceAsync(Guid conversationId, Guid cyberCaseId, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);
    }

    private sealed class NoOpImageAnalyzer : IIntakeImageAnalyzer
    {
        public Task<string?> AnalyzeAsync(IReadOnlyList<IntakeVisionImage> images, CancellationToken cancellationToken = default) =>
            Task.FromResult<string?>(null);
    }
}
