using System.Security.Claims;
using ACCP.Application.Chat;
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
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

public sealed class StaffIntakeHistoryAuthorizationTests
{
    [Fact]
    public async Task StaffIntakeHistoryService_AllowsOnlyAssignedOfficerWith2FaAndMasksOtpAndPhone()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();

        var services = new ServiceCollection();
        services.AddDbContext<AccpDbContext>(options => options.UseSqlite(connection));
        await using var provider = services.BuildServiceProvider();

        var reporterId = Guid.NewGuid();
        var assignedOfficerId = Guid.NewGuid();
        var otherOfficerId = Guid.NewGuid();
        var officerNo2FaId = Guid.NewGuid();
        var caseId = Guid.NewGuid();
        var convId = Guid.NewGuid();
        var opId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        await using (var seedScope = provider.CreateAsyncScope())
        {
            var db = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            await db.Database.EnsureCreatedAsync();

            var userRole = new IdentityRole<Guid> { Id = Guid.NewGuid(), Name = IdentityRoles.User, NormalizedName = "USER" };
            var officerRole = new IdentityRole<Guid> { Id = Guid.NewGuid(), Name = IdentityRoles.Officer, NormalizedName = "OFFICER" };
            db.Roles.AddRange(userRole, officerRole);

            db.Users.AddRange(
                new ApplicationUser { Id = reporterId, UserName = "rep@test.local", NormalizedUserName = "REP@TEST.LOCAL", Email = "rep@test.local", NormalizedEmail = "REP@TEST.LOCAL", FullName = "مبلّغ اصطناعي", IsActive = true, SecurityStamp = "stamp-rep" },
                new ApplicationUser { Id = assignedOfficerId, UserName = "off1@test.local", NormalizedUserName = "OFF1@TEST.LOCAL", Email = "off1@test.local", NormalizedEmail = "OFF1@TEST.LOCAL", FullName = "ضابط مخوّل", IsActive = true, TwoFactorEnabled = true, SecurityStamp = "stamp-off1" },
                new ApplicationUser { Id = otherOfficerId, UserName = "off2@test.local", NormalizedUserName = "OFF2@TEST.LOCAL", Email = "off2@test.local", NormalizedEmail = "OFF2@TEST.LOCAL", FullName = "ضابط آخر", IsActive = true, TwoFactorEnabled = true, SecurityStamp = "stamp-off2" },
                new ApplicationUser { Id = officerNo2FaId, UserName = "off3@test.local", NormalizedUserName = "OFF3@TEST.LOCAL", Email = "off3@test.local", NormalizedEmail = "OFF3@TEST.LOCAL", FullName = "ضابط بدون مصادقة", IsActive = true, TwoFactorEnabled = false, SecurityStamp = "stamp-off3" });

            db.UserRoles.AddRange(
                new IdentityUserRole<Guid> { UserId = reporterId, RoleId = userRole.Id },
                new IdentityUserRole<Guid> { UserId = assignedOfficerId, RoleId = officerRole.Id },
                new IdentityUserRole<Guid> { UserId = otherOfficerId, RoleId = officerRole.Id },
                new IdentityUserRole<Guid> { UserId = officerNo2FaId, RoleId = officerRole.Id });

            db.CyberCases.Add(new CyberCase
            {
                Id = caseId,
                CaseNumber = "ACCP-AUTH-TEST-001",
                ReporterId = reporterId,
                AssignedOfficerId = assignedOfficerId,
                Title = "احتيال مالي وانتحال صفة بنك واستغلال رمز OTP",
                Description = "مسودة بلاغ احتيال OTP",
                IncidentType = "احتيال مالي وانتحال صفة بنك واستغلال رمز OTP",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                IsReporterIdentityDisclosed = false,
                CreatedAtUtc = now
            });
            await db.SaveChangesAsync();

            await db.Database.ExecuteSqlRawAsync(
                """
                INSERT INTO IntakeConversations
                    (Id, ReporterId, Title, Status, CyberCaseId, FormalReportConsentAtUtc, CreatedAtUtc, UpdatedAtUtc, RowVersion)
                VALUES
                    ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8})
                """,
                convId, reporterId, "احتيال OTP", (int)IntakeConversationStatus.OfficerActive,
                caseId, now, now, now, new byte[] { 1, 0, 0, 0, 0, 0, 0, 1 });

            db.IntakeConversationMessages.AddRange(
                new IntakeConversationMessage
                {
                    Id = Guid.NewGuid(),
                    ConversationId = convId,
                    SequenceNumber = 1,
                    Role = IntakeMessageRole.Reporter,
                    AuthorUserId = reporterId,
                    OperationId = opId,
                    Content = "انتحل صفة البنك على واتساب ورقمه 0791234567 وشاركت رمز OTP 482910 وحوّل 1500 دينار، اعمل البلاغ",
                    CreatedAtUtc = now
                },
                new IntakeConversationMessage
                {
                    Id = Guid.NewGuid(),
                    ConversationId = convId,
                    SequenceNumber = 2,
                    Role = IntakeMessageRole.Assistant,
                    AuthorUserId = null,
                    OperationId = opId,
                    Content = "جهزتلك مسودة أولية تحت المحادثة للمراجعة قبل أي إرسال.",
                    CreatedAtUtc = now.AddSeconds(1)
                });
            await db.SaveChangesAsync();
        }

        StaffIntakeHistoryService CreateServiceFor(Guid userId, string role, string stamp, bool hasMfaClaim)
        {
            var identityOptions = new IdentityOptions();
            var claims = new List<Claim>
            {
                new(identityOptions.ClaimsIdentity.UserIdClaimType, userId.ToString("D")),
                new(identityOptions.ClaimsIdentity.SecurityStampClaimType, stamp),
                new(ClaimTypes.Role, role)
            };
            if (hasMfaClaim)
                claims.Add(new Claim("amr", "mfa"));

            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, IdentityConstants.ApplicationScheme));
            var authProvider = new StaticAuthStateProvider(principal);
            var httpAccessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = principal } };
            var scopeFactory = provider.GetRequiredService<IServiceScopeFactory>();
            var env = new TestWebHostEnvironment();
            var caseAuth = new CaseAuthorizationService(authProvider, httpAccessor, scopeFactory, Options.Create(identityOptions), env);
            return new StaffIntakeHistoryService(scopeFactory, caseAuth, httpAccessor, env, new PiiMaskingService());
        }

        // 1. Assigned active officer with 2FA -> ALLOWED, and raw phone & OTP digits are MASKED!
        var assignedService = CreateServiceFor(assignedOfficerId, IdentityRoles.Officer, "stamp-off1", hasMfaClaim: true);
        var history = await assignedService.GetForCaseAsync(caseId);
        Assert.NotNull(history);
        Assert.Equal(2, history!.Messages.Count);
        Assert.DoesNotContain("482910", history.Messages[0].Content);
        Assert.DoesNotContain("0791234567", history.Messages[0].Content);
        Assert.Contains("[REDACTED_SECRET]", history.Messages[0].Content);
        Assert.Contains("[REDACTED_PHONE]", history.Messages[0].Content);

        // 2. Unassigned officer -> DENIED
        var otherService = CreateServiceFor(otherOfficerId, IdentityRoles.Officer, "stamp-off2", hasMfaClaim: true);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => otherService.GetForCaseAsync(caseId));

        // 3. Reporter trying to open staff intake history -> DENIED
        var reporterService = CreateServiceFor(reporterId, IdentityRoles.User, "stamp-rep", hasMfaClaim: false);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => reporterService.GetForCaseAsync(caseId));

        // 4. Officer without 2FA -> DENIED
        var no2FaService = CreateServiceFor(officerNo2FaId, IdentityRoles.Officer, "stamp-off3", hasMfaClaim: false);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => no2FaService.GetForCaseAsync(caseId));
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
}
