using System.Security.Claims;
using System.Security.Cryptography;
using ACCP.Application.Auditing;
using ACCP.Application.Notifications;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using ACCP.Web.Components.Pages;
using ACCP.Web.Security;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

public sealed class ReporterIdentityPrivacyTests
{
    [Fact]
    public void CaseAccessPolicy_DeniesReadReporterIdentity_ToAllStaffRoles_EvenWhenHistoricallyDisclosed()
    {
        var reporterId = Guid.NewGuid();
        var officerId = Guid.NewGuid();
        var collaboratorId = Guid.NewGuid();
        var supervisorId = Guid.NewGuid();
        var adminId = Guid.NewGuid();
        var caseId = Guid.NewGuid();

        var cyberCase = new CyberCase
        {
            Id = caseId,
            ReporterId = reporterId,
            Path = CasePath.FormalReport,
            Status = CaseStatus.InProgress,
            AssignedOfficerId = officerId,
            IsReporterIdentityDisclosed = true,
            DisclosedReporterName = "سارة المحمد",
            DisclosedReporterEmail = "sara.victim@example.test",
            ReporterIdentityDisclosedAtUtc = DateTime.UtcNow,
            Collaborators =
            [
                new CaseCollaborator
                {
                    CyberCaseId = caseId,
                    OfficerId = collaboratorId,
                    IsActive = true
                }
            ]
        };

        var reporter = new CaseAccessActor(reporterId, true, true, [IdentityRoles.User]);
        var officer = new CaseAccessActor(officerId, true, true, [IdentityRoles.Officer]);
        var collaborator = new CaseAccessActor(collaboratorId, true, true, [IdentityRoles.Officer]);
        var supervisor = new CaseAccessActor(supervisorId, true, true, ["SUPERVISOR"]);
        var admin = new CaseAccessActor(adminId, true, true, [IdentityRoles.Admin]);
        var dualAdminOfficer = new CaseAccessActor(officerId, true, true, [IdentityRoles.Admin, IdentityRoles.Officer]);

        Assert.True(CaseAccessPolicy.IsAllowed(reporter, cyberCase, CasePermission.ReadReporterIdentity));
        Assert.False(CaseAccessPolicy.IsAllowed(officer, cyberCase, CasePermission.ReadReporterIdentity));
        Assert.False(CaseAccessPolicy.IsAllowed(collaborator, cyberCase, CasePermission.ReadReporterIdentity));
        Assert.False(CaseAccessPolicy.IsAllowed(supervisor, cyberCase, CasePermission.ReadReporterIdentity, isWithinSupervisorScope: true));
        Assert.False(CaseAccessPolicy.IsAllowed(admin, cyberCase, CasePermission.ReadReporterIdentity));
        Assert.False(CaseAccessPolicy.IsAllowed(dualAdminOfficer, cyberCase, CasePermission.ReadReporterIdentity));
    }

    [Fact]
    public async Task StaffCaseReads_NeverExposeHistoricalReporterIdentity_AndDisclosureIsDisabled()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();
        var seededCase = await env.SeedHistoricallyDisclosedCaseAsync(users);

        // 1. Direct disclosure via AuthorizedCaseService and CaseService is permanently disabled.
        var reporterCaseService = env.CreateAuthorizedCaseService(users.ReporterId, users.ReporterStamp, [IdentityRoles.User]);
        Assert.False(await reporterCaseService.DiscloseReporterIdentityAsync(seededCase.Id, users.ReporterId));

        await using (var coreScope = env.Services.CreateAsyncScope())
        {
            var coreDb = coreScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var coreService = new CaseService(
                coreDb,
                coreScope.ServiceProvider.GetRequiredService<AuditService>(),
                coreScope.ServiceProvider.GetRequiredService<INotificationService>());

            Assert.False(await coreService.DiscloseReporterIdentityAsync(seededCase.Id, users.ReporterId));

            // Core CaseService staff reads also scrub reporter identity fields.
            var coreOfficerCase = await coreService.GetByIdForOfficerAsync(seededCase.Id, users.OfficerId);
            AssertStaffCaseRedacted(coreOfficerCase, users.ReporterEmail, users.ReporterName);

            var coreAdminCase = await coreService.GetByIdForAdminAsync(seededCase.Id);
            AssertStaffCaseRedacted(coreAdminCase, users.ReporterEmail, users.ReporterName);

            var coreQueue = await coreService.GetAllForOfficerAsync();
            Assert.All(coreQueue, item =>
            {
                Assert.Null(item.ReporterId);
                Assert.False(item.IsReporterIdentityDisclosed);
                Assert.Null(item.DisclosedReporterName);
                Assert.Null(item.DisclosedReporterEmail);
                Assert.Null(item.ReporterIdentityDisclosedAtUtc);
            });
        }

        // 2. AuthorizedCaseService officer and dual ADMIN+OFFICER reads scrub all historical identity fields.
        var officerCaseService = env.CreateAuthorizedCaseService(users.OfficerId, users.OfficerStamp, [IdentityRoles.Officer]);
        var officerDetails = await officerCaseService.GetByIdForOfficerAsync(seededCase.Id, users.OfficerId);
        AssertStaffCaseRedacted(officerDetails, users.ReporterEmail, users.ReporterName);

        var officerQueue = await officerCaseService.GetAllForOfficerAsync();
        var queued = Assert.Single(officerQueue);
        Assert.Null(queued.ReporterId);
        Assert.False(queued.IsReporterIdentityDisclosed);
        Assert.Null(queued.DisclosedReporterName);
        Assert.Null(queued.DisclosedReporterEmail);

        var adminOfficerService = env.CreateAuthorizedCaseService(
            users.DualAdminOfficerId, users.DualAdminOfficerStamp, [IdentityRoles.Admin, IdentityRoles.Officer]);
        var adminDetails = await adminOfficerService.GetByIdForAdminAsync(seededCase.Id);
        AssertStaffCaseRedacted(adminDetails, users.ReporterEmail, users.ReporterName);

        // 3. Reporter's own access and ownership remain intact.
        var reporterDetails = await reporterCaseService.GetByIdForReporterAsync(seededCase.Id, users.ReporterId);
        Assert.NotNull(reporterDetails);
        Assert.Equal(users.ReporterId, reporterDetails!.ReporterId);
        var reporterCases = await reporterCaseService.GetAllForReporterAsync(users.ReporterId);
        Assert.Single(reporterCases);
    }

    [Fact]
    public async Task NewReporterMessage_StoresGenericSenderLabel_AndNoReporterEmailInAudit()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();
        var seededCase = await env.SeedHistoricallyDisclosedCaseAsync(users);

        var reporterCaseService = env.CreateAuthorizedCaseService(users.ReporterId, users.ReporterStamp, [IdentityRoles.User]);
        var message = await reporterCaseService.SendMessageByReporterAsync(
            seededCase.Id,
            "رسالة متابعة من المشتكي",
            users.ReporterId,
            users.ReporterEmail);

        Assert.NotNull(message);

        await using var checkScope = env.Services.CreateAsyncScope();
        var db = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();

        var persistedMessage = await db.CaseMessages.AsNoTracking().SingleAsync(m => m.Id == message!.Id);
        Assert.Equal("المشتكي", persistedMessage.SenderEmail);
        Assert.DoesNotContain(users.ReporterEmail, persistedMessage.SenderEmail, StringComparison.OrdinalIgnoreCase);

        var messageAudit = await db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == AuditAction.CaseMessageSent && a.EntityId == message.Id);
        Assert.Null(messageAudit.ActorEmail);

        var report = await new AuditIntegrityService(db, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task AuthorizedAuditService_RedactsHistoricalReporterIdentity_BlocksSearchOracle_AndKeepsChainIntact()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();
        var seededCase = await env.SeedHistoricallyDisclosedCaseAsync(users);

        // Seed historical DB audit entries that previously stored reporter email & user ID directly
        // (simulating pre-existing production rows without modifying or deleting them).
        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var db = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var audit = seedScope.ServiceProvider.GetRequiredService<AuditService>();

            var now = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow.AddMinutes(-10));
            var historicalReporterLogin = new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.UserLoggedIn,
                ActorUserId = users.ReporterId,
                ActorEmail = users.ReporterEmail,
                ActorRole = IdentityRoles.User,
                EntityType = nameof(ApplicationUser),
                EntityId = users.ReporterId,
                Description = "تسجيل دخول قديم للمشتكي",
                IsSuccessful = true,
                CreatedAtUtc = now
            };
            var seal1 = AuditHashChain.ComputeSealHex(historicalReporterLogin, null, AuditHashChain.GenesisHash, env.KeyProvider);
            historicalReporterLogin.CorrelationId = AuditHashChain.FormatSealedCorrelationId(seal1, null);

            var historicalDisclosure = new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = users.ReporterId,
                ActorEmail = users.ReporterEmail,
                ActorRole = IdentityRoles.User,
                CyberCaseId = seededCase.Id,
                EntityType = nameof(CyberCase),
                EntityId = seededCase.Id,
                Description = $"سجل قديم مرتبط بـ {users.ReporterEmail}",
                IsSuccessful = true,
                CreatedAtUtc = now.AddSeconds(1)
            };
            var seal2 = AuditHashChain.ComputeSealHex(historicalDisclosure, null, seal1, env.KeyProvider);
            historicalDisclosure.CorrelationId = AuditHashChain.FormatSealedCorrelationId(seal2, null);

            db.AuditLogs.AddRange(historicalReporterLogin, historicalDisclosure);
            await db.SaveChangesAsync();

            // Write a normal staff audit entry chained after the historical entries.
            await audit.WriteAsync(new AuditLogRequest
            {
                Action = AuditAction.CaseStatusChanged,
                ActorUserId = users.OfficerId,
                ActorEmail = users.OfficerEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = seededCase.Id,
                EntityType = nameof(CyberCase),
                EntityId = seededCase.Id,
                Description = "تحديث حالة البلاغ من الموظف.",
                IsSuccessful = true
            });
        }

        var adminAuditService = env.CreateAuthorizedAuditService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);

        // 1. GetLatestAsync & GetForCaseAsync redact reporter identity while preserving staff emails.
        var latest = await adminAuditService.GetLatestAsync(50);
        Assert.Equal(3, latest.Count);
        foreach (var entry in latest.Where(e => e.ActorRole == IdentityRoles.User))
        {
            Assert.Null(entry.ActorEmail);
            Assert.Null(entry.ActorUserId);
            Assert.Null(entry.EntityId);
            Assert.Null(entry.CyberCaseId);
            Assert.Null(entry.IpAddress);
            Assert.Null(entry.UserAgent);
            Assert.DoesNotContain(users.ReporterEmail, entry.Description, StringComparison.OrdinalIgnoreCase);
        }

        var officerEntry = Assert.Single(latest, e => e.ActorRole == IdentityRoles.Officer);
        Assert.Equal(users.OfficerEmail, officerEntry.ActorEmail);

        var forCase = await adminAuditService.GetForCaseAsync(seededCase.Id, 50);
        var caseReporterEntry = Assert.Single(forCase, e => e.Action == AuditAction.ReporterIdentityDisclosed);
        Assert.Null(caseReporterEntry.ActorEmail);
        Assert.Null(caseReporterEntry.ActorUserId);
        Assert.Null(caseReporterEntry.CyberCaseId);
        Assert.Null(caseReporterEntry.EntityId);
        Assert.DoesNotContain(users.ReporterEmail, caseReporterEntry.Description, StringComparison.OrdinalIgnoreCase);

        // 2. SearchAsync must NOT allow searching by reporter email or reporter user ID (no search oracle).
        var searchByEmail = await adminAuditService.SearchAsync(searchTerm: users.ReporterEmail);
        Assert.Empty(searchByEmail);

        var searchByReporterId = await adminAuditService.SearchAsync(searchTerm: users.ReporterId.ToString());
        Assert.Empty(searchByReporterId);

        // Staff email search still works for accountability.
        var searchByOfficerEmail = await adminAuditService.SearchAsync(searchTerm: users.OfficerEmail);
        Assert.Single(searchByOfficerEmail);

        // 3. Raw historical DB rows remain untouched and HMAC chain remains 100% intact!
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
        Assert.Equal(3, report.VerifiedSealedCount);
    }

    [Fact]
    public async Task FutureAuditWrites_NeverStoreReporterEmail_InAuditServiceOrPasswordReset()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();

        await using (var scope = env.Services.CreateAsyncScope())
        {
            var audit = scope.ServiceProvider.GetRequiredService<AuditService>();
            var written = await audit.WriteAsync(new AuditLogRequest
            {
                Action = AuditAction.UserLoggedIn,
                ActorUserId = users.ReporterId,
                ActorEmail = users.ReporterEmail,
                ActorRole = IdentityRoles.User,
                EntityType = nameof(ApplicationUser),
                EntityId = users.ReporterId,
                Description = "تسجيل دخول مشتكي جديد.",
                IsSuccessful = true,
                IpAddress = "198.51.100.42",
                UserAgent = "Mozilla/5.0 ReporterBrowser"
            });
            Assert.Null(written.ActorEmail);
            Assert.Null(written.IpAddress);
            Assert.Null(written.UserAgent);
        }

        // Verify ReporterPasswordResetService also stores null ActorEmail, IpAddress, and UserAgent for reporter reset.
        var spySender = new SpyEmailSender();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AccountRecovery:PublicBaseUrl"] = "https://wathiq.example.test"
            })
            .Build();
        var httpContext = new DefaultHttpContext();
        httpContext.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("198.51.100.43");
        httpContext.Request.Headers.UserAgent = "ReporterResetBrowser";
        var resetService = new ReporterPasswordResetService(
            env.Services.GetRequiredService<IServiceScopeFactory>(),
            spySender,
            env.Services.GetRequiredService<IDataProtectionProvider>(),
            config,
            new TestHostEnvironment(),
            new HttpContextAccessor { HttpContext = httpContext });

        await resetService.RequestResetAsync(users.ReporterEmail);
        var link = Assert.Single(spySender.Deliveries).ResetLink;
        var token = Uri.UnescapeDataString(link.Query.Split("token=", 2)[1]);
        var resetResult = await resetService.ResetPasswordAsync(token, "Privacy#Reset!2026");
        Assert.True(resetResult.Succeeded);

        await using var checkScope = env.Services.CreateAsyncScope();
        var db = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var reporterLogs = await db.AuditLogs.AsNoTracking()
            .Where(a => a.ActorRole == IdentityRoles.User)
            .ToListAsync();
        Assert.Equal(2, reporterLogs.Count);
        Assert.All(reporterLogs, log =>
        {
            Assert.Null(log.ActorEmail);
            Assert.Null(log.IpAddress);
            Assert.Null(log.UserAgent);
        });

        var report = await new AuditIntegrityService(db, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task AuthorizedAuditService_RedactsHistoricalReporterIp_AndDualRoleReporterCaseEvents_WhilePreservingStaffAccountability()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();

        // Create a dual-role account that holds BOTH USER and OFFICER (and another holding USER + ADMIN).
        Guid dualOfficerId;
        const string dualOfficerEmail = "dual.reporter.officer@example.test";
        Guid dualOwnedCaseId;
        Guid dualOwnedEvidenceId;
        Guid dualOwnedAttachmentId;
        Guid otherCaseId;

        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var userManager = seedScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var db = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();

            var dualAccount = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "موظف مزدوج الدور",
                UserName = dualOfficerEmail,
                Email = dualOfficerEmail,
                IsActive = true,
                TwoFactorEnabled = true
            };
            Assert.True((await userManager.CreateAsync(dualAccount, "DualRole!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualAccount, IdentityRoles.User)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualAccount, IdentityRoles.Officer)).Succeeded);
            dualOfficerId = dualAccount.Id;

            // Case 1: Reported by the dual-role account itself.
            dualOwnedCaseId = Guid.NewGuid();
            dualOwnedEvidenceId = Guid.NewGuid();
            var dualOwnedCase = new CyberCase
            {
                Id = dualOwnedCaseId,
                CaseNumber = "ACCP-DUAL-OWNED-001",
                Title = "بلاغ شخصي",
                Description = "تفاصيل البلاغ",
                IncidentType = "Fraud",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = dualOfficerId,
                AssignedOfficerId = users.OfficerId,
                AssignedOfficerEmail = users.OfficerEmail,
                EvidenceItems =
                [
                    new Evidence
                    {
                        Id = dualOwnedEvidenceId,
                        CyberCaseId = dualOwnedCaseId,
                        OriginalFileName = "proof.png",
                        StorageKey = "enc/proof.bin",
                        ContentType = "image/png",
                        Sha256Hash = new string('B', 64),
                        FileSizeBytes = 256,
                        Type = EvidenceType.Image,
                        IsRestricted = false
                    }
                ]
            };

            // Intake conversation + message + attachment owned by the dual-role account (without CyberCaseId on audit row).
            var convId = Guid.NewGuid();
            var msgId = Guid.NewGuid();
            dualOwnedAttachmentId = Guid.NewGuid();
            var conv = new IntakeConversation
            {
                Id = convId,
                ReporterId = dualOfficerId,
                Title = "محادثة استقبال",
                Status = IntakeConversationStatus.OfficerActive,
                CyberCaseId = dualOwnedCaseId,
                RowVersion = [1]
            };
            var msg = new IntakeConversationMessage
            {
                Id = msgId,
                ConversationId = convId,
                Role = IntakeMessageRole.Reporter,
                AuthorUserId = dualOfficerId,
                Content = "مرفق",
                SequenceNumber = 1,
                OperationId = Guid.NewGuid()
            };
            var att = new IntakeMessageAttachment
            {
                Id = dualOwnedAttachmentId,
                ConversationId = convId,
                MessageId = msgId,
                ReporterId = dualOfficerId,
                Kind = IntakeAttachmentKind.Image,
                OriginalFileName = "intake.png",
                ContentType = "image/png",
                Sha256Hash = new string('C', 64),
                FileSizeBytes = 128,
                Data = [1, 2, 3, 4]
            };

            // Case 2: Reported by a different reporter, handled by the dual-role account acting as OFFICER.
            otherCaseId = Guid.NewGuid();
            var otherCase = new CyberCase
            {
                Id = otherCaseId,
                CaseNumber = "ACCP-OTHER-CASE-002",
                Title = "بلاغ مستخدم آخر",
                Description = "تفاصيل",
                IncidentType = "Threat",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = users.ReporterId,
                AssignedOfficerId = dualOfficerId,
                AssignedOfficerEmail = dualOfficerEmail
            };

            db.CyberCases.AddRange(dualOwnedCase, otherCase);
            db.IntakeConversations.Add(conv);
            db.IntakeConversationMessages.Add(msg);
            db.IntakeMessageAttachments.Add(att);
            await db.SaveChangesAsync();

            var prevHash = AuditHashChain.GenesisHash;
            var baseTime = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow.AddMinutes(-20));

            AuditLog Seal(AuditLog log)
            {
                var sealHex = AuditHashChain.ComputeSealHex(log, null, prevHash, env.KeyProvider);
                log.CorrelationId = AuditHashChain.FormatSealedCorrelationId(sealHex, null);
                prevHash = sealHex;
                return log;
            }

            // 1) Historical pure-reporter login with raw IP & UserAgent stored in DB.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.UserLoggedIn,
                ActorUserId = users.ReporterId,
                ActorEmail = users.ReporterEmail,
                ActorRole = IdentityRoles.User,
                EntityType = nameof(ApplicationUser),
                EntityId = users.ReporterId,
                Description = "تسجيل دخول تاريخي للمشتكي.",
                IsSuccessful = true,
                IpAddress = "203.0.113.10",
                UserAgent = "HistoricalReporterUA",
                CreatedAtUtc = baseTime
            }));

            // 2) Historical dual-role event on their OWN case logged with OFFICER role, email, and IP!
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.EvidenceViewed,
                ActorUserId = dualOfficerId,
                ActorEmail = dualOfficerEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = dualOwnedCaseId,
                EntityType = nameof(Evidence),
                EntityId = dualOwnedEvidenceId,
                Description = "عرض دليل على بلاغه الشخصي.",
                IsSuccessful = true,
                IpAddress = "203.0.113.77",
                UserAgent = "DualReporterUA",
                CreatedAtUtc = baseTime.AddSeconds(10)
            }));

            // 3) Historical dual-role intake attachment download WITHOUT CyberCaseId (linked via EntityId).
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.EvidenceViewed,
                ActorUserId = dualOfficerId,
                ActorEmail = dualOfficerEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = null,
                EntityType = nameof(IntakeMessageAttachment),
                EntityId = dualOwnedAttachmentId,
                Description = "تنزيل مرفق استقبال خاص به.",
                IsSuccessful = true,
                IpAddress = "203.0.113.78",
                UserAgent = "DualReporterUA",
                CreatedAtUtc = baseTime.AddSeconds(20)
            }));

            // 4) Legitimate staff action by the SAME dual-role account on ANOTHER user's case (must keep accountability).
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.CaseStatusChanged,
                ActorUserId = dualOfficerId,
                ActorEmail = dualOfficerEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = otherCaseId,
                EntityType = nameof(CyberCase),
                EntityId = otherCaseId,
                Description = "تحديث حالة قضية أخرى بواسطة الموظف.",
                IsSuccessful = true,
                IpAddress = "198.51.100.88",
                UserAgent = "StaffOfficeBrowser",
                CreatedAtUtc = baseTime.AddSeconds(30)
            }));

            await db.SaveChangesAsync();
        }

        var adminAudit = env.CreateAuthorizedAuditService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);

        var latest = await adminAudit.GetLatestAsync(50);
        Assert.Equal(4, latest.Count);

        // 1) Pure reporter historical login: email, ID, IP, UserAgent all redacted.
        var reporterLogin = Assert.Single(latest, l => l.Action == AuditAction.UserLoggedIn);
        Assert.Null(reporterLogin.ActorEmail);
        Assert.Null(reporterLogin.ActorUserId);
        Assert.Null(reporterLogin.EntityId);
        Assert.Null(reporterLogin.IpAddress);
        Assert.Null(reporterLogin.UserAgent);
        Assert.Equal(IdentityRoles.User, reporterLogin.ActorRole);

        // 2) Dual-role account acting on OWN case: redacted to anonymous USER with null email/ID/IP/UA/CyberCaseId/EntityId!
        var dualOwnedCaseLog = Assert.Single(latest, l => l.EntityType == nameof(Evidence));
        Assert.Null(dualOwnedCaseLog.ActorEmail);
        Assert.Null(dualOwnedCaseLog.ActorUserId);
        Assert.Null(dualOwnedCaseLog.CyberCaseId);
        Assert.Null(dualOwnedCaseLog.EntityId);
        Assert.Null(dualOwnedCaseLog.IpAddress);
        Assert.Null(dualOwnedCaseLog.UserAgent);
        Assert.Equal(IdentityRoles.User, dualOwnedCaseLog.ActorRole);

        // 3) Dual-role account downloading OWN intake attachment (no CyberCaseId): also redacted!
        var dualAttachmentLog = Assert.Single(latest, l => l.EntityType == nameof(IntakeMessageAttachment));
        Assert.Null(dualAttachmentLog.ActorEmail);
        Assert.Null(dualAttachmentLog.ActorUserId);
        Assert.Null(dualAttachmentLog.CyberCaseId);
        Assert.Null(dualAttachmentLog.EntityId);
        Assert.Null(dualAttachmentLog.IpAddress);
        Assert.Null(dualAttachmentLog.UserAgent);
        Assert.Equal(IdentityRoles.User, dualAttachmentLog.ActorRole);

        // 4) Dual-role account acting as OFFICER on OTHER user's case: accountability preserved!
        var staffWorkLog = Assert.Single(latest, l => l.CyberCaseId == otherCaseId);
        Assert.Equal(dualOfficerEmail, staffWorkLog.ActorEmail);
        Assert.Equal(dualOfficerId, staffWorkLog.ActorUserId);
        Assert.Equal(IdentityRoles.Officer, staffWorkLog.ActorRole);
        Assert.Equal("198.51.100.88", staffWorkLog.IpAddress);

        // 5) Searching by dual-role email, UserId, or owned case must NEVER correlate to the dual-role user's own report!
        var byDualEmail = await adminAudit.SearchAsync(searchTerm: dualOfficerEmail);
        var singleEmailHit = Assert.Single(byDualEmail);
        Assert.Equal(otherCaseId, singleEmailHit.CyberCaseId);

        var byDualId = await adminAudit.SearchAsync(searchTerm: dualOfficerId.ToString());
        var singleIdHit = Assert.Single(byDualId);
        Assert.Equal(otherCaseId, singleIdHit.CyberCaseId);

        Assert.Empty(await adminAudit.SearchAsync(searchTerm: dualOwnedCaseId.ToString()));
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: "ACCP-DUAL-OWNED-001"));

        // 6) Historical DB rows remain untouched and HMAC chain stays 100% intact.
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
        Assert.Equal(4, report.VerifiedSealedCount);
    }

    [Fact]
    public async Task DualRoleUserAndStaff_Auth2FALogoutAndOwnCaseAudit_AndRenderedAuditLogsUi_NeverLeakIdentityOrCaseLinks()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();

        Guid dualUserId;
        const string dualEmail = "dual.admin.reporter@example.test";
        Guid dualOwnedCaseId;
        Guid dualOwnedEvidenceId;
        Guid otherCaseId;

        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var userManager = seedScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var db = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();

            var dualAccount = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "حساب مزدوج الأدوار",
                UserName = dualEmail,
                Email = dualEmail,
                IsActive = true,
                TwoFactorEnabled = true
            };
            Assert.True((await userManager.CreateAsync(dualAccount, "DualAdmin!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualAccount, IdentityRoles.User)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualAccount, IdentityRoles.Officer)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualAccount, IdentityRoles.Admin)).Succeeded);
            dualUserId = dualAccount.Id;

            dualOwnedCaseId = Guid.NewGuid();
            dualOwnedEvidenceId = Guid.NewGuid();
            var dualOwnedCase = new CyberCase
            {
                Id = dualOwnedCaseId,
                CaseNumber = "ACCP-DUAL-PRIV-777",
                Title = "بلاغ سري",
                Description = "وصف",
                IncidentType = "Fraud",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = dualUserId,
                AssignedOfficerId = users.OfficerId,
                AssignedOfficerEmail = users.OfficerEmail,
                EvidenceItems =
                [
                    new Evidence
                    {
                        Id = dualOwnedEvidenceId,
                        CyberCaseId = dualOwnedCaseId,
                        OriginalFileName = "secret.png",
                        StorageKey = "enc/secret.bin",
                        ContentType = "image/png",
                        Sha256Hash = new string('D', 64),
                        FileSizeBytes = 200,
                        Type = EvidenceType.Image,
                        IsRestricted = false
                    }
                ]
            };

            otherCaseId = Guid.NewGuid();
            var otherCase = new CyberCase
            {
                Id = otherCaseId,
                CaseNumber = "ACCP-STAFF-WORK-888",
                Title = "قضية مستخدم آخر",
                Description = "وصف",
                IncidentType = "Threat",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = users.ReporterId,
                AssignedOfficerId = dualUserId,
                AssignedOfficerEmail = dualEmail
            };

            db.CyberCases.AddRange(dualOwnedCase, otherCase);
            await db.SaveChangesAsync();

            var prevHash = AuditHashChain.GenesisHash;
            var baseTime = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow.AddMinutes(-30));

            AuditLog Seal(AuditLog log)
            {
                var sealHex = AuditHashChain.ComputeSealHex(log, null, prevHash, env.KeyProvider);
                log.CorrelationId = AuditHashChain.FormatSealedCorrelationId(sealHex, null);
                prevHash = sealHex;
                return log;
            }

            // 1) Dual-role login success (historically logged with ADMIN role, email, IP, UA)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.UserLoggedIn,
                ActorUserId = dualUserId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualUserId,
                Description = "تم تسجيل الدخول بنجاح.",
                IsSuccessful = true,
                IpAddress = "203.0.113.11",
                UserAgent = "DualUA-LoginOk",
                CreatedAtUtc = baseTime
            }));

            // 2) Dual-role login failure (historically logged with OFFICER role, email, IP, UA)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.UserLoginFailed,
                ActorUserId = dualUserId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Officer,
                EntityType = nameof(ApplicationUser),
                EntityId = dualUserId,
                Description = "فشلت محاولة تسجيل الدخول.",
                IsSuccessful = false,
                FailureReason = "كلمة المرور غير صحيحة.",
                IpAddress = "203.0.113.12",
                UserAgent = "DualUA-LoginFail",
                CreatedAtUtc = baseTime.AddSeconds(5)
            }));

            // 3) Dual-role 2FA enablement (historically logged with ADMIN role, email, IP, UA)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.TwoFactorEnabled,
                ActorUserId = dualUserId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualUserId,
                Description = "تم تفعيل المصادقة الثنائية.",
                IsSuccessful = true,
                IpAddress = "203.0.113.13",
                UserAgent = "DualUA-2FAEnable",
                CreatedAtUtc = baseTime.AddSeconds(10)
            }));

            // 4) Dual-role 2FA disablement (target EntityId = dualUserId)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.TwoFactorDisabled,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualUserId,
                Description = "إعادة تهيئة المصادقة الثنائية.",
                IsSuccessful = true,
                IpAddress = "203.0.113.14",
                UserAgent = "DualUA-2FADisable",
                CreatedAtUtc = baseTime.AddSeconds(15)
            }));

            // 5) Dual-role logout (historically logged with ADMIN role, email, IP, UA)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.UserLoggedOut,
                ActorUserId = dualUserId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualUserId,
                Description = "تم تسجيل الخروج بنجاح.",
                IsSuccessful = true,
                IpAddress = "203.0.113.15",
                UserAgent = "DualUA-Logout",
                CreatedAtUtc = baseTime.AddSeconds(20)
            }));

            // 6) Dual-role action on their OWN case (must scrub CyberCaseId, EntityId, email, ID, IP, UA)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.EvidenceViewed,
                ActorUserId = dualUserId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = dualOwnedCaseId,
                EntityType = nameof(Evidence),
                EntityId = dualOwnedEvidenceId,
                Description = "عرض دليل على بلاغ يملكه.",
                IsSuccessful = true,
                IpAddress = "203.0.113.16",
                UserAgent = "DualUA-OwnCase",
                CreatedAtUtc = baseTime.AddSeconds(25)
            }));

            // 7) Normal staff action by the SAME dual-role user on ANOTHER reporter's case (must remain accountable!)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.CaseStatusChanged,
                ActorUserId = dualUserId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = otherCaseId,
                EntityType = nameof(CyberCase),
                EntityId = otherCaseId,
                Description = "تحديث حالة قضية أخرى.",
                IsSuccessful = true,
                IpAddress = "198.51.100.90",
                UserAgent = "StaffBrowser",
                CreatedAtUtc = baseTime.AddSeconds(30)
            }));

            // 8) Normal pure-staff login (OFFICER without USER role — must remain accountable!)
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.UserLoggedIn,
                ActorUserId = users.OfficerId,
                ActorEmail = users.OfficerEmail,
                ActorRole = IdentityRoles.Officer,
                EntityType = nameof(ApplicationUser),
                EntityId = users.OfficerId,
                Description = "تسجيل دخول موظف صرف.",
                IsSuccessful = true,
                IpAddress = "198.51.100.91",
                UserAgent = "PureOfficerBrowser",
                CreatedAtUtc = baseTime.AddSeconds(35)
            }));

            await db.SaveChangesAsync();
        }

        var adminAudit = env.CreateAuthorizedAuditService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);
        var latest = await adminAudit.GetLatestAsync(50);
        Assert.Equal(8, latest.Count);

        // Verify all 6 dual-role auth/2FA/logout/own-case DTOs are fully redacted with zero case/entity links!
        var redactedEntries = latest.Where(l => l.ActorRole == IdentityRoles.User).ToList();
        Assert.Equal(6, redactedEntries.Count);
        Assert.All(redactedEntries, entry =>
        {
            Assert.Null(entry.ActorEmail);
            Assert.Null(entry.ActorUserId);
            Assert.Null(entry.EntityId);
            Assert.Null(entry.CyberCaseId);
            Assert.Null(entry.IpAddress);
            Assert.Null(entry.UserAgent);
        });

        // Verify normal staff accountability on another user's case AND pure-staff login are preserved!
        var dualStaffCaseLog = Assert.Single(latest, l => l.Action == AuditAction.CaseStatusChanged);
        Assert.Equal(dualEmail, dualStaffCaseLog.ActorEmail);
        Assert.Equal(dualUserId, dualStaffCaseLog.ActorUserId);
        Assert.Equal(otherCaseId, dualStaffCaseLog.CyberCaseId);
        Assert.Equal(otherCaseId, dualStaffCaseLog.EntityId);
        Assert.Equal("198.51.100.90", dualStaffCaseLog.IpAddress);

        var pureOfficerLogin = Assert.Single(latest, l => l.Action == AuditAction.UserLoggedIn && l.ActorRole == IdentityRoles.Officer);
        Assert.Equal(users.OfficerEmail, pureOfficerLogin.ActorEmail);
        Assert.Equal(users.OfficerId, pureOfficerLogin.ActorUserId);
        Assert.Equal("198.51.100.91", pureOfficerLogin.IpAddress);

        // Search by dual-role email or UserId must return ONLY the staff action on otherCaseId!
        var byEmail = await adminAudit.SearchAsync(searchTerm: dualEmail);
        Assert.Equal(otherCaseId, Assert.Single(byEmail).CyberCaseId);

        var byUserId = await adminAudit.SearchAsync(searchTerm: dualUserId.ToString());
        Assert.Equal(otherCaseId, Assert.Single(byUserId).CyberCaseId);

        // Search by dual-owned case ID or CaseNumber must return ZERO redacted reporter logs!
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: dualOwnedCaseId.ToString()));
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: "ACCP-DUAL-PRIV-777"));

        // Render the real AuditLogs.razor UI component via HtmlRenderer and verify zero leaked fields or case links!
        var uiServices = new ServiceCollection();
        uiServices.AddSingleton<IAuditService>(adminAudit);
        uiServices.AddSingleton<IAuditIntegrityService>(new StubAuditIntegrityService());
        await using var uiProvider = uiServices.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(uiProvider, NullLoggerFactory.Instance);
        var renderedHtml = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var output = await renderer.RenderComponentAsync<AuditLogsStaticHost>();
            return output.ToHtmlString();
        });
        var decodedHtml = System.Net.WebUtility.HtmlDecode(renderedHtml);

        // Staff accountability for otherCaseId renders normally:
        Assert.Contains($"/officer/cases/{otherCaseId}", decodedHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("198.51.100.90", decodedHtml, StringComparison.Ordinal);
        Assert.Contains("198.51.100.91", decodedHtml, StringComparison.Ordinal);
        Assert.Contains("المشتكي", decodedHtml, StringComparison.Ordinal);

        // Dual-role email may appear ONLY once in the entire rendered page (the legitimate staff action on otherCaseId):
        var dualEmailOccurrences = System.Text.RegularExpressions.Regex.Matches(
            decodedHtml,
            System.Text.RegularExpressions.Regex.Escape(dualEmail),
            System.Text.RegularExpressions.RegexOptions.IgnoreCase).Count;
        Assert.Equal(1, dualEmailOccurrences);

        // Redacted dual-role auth/2FA/logout/own-case identifiers, IPs, and links MUST NOT appear in HTML:
        foreach (var html in new[] { renderedHtml, decodedHtml })
        {
            Assert.DoesNotContain($"/officer/cases/{dualOwnedCaseId}", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(dualOwnedCaseId.ToString("N")[..8].ToUpperInvariant(), html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(dualOwnedEvidenceId.ToString("N")[..8].ToUpperInvariant(), html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(dualUserId.ToString("N")[..8].ToUpperInvariant(), html, StringComparison.OrdinalIgnoreCase);
            foreach (var redactedIp in new[] { "203.0.113.11", "203.0.113.12", "203.0.113.13", "203.0.113.14", "203.0.113.15", "203.0.113.16" })
            {
                Assert.DoesNotContain(redactedIp, html, StringComparison.Ordinal);
            }
        }

        // Database rows remain completely untouched and HMAC hash chain remains intact!
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
        Assert.Equal(8, report.VerifiedSealedCount);
    }

    [Fact]
    public async Task AdminAndStaffDirectories_RedactDualRoleReporterIdentity_AndPreserveInternalAssignments()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();
        const string dualName = "موظف ومبلّغ سري";
        const string dualEmail = "dual.private.directory@example.test";
        Guid dualId;
        string dualStamp;

        await using (var setupScope = env.Services.CreateAsyncScope())
        {
            var userManager = setupScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var dual = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = dualName,
                UserName = dualEmail,
                Email = dualEmail,
                IsActive = true,
                TwoFactorEnabled = true
            };
            Assert.True((await userManager.CreateAsync(dual, "DualPr!vacyPass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dual, IdentityRoles.User)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dual, IdentityRoles.Officer)).Succeeded);
            dualId = dual.Id;
            dualStamp = (await userManager.FindByIdAsync(dualId.ToString()))!.SecurityStamp!;
        }

        var employeeDirectory = await env
            .CreateEmployeeManagementService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin])
            .GetOfficersAsync();
        var employeeRow = Assert.Single(employeeDirectory, item => item.Id == dualId);
        Assert.True(employeeRow.IsIdentityRedacted);
        Assert.Empty(employeeRow.Email);
        Assert.DoesNotContain(dualName, employeeRow.FullName, StringComparison.Ordinal);
        Assert.StartsWith("موظف غير معرّف", employeeRow.FullName, StringComparison.Ordinal);

        var workload = await env
            .CreateAdminOfficerWorkloadService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin])
            .GetOfficersAsync();
        var workloadRow = Assert.Single(workload, item => item.OfficerId == dualId);
        Assert.True(workloadRow.IsIdentityRedacted);
        Assert.Empty(workloadRow.Email);
        Assert.DoesNotContain(dualName, workloadRow.FullName, StringComparison.Ordinal);

        var reopening = await env
            .CreateAdminCaseReopeningService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin])
            .GetOfficersAsync();
        var reopeningRow = Assert.Single(reopening, item => item.Id == dualId);
        Assert.True(reopeningRow.IsIdentityRedacted);
        Assert.Empty(reopeningRow.Email);
        Assert.DoesNotContain(dualName, reopeningRow.FullName, StringComparison.Ordinal);

        var caseId = Guid.NewGuid();
        var requestId = Guid.NewGuid();
        await using (var dataScope = env.Services.CreateAsyncScope())
        {
            var db = dataScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            db.CyberCases.Add(new CyberCase
            {
                Id = caseId,
                CaseNumber = "ACCP-DUAL-ROLE-PRIVACY-001",
                Title = "عنوان اختبار خاص",
                Description = "وصف اختبار خصوصية الحساب المزدوج",
                IncidentType = "Other",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = dualId,
                AssignedOfficerId = dualId,
                AssignedOfficerEmail = dualEmail,
                AssignedAtUtc = DateTime.UtcNow
            });
            db.CaseStaffRequests.Add(new CaseStaffRequest
            {
                Id = requestId,
                CyberCaseId = caseId,
                RequestedByOfficerId = dualId,
                RequestedByOfficerEmail = dualEmail,
                RequestType = CaseStaffRequestType.TransferAssignment,
                Reason = "طلب اختبار خصوصية الموظف المزدوج",
                Status = CaseStaffRequestStatus.Pending,
                TargetOfficerId = dualId,
                TargetOfficerEmail = dualEmail,
                RowVersion = [1]
            });
            await db.SaveChangesAsync();
        }

        var adminRequests = await env
            .CreateAuthorizedCaseStaffRequestService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin])
            .GetForAdminAsync();
        var adminRequest = Assert.Single(adminRequests, item => item.Id == requestId);
        Assert.Equal(dualId, adminRequest.RequestedByOfficerId);
        Assert.Equal(dualId, adminRequest.TargetOfficerId);
        Assert.Empty(adminRequest.RequestedByOfficerEmail);
        Assert.Null(adminRequest.TargetOfficerEmail);

        var officerRequests = await env
            .CreateAuthorizedCaseStaffRequestService(dualId, dualStamp, [IdentityRoles.User, IdentityRoles.Officer])
            .GetForOfficerAsync(dualId);
        var officerRequest = Assert.Single(officerRequests, item => item.Id == requestId);
        Assert.Empty(officerRequest.RequestedByOfficerEmail);
        Assert.Null(officerRequest.TargetOfficerEmail);
    }

    [Fact]
    public async Task StaffAccountManagementEvents_TargetingUserOrDualRoleAccount_ScrubEntityId_PreserveAdminRecord_AndHideInSearchAndUi()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();

        Guid dualOfficerId;
        const string dualInitialEmail = "dual.staff.acct@example.test";
        const string dualChangedEmail = "dual.staff.renamed@example.test";
        string dualToken;
        string pureOfficerToken;

        await using (var setupScope = env.Services.CreateAsyncScope())
        {
            var userManager = setupScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var dualOfficer = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "موظف ومشتكي مزدوج",
                UserName = dualInitialEmail,
                Email = dualInitialEmail,
                IsActive = true,
                TwoFactorEnabled = true
            };
            Assert.True((await userManager.CreateAsync(dualOfficer, "DualOff!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualOfficer, IdentityRoles.User)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualOfficer, IdentityRoles.Officer)).Succeeded);
            dualOfficerId = dualOfficer.Id;
            dualToken = (await userManager.FindByIdAsync(dualOfficerId.ToString()))!.ConcurrencyStamp!;
            pureOfficerToken = (await userManager.FindByIdAsync(users.OfficerId.ToString()))!.ConcurrencyStamp!;
        }

        // Execute real EmployeeManagementService operations as ADMIN against:
        // 1) dual-role USER + OFFICER (AccountEmailChanged, AccountPasswordReset, AccountDeactivated, AccountActivated)
        // 2) pure OFFICER (AccountEmailChanged — normal staff accountability must keep EntityId)
        var employeeMgmt = env.CreateEmployeeManagementService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);

        var emailChangeDual = await employeeMgmt.ChangeOfficerEmailAsync(dualOfficerId, dualChangedEmail, dualToken);
        Assert.True(emailChangeDual.Succeeded);
        await using (var s = env.Services.CreateAsyncScope())
            dualToken = (await s.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(dualOfficerId.ToString()))!.ConcurrencyStamp!;

        var passwordResetDual = await employeeMgmt.ResetOfficerPasswordAsync(dualOfficerId, "NewDual!Pass#2026", dualToken);
        Assert.True(passwordResetDual.Succeeded);
        await using (var s = env.Services.CreateAsyncScope())
            dualToken = (await s.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(dualOfficerId.ToString()))!.ConcurrencyStamp!;

        var deactivateDual = await employeeMgmt.SetOfficerActiveAsync(dualOfficerId, false, dualToken);
        Assert.True(deactivateDual.Succeeded);
        await using (var s = env.Services.CreateAsyncScope())
            dualToken = (await s.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByIdAsync(dualOfficerId.ToString()))!.ConcurrencyStamp!;

        var activateDual = await employeeMgmt.SetOfficerActiveAsync(dualOfficerId, true, dualToken);
        Assert.True(activateDual.Succeeded);

        var pureOfficerEmailChange = await employeeMgmt.ChangeOfficerEmailAsync(
            users.OfficerId, "officer.renamed@example.test", pureOfficerToken);
        Assert.True(pureOfficerEmailChange.Succeeded);

        // Also write:
        // - write-time-masked audit logs (AuditService.WriteAsync stores du***@example.test / sa***@example.test in DB)
        // - a raw historical sealed audit log containing unmasked target emails in both Description and FailureReason
        const string dualDistinctDomainEmail = "dual.legacy@victim-mail.test";
        await using (var auditScope = env.Services.CreateAsyncScope())
        {
            var auditWriter = auditScope.ServiceProvider.GetRequiredService<IAuditService>();
            await auditWriter.WriteAsync(new AuditLogRequest
            {
                Action = AuditAction.AccountDeactivated,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = users.ReporterId,
                Description = $"تعطيل إداري لحساب {users.ReporterId} ({users.ReporterEmail}).",
                IsSuccessful = false,
                FailureReason = $"فشل تحديث الحساب المرتبط بالبريد {users.ReporterEmail}.",
                IpAddress = "198.51.100.77"
            });

            await auditWriter.WriteAsync(new AuditLogRequest
            {
                Action = AuditAction.AccountEmailChanged,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualOfficerId,
                Description = $"تحديث تاريخي للحساب {dualOfficerId} ({dualChangedEmail}).",
                IsSuccessful = false,
                FailureReason = $"تعارض بريد مع {dualChangedEmail}.",
                IpAddress = "198.51.100.78"
            });

            // Raw historical row bypassing write-time masking (both full target email and distinct-domain old email).
            var db = auditScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var latestSealed = await db.AuditLogs
                .AsNoTracking()
                .OrderByDescending(x => x.CreatedAtUtc)
                .FirstAsync();
            Assert.True(AuditHashChain.TryParseSeal(latestSealed.CorrelationId, out var prevHash, out _));

            var rawHistorical = new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.AccountPasswordReset,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualOfficerId,
                Description = $"إعادة تعيين تاريخية للبريد {dualDistinctDomainEmail} إلى {dualChangedEmail}.",
                IsSuccessful = false,
                FailureReason = $"رفض مؤقت لحساب {dualDistinctDomainEmail}.",
                IpAddress = "198.51.100.79",
                CreatedAtUtc = AuditHashChain.NormalizeTimestampUtc(latestSealed.CreatedAtUtc.AddSeconds(1))
            };
            var sealHex = AuditHashChain.ComputeSealHex(rawHistorical, null, prevHash, env.KeyProvider);
            rawHistorical.CorrelationId = AuditHashChain.FormatSealedCorrelationId(sealHex, null);
            db.AuditLogs.Add(rawHistorical);
            await db.SaveChangesAsync();
        }

        var adminAudit = env.CreateAuthorizedAuditService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);
        var latest = await adminAudit.GetLatestAsync(50);
        Assert.Equal(8, latest.Count);

        // Pure OFFICER event retains BOTH acting Admin accountability AND target EntityId.
        var pureOfficerLog = Assert.Single(latest, l => l.EntityId == users.OfficerId);
        Assert.Equal(AuditAction.AccountEmailChanged, pureOfficerLog.Action);
        Assert.Equal(users.AdminId, pureOfficerLog.ActorUserId);
        Assert.Equal(users.AdminEmail, pureOfficerLog.ActorEmail);
        Assert.Equal(IdentityRoles.Admin, pureOfficerLog.ActorRole);

        // All 7 management events targeting USER or USER+OFFICER:
        // - MUST scrub EntityId and CyberCaseId to null
        // - MUST completely remove target GUIDs AND target emails (no partial du***@example.test / sa***@example.test)
        //   from BOTH Description and FailureReason
        // - MUST preserve the acting ADMIN accountability record (ActorUserId, ActorEmail, ActorRole = ADMIN)
        var userTargetLogs = latest.Where(l => l.Id != pureOfficerLog.Id).ToList();
        Assert.Equal(7, userTargetLogs.Count);
        Assert.Contains(userTargetLogs, l => l.Action == AuditAction.AccountEmailChanged);
        Assert.Contains(userTargetLogs, l => l.Action == AuditAction.AccountPasswordReset);
        Assert.Contains(userTargetLogs, l => l.Action == AuditAction.AccountDeactivated);
        Assert.Contains(userTargetLogs, l => l.Action == AuditAction.AccountActivated);

        var dualShortId = dualOfficerId.ToString("N")[..8];
        var reporterShortId = users.ReporterId.ToString("N")[..8];
        var forbiddenEmailTokens = new[]
        {
            dualInitialEmail,
            dualChangedEmail,
            dualDistinctDomainEmail,
            users.ReporterEmail,
            "du***@example.test",
            "du***@victim-mail.test",
            "sa***@example.test",
            "du***",
            "sa***",
            "victim-mail.test",
            "dual.staff",
            "dual.legacy"
        };

        Assert.All(userTargetLogs, log =>
        {
            Assert.Null(log.EntityId);
            Assert.Null(log.CyberCaseId);
            Assert.Equal(users.AdminId, log.ActorUserId);
            Assert.Equal(users.AdminEmail, log.ActorEmail);
            Assert.Equal(IdentityRoles.Admin, log.ActorRole);

            foreach (var text in new[] { log.Description, log.FailureReason ?? string.Empty })
            {
                Assert.DoesNotContain(dualOfficerId.ToString(), text, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(dualShortId, text, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(users.ReporterId.ToString(), text, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(reporterShortId, text, StringComparison.OrdinalIgnoreCase);
                foreach (var forbidden in forbiddenEmailTokens)
                {
                    Assert.DoesNotContain(forbidden, text, StringComparison.OrdinalIgnoreCase);
                }
            }
        });

        Assert.Contains(userTargetLogs, l => l.Description.Contains("[REDACTED_EMAIL]", StringComparison.Ordinal));
        Assert.Contains(userTargetLogs, l => (l.FailureReason ?? string.Empty).Contains("[REDACTED_EMAIL]", StringComparison.Ordinal));

        // Search by target IDs, full emails, partially masked emails (du***@example.test / du***),
        // local-part prefixes, or distinct target domain must return ZERO rows!
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: dualOfficerId.ToString()));
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: dualShortId));
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: users.ReporterId.ToString()));
        Assert.Empty(await adminAudit.SearchAsync(searchTerm: reporterShortId));
        foreach (var forbidden in forbiddenEmailTokens)
        {
            Assert.Empty(await adminAudit.SearchAsync(searchTerm: forbidden));
        }

        // Search by pure OFFICER ID still returns the pure officer management log.
        var byPureOfficerId = await adminAudit.SearchAsync(searchTerm: users.OfficerId.ToString());
        Assert.Equal(users.OfficerId, Assert.Single(byPureOfficerId).EntityId);

        // Search by acting ADMIN email and ID returns all 8 admin events, with EntityId == null on all 7 USER-targeted rows.
        var byAdminEmail = await adminAudit.SearchAsync(searchTerm: users.AdminEmail);
        Assert.Equal(8, byAdminEmail.Count);
        Assert.Equal(7, byAdminEmail.Count(l => l.EntityId is null));

        var byAdminId = await adminAudit.SearchAsync(searchTerm: users.AdminId.ToString());
        Assert.Equal(8, byAdminId.Count);
        Assert.Equal(7, byAdminId.Count(l => l.EntityId is null));

        // Render the real AuditLogs.razor UI via HtmlRenderer and assert:
        // - Acting ADMIN email and pure-officer short ID appear
        // - Target USER+OFFICER and pure-USER identifiers, full emails, and partially masked emails
        //   (e.g. du***@example.test / sa***@example.test) NEVER appear in raw or decoded HTML!
        var uiServices = new ServiceCollection();
        uiServices.AddSingleton<IAuditService>(adminAudit);
        uiServices.AddSingleton<IAuditIntegrityService>(new StubAuditIntegrityService());
        await using var uiProvider = uiServices.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(uiProvider, NullLoggerFactory.Instance);
        var renderedHtml = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var output = await renderer.RenderComponentAsync<AuditLogsStaticHost>();
            return output.ToHtmlString();
        });
        var decodedHtml = System.Net.WebUtility.HtmlDecode(renderedHtml);

        Assert.Contains(users.AdminEmail, decodedHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(users.OfficerId.ToString("N")[..8], decodedHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("حساب مستخدم", decodedHtml, StringComparison.Ordinal);

        foreach (var html in new[] { renderedHtml, decodedHtml })
        {
            Assert.DoesNotContain(dualOfficerId.ToString(), html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(dualShortId, html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(users.ReporterId.ToString(), html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(reporterShortId, html, StringComparison.OrdinalIgnoreCase);
            foreach (var forbidden in forbiddenEmailTokens)
            {
                Assert.DoesNotContain(forbidden, html, StringComparison.OrdinalIgnoreCase);
            }
        }

        // Underlying database rows are untouched and HMAC hash chain remains intact!
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var integrity = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(integrity.IsIntact);
        Assert.Equal(8, integrity.VerifiedSealedCount);
    }

    [Fact]
    public async Task HistoricalEmailFollowedDirectlyByArabicText_AndReporterIdentityDisclosed_StaffVsReporterActors_AreHandledCorrectly()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();
        var reporterCase = await env.SeedHistoricallyDisclosedCaseAsync(users);

        Guid dualUserId;
        Guid dualOwnedCaseId;
        const string dualCurrentEmail = "dual.current@example.test";
        const string historicalAliasEmail = "old.alias@victim-mail.test";
        const string emailJoinedWithArabic = "old.alias@victim-mail.testالمشتكي";

        await using (var setupScope = env.Services.CreateAsyncScope())
        {
            var userManager = setupScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var db = setupScope.ServiceProvider.GetRequiredService<AccpDbContext>();

            var dualUser = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "حساب مزدوج للاختبار",
                UserName = dualCurrentEmail,
                Email = dualCurrentEmail,
                IsActive = true,
                TwoFactorEnabled = true
            };
            Assert.True((await userManager.CreateAsync(dualUser, "DualHist!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualUser, IdentityRoles.User)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualUser, IdentityRoles.Officer)).Succeeded);
            dualUserId = dualUser.Id;

            dualOwnedCaseId = Guid.NewGuid();
            db.CyberCases.Add(new CyberCase
            {
                Id = dualOwnedCaseId,
                CaseNumber = "ACCP-DUAL-DISC-901",
                Title = "بلاغ خاص بحساب مزدوج",
                Description = "تفاصيل",
                IncidentType = "Fraud",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = dualUserId,
                AssignedOfficerId = users.OfficerId,
                AssignedOfficerEmail = users.OfficerEmail
            });
            await db.SaveChangesAsync();

            var prevHash = AuditHashChain.GenesisHash;
            var baseTime = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow.AddMinutes(-10));
            AuditLog Seal(AuditLog entry)
            {
                var sealHex = AuditHashChain.ComputeSealHex(entry, null, prevHash, env.KeyProvider);
                entry.CorrelationId = AuditHashChain.FormatSealedCorrelationId(sealHex, null);
                prevHash = sealHex;
                return entry;
            }

            // 1) Staff account-management event targeting dual-role USER+OFFICER with an OLD alias email
            //    directly followed by Arabic text (no space) in BOTH Description and FailureReason.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.AccountEmailChanged,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualUserId,
                Description = $"تحديث قديم: {emailJoinedWithArabic} تم الحفظ.",
                IsSuccessful = false,
                FailureReason = $"تعارض بريد سابق {emailJoinedWithArabic}.",
                IpAddress = "198.51.100.59",
                CreatedAtUtc = baseTime
            }));

            // 2) Historical ReporterIdentityDisclosed where an INDEPENDENT OFFICER acted on a reporter's case:
            //    MUST preserve officer accountability while redacting reporter PII (name, GUID, current & Arabic-adjacent alias email).
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = users.OfficerId,
                ActorEmail = users.OfficerEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = reporterCase.Id,
                EntityType = nameof(CyberCase),
                EntityId = reporterCase.Id,
                Description = $"إفصاح إداري عن {users.ReporterName} ({users.ReporterId}) {emailJoinedWithArabic} و {users.ReporterEmail}.",
                IsSuccessful = true,
                IpAddress = "198.51.100.60",
                UserAgent = "OfficerBrowser/1.0",
                CreatedAtUtc = baseTime.AddSeconds(5)
            }));

            // 3) Historical ReporterIdentityDisclosed where an INDEPENDENT ADMIN targeted ApplicationUser = reporter:
            //    MUST preserve admin accountability, nullify EntityId/CyberCaseId, and scrub reporter PII.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = users.ReporterId,
                Description = $"سجل إفصاح على حساب {users.ReporterName} {emailJoinedWithArabic}.",
                IsSuccessful = true,
                IpAddress = "198.51.100.61",
                UserAgent = "AdminBrowser/1.0",
                CreatedAtUtc = baseTime.AddSeconds(10)
            }));

            // 4) Historical ReporterIdentityDisclosed where the REPORTER themselves was the actor:
            //    MUST fully redact actor identity, IP, UA, CyberCaseId, EntityId, and Description PII.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = users.ReporterId,
                ActorEmail = users.ReporterEmail,
                ActorRole = IdentityRoles.User,
                CyberCaseId = reporterCase.Id,
                EntityType = nameof(CyberCase),
                EntityId = reporterCase.Id,
                Description = $"إفصاح ذاتي من {users.ReporterName} {emailJoinedWithArabic}.",
                IsSuccessful = true,
                IpAddress = "203.0.113.62",
                UserAgent = "ReporterBrowser/1.0",
                CreatedAtUtc = baseTime.AddSeconds(15)
            }));

            // 5) Historical ReporterIdentityDisclosed where a DUAL-ROLE USER+OFFICER acted on their OWN case:
            //    MUST fully redact actor identity, IP, UA, CyberCaseId, and EntityId!
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = dualUserId,
                ActorEmail = dualCurrentEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = dualOwnedCaseId,
                EntityType = nameof(CyberCase),
                EntityId = dualOwnedCaseId,
                Description = $"إفصاح ذاتي لحساب مزدوج {emailJoinedWithArabic}.",
                IsSuccessful = true,
                IpAddress = "203.0.113.63",
                UserAgent = "DualSelfBrowser/1.0",
                CreatedAtUtc = baseTime.AddSeconds(20)
            }));

            await db.SaveChangesAsync();
        }

        var adminAudit = env.CreateAuthorizedAuditService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);
        var latest = await adminAudit.GetLatestAsync(50);
        Assert.Equal(5, latest.Count);

        // Verify entry 1 (AccountEmailChanged with Arabic-adjacent old alias email):
        var acctChangeLog = Assert.Single(latest, l => l.Action == AuditAction.AccountEmailChanged);
        Assert.Equal(users.AdminId, acctChangeLog.ActorUserId);
        Assert.Equal(users.AdminEmail, acctChangeLog.ActorEmail);
        Assert.Equal(IdentityRoles.Admin, acctChangeLog.ActorRole);
        Assert.Null(acctChangeLog.EntityId);
        Assert.Contains("[REDACTED_EMAIL]المشتكي", acctChangeLog.Description, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_EMAIL]المشتكي", acctChangeLog.FailureReason, StringComparison.Ordinal);

        // Verify entry 2 (Independent OFFICER ReporterIdentityDisclosed on CyberCase):
        var officerDisclosureLog = Assert.Single(
            latest,
            l => l.Action == AuditAction.ReporterIdentityDisclosed && l.ActorRole == IdentityRoles.Officer);
        Assert.Equal(users.OfficerId, officerDisclosureLog.ActorUserId);
        Assert.Equal(users.OfficerEmail, officerDisclosureLog.ActorEmail);
        Assert.Equal("198.51.100.60", officerDisclosureLog.IpAddress);
        Assert.Equal(reporterCase.Id, officerDisclosureLog.CyberCaseId);
        Assert.Contains("[REDACTED_NAME]", officerDisclosureLog.Description, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_EMAIL]المشتكي", officerDisclosureLog.Description, StringComparison.Ordinal);

        // Verify entry 3 (Independent ADMIN ReporterIdentityDisclosed on ApplicationUser):
        var adminDisclosureLog = Assert.Single(
            latest,
            l => l.Action == AuditAction.ReporterIdentityDisclosed && l.ActorRole == IdentityRoles.Admin);
        Assert.Equal(users.AdminId, adminDisclosureLog.ActorUserId);
        Assert.Equal(users.AdminEmail, adminDisclosureLog.ActorEmail);
        Assert.Equal("198.51.100.61", adminDisclosureLog.IpAddress);
        Assert.Null(adminDisclosureLog.EntityId);
        Assert.Null(adminDisclosureLog.CyberCaseId);
        Assert.Contains("[REDACTED_NAME]", adminDisclosureLog.Description, StringComparison.Ordinal);
        Assert.Contains("[REDACTED_EMAIL]المشتكي", adminDisclosureLog.Description, StringComparison.Ordinal);

        // Verify entries 4 & 5 (Reporter self-disclosure AND Dual-role self-disclosure on own case):
        var reporterSelfLogs = latest
            .Where(l => l.Action == AuditAction.ReporterIdentityDisclosed && l.ActorRole == IdentityRoles.User)
            .ToList();
        Assert.Equal(2, reporterSelfLogs.Count);
        Assert.All(reporterSelfLogs, entry =>
        {
            Assert.Null(entry.ActorUserId);
            Assert.Null(entry.ActorEmail);
            Assert.Null(entry.IpAddress);
            Assert.Null(entry.UserAgent);
            Assert.Null(entry.CyberCaseId);
            Assert.Null(entry.EntityId);
        });

        // Assert ZERO forbidden reporter/alias tokens appear anywhere in ANY returned DTO.
        var forbiddenTokens = new[]
        {
            historicalAliasEmail,
            emailJoinedWithArabic,
            "old.alias",
            "ol***@victim-mail.test",
            "ol***",
            "victim-mail.test",
            users.ReporterEmail,
            "sa***@example.test",
            users.ReporterName,
            users.ReporterId.ToString(),
            users.ReporterId.ToString("N")[..8],
            dualCurrentEmail,
            dualUserId.ToString(),
            dualUserId.ToString("N")[..8],
            dualOwnedCaseId.ToString(),
            dualOwnedCaseId.ToString("N")[..8],
            "203.0.113.62",
            "203.0.113.63"
        };

        Assert.All(latest, entry =>
        {
            foreach (var field in new[] { entry.Description, entry.FailureReason ?? string.Empty, entry.ActorEmail ?? string.Empty, entry.IpAddress ?? string.Empty })
            {
                foreach (var forbidden in forbiddenTokens)
                {
                    Assert.DoesNotContain(forbidden, field, StringComparison.OrdinalIgnoreCase);
                }
            }
        });

        // Search by Arabic-adjacent email, bare alias email, partial alias, domain, reporter name/email/ID,
        // or dual-role self identity must return ZERO rows!
        foreach (var query in new[]
        {
            emailJoinedWithArabic,
            historicalAliasEmail,
            "old.alias",
            "ol***@victim-mail.test",
            "victim-mail.test",
            users.ReporterEmail,
            users.ReporterName,
            users.ReporterId.ToString(),
            dualCurrentEmail,
            dualUserId.ToString(),
            dualOwnedCaseId.ToString()
        })
        {
            Assert.Empty(await adminAudit.SearchAsync(searchTerm: query));
        }

        // Staff accountability search still works for the independent Officer and Admin!
        var byOfficer = await adminAudit.SearchAsync(searchTerm: users.OfficerEmail);
        var officerMatch = Assert.Single(byOfficer);
        Assert.Equal(AuditAction.ReporterIdentityDisclosed, officerMatch.Action);
        Assert.Equal(users.OfficerId, officerMatch.ActorUserId);

        var byAdmin = await adminAudit.SearchAsync(searchTerm: users.AdminEmail);
        Assert.Equal(2, byAdmin.Count);
        Assert.Contains(byAdmin, l => l.Action == AuditAction.AccountEmailChanged && l.EntityId is null);
        Assert.Contains(byAdmin, l => l.Action == AuditAction.ReporterIdentityDisclosed && l.EntityId is null);

        // Render the real AuditLogs.razor UI via HtmlRenderer and verify both preserved staff accountability
        // and zero leaked alias/reporter PII in raw and decoded HTML!
        var uiServices = new ServiceCollection();
        uiServices.AddSingleton<IAuditService>(adminAudit);
        uiServices.AddSingleton<IAuditIntegrityService>(new StubAuditIntegrityService());
        await using var uiProvider = uiServices.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(uiProvider, NullLoggerFactory.Instance);
        var renderedHtml = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var output = await renderer.RenderComponentAsync<AuditLogsStaticHost>();
            return output.ToHtmlString();
        });
        var decodedHtml = System.Net.WebUtility.HtmlDecode(renderedHtml);

        Assert.Contains(users.OfficerEmail, decodedHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(users.AdminEmail, decodedHtml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("198.51.100.60", decodedHtml, StringComparison.Ordinal);
        Assert.Contains("198.51.100.61", decodedHtml, StringComparison.Ordinal);

        foreach (var html in new[] { renderedHtml, decodedHtml })
        {
            foreach (var forbidden in forbiddenTokens)
            {
                Assert.DoesNotContain(forbidden, html, StringComparison.OrdinalIgnoreCase);
            }
        }

        // Database rows remain untouched and HMAC chain remains 100% intact!
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var integrity = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(integrity.IsIntact);
        Assert.Equal(5, integrity.VerifiedSealedCount);
    }

    [Fact]
    public async Task AccountManagementTargetFullNameScrubbing_AndUnlinkedReporterIdentityDisclosed_FailClosed_ProtectIdentityAcrossServiceSearchAndUi()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();

        Guid dualOfficerId;
        const string dualFullName = "خالد العلي المزدوج";
        const string dualEmail = "khaled.dual@example.test";

        const string unlinkedReporterName = "سلمى النجار";
        const string unlinkedReporterEmail = "salma.orphan@victim-mail.test";
        var unlinkedReporterGuid = Guid.NewGuid();
        var missingCaseGuid = Guid.NewGuid();

        await using (var setupScope = env.Services.CreateAsyncScope())
        {
            var userManager = setupScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var db = setupScope.ServiceProvider.GetRequiredService<AccpDbContext>();

            var dualOfficer = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = dualFullName,
                UserName = dualEmail,
                Email = dualEmail,
                IsActive = true,
                TwoFactorEnabled = true
            };
            Assert.True((await userManager.CreateAsync(dualOfficer, "Khaled!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualOfficer, IdentityRoles.User)).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(dualOfficer, IdentityRoles.Officer)).Succeeded);
            dualOfficerId = dualOfficer.Id;

            var prevHash = AuditHashChain.GenesisHash;
            var baseTime = AuditHashChain.NormalizeTimestampUtc(DateTime.UtcNow.AddMinutes(-10));
            AuditLog Seal(AuditLog entry)
            {
                var sealHex = AuditHashChain.ComputeSealHex(entry, null, prevHash, env.KeyProvider);
                entry.CorrelationId = AuditHashChain.FormatSealedCorrelationId(sealHex, null);
                prevHash = sealHex;
                return entry;
            }

            // 1) AccountEmailChanged targeting USER+OFFICER with target FullName in Description and FailureReason.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.AccountEmailChanged,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualOfficerId,
                Description = $"تعديل بريد الحساب العائد إلى {dualFullName} ({dualEmail}).",
                IsSuccessful = false,
                FailureReason = $"تعذر تحديث بريد {dualFullName} بسبب تكرار.",
                IpAddress = "198.51.100.70",
                CreatedAtUtc = baseTime
            }));

            // 2) AccountPasswordReset targeting USER+OFFICER with target FullName in Description and FailureReason.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.AccountPasswordReset,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualOfficerId,
                Description = $"إعادة تعيين كلمة مرور للمستخدم {dualFullName}.",
                IsSuccessful = false,
                FailureReason = $"انتهت صلاحية جلسة {dualFullName}.",
                IpAddress = "198.51.100.71",
                CreatedAtUtc = baseTime.AddSeconds(5)
            }));

            // 3) AccountDeactivated targeting USER+OFFICER with target FullName in Description and FailureReason.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.AccountDeactivated,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualOfficerId,
                Description = $"تعطيل حساب {dualFullName} إداريًا.",
                IsSuccessful = false,
                FailureReason = $"تعارض حالة أثناء تعطيل {dualFullName}.",
                IpAddress = "198.51.100.74",
                CreatedAtUtc = baseTime.AddSeconds(7)
            }));

            // 4) AccountActivated targeting USER+OFFICER with target FullName in Description and FailureReason.
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.AccountActivated,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                EntityType = nameof(ApplicationUser),
                EntityId = dualOfficerId,
                Description = $"تفعيل حساب {dualFullName} إداريًا.",
                IsSuccessful = false,
                FailureReason = $"تعذر إرسال إشعار تفعيل إلى {dualFullName}.",
                IpAddress = "198.51.100.75",
                CreatedAtUtc = baseTime.AddSeconds(8)
            }));

            // 5) Unlinked historical ReporterIdentityDisclosed (no CyberCaseId, no EntityId) by genuinely independent pure OFFICER
            //    (NO USER role) -> MUST fail closed on Description/FailureReason while keeping officer accountability!
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = users.OfficerId,
                ActorEmail = users.OfficerEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = null,
                EntityType = "LegacyDisclosure",
                EntityId = null,
                Description = $"إفصاح تاريخي غير مرتبط عن {unlinkedReporterName} ({unlinkedReporterGuid}) {unlinkedReporterEmail}.",
                IsSuccessful = false,
                FailureReason = $"تعذر إشعار {unlinkedReporterName} ({unlinkedReporterGuid}) على {unlinkedReporterEmail}.",
                IpAddress = "198.51.100.72",
                CreatedAtUtc = baseTime.AddSeconds(10)
            }));

            // 6) Historical ReporterIdentityDisclosed pointing to a missing/deleted CyberCaseId by genuinely independent pure ADMIN
            //    (NO USER role) -> MUST fail closed on Description while keeping admin accountability!
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = users.AdminId,
                ActorEmail = users.AdminEmail,
                ActorRole = IdentityRoles.Admin,
                CyberCaseId = missingCaseGuid,
                EntityType = nameof(CyberCase),
                EntityId = missingCaseGuid,
                Description = $"إفصاح قديم لقضية محذوفة: {unlinkedReporterName} - {unlinkedReporterGuid} - {unlinkedReporterEmail}.",
                IsSuccessful = true,
                IpAddress = "198.51.100.73",
                CreatedAtUtc = baseTime.AddSeconds(15)
            }));

            // 7) Unlinked historical ReporterIdentityDisclosed by DUAL-ROLE USER+OFFICER (ActorRole = OFFICER)
            //    -> MUST apply FULL reporter redaction (null ActorUserId, ActorEmail, IpAddress, UserAgent, ActorRole = USER)!
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = dualOfficerId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = null,
                EntityType = "LegacyDisclosure",
                EntityId = null,
                Description = $"إفصاح غير مرتبط من حساب مزدوج عن {unlinkedReporterName} ({unlinkedReporterGuid}) {unlinkedReporterEmail}.",
                IsSuccessful = false,
                FailureReason = $"فشل إفصاح غير مرتبط عن {unlinkedReporterName}.",
                IpAddress = "203.0.113.80",
                UserAgent = "DualUnlinkedUA/1.0",
                CreatedAtUtc = baseTime.AddSeconds(20)
            }));

            // 8) Missing-case historical ReporterIdentityDisclosed by DUAL-ROLE USER+OFFICER (ActorRole = OFFICER)
            //    -> MUST also apply FULL reporter redaction (null ActorUserId, ActorEmail, IpAddress, UserAgent, ActorRole = USER)!
            var dualMissingCaseGuid = Guid.NewGuid();
            db.AuditLogs.Add(Seal(new AuditLog
            {
                Id = Guid.NewGuid(),
                Action = AuditAction.ReporterIdentityDisclosed,
                ActorUserId = dualOfficerId,
                ActorEmail = dualEmail,
                ActorRole = IdentityRoles.Officer,
                CyberCaseId = dualMissingCaseGuid,
                EntityType = nameof(CyberCase),
                EntityId = dualMissingCaseGuid,
                Description = $"إفصاح لقضية مفقودة من حساب مزدوج: {unlinkedReporterName} ({unlinkedReporterGuid}) {unlinkedReporterEmail}.",
                IsSuccessful = true,
                IpAddress = "203.0.113.81",
                UserAgent = "DualMissingCaseUA/1.0",
                CreatedAtUtc = baseTime.AddSeconds(25)
            }));

            await db.SaveChangesAsync();

            var adminAudit = env.CreateAuthorizedAuditService(users.AdminId, users.AdminStamp, [IdentityRoles.Admin]);
            var latest = await adminAudit.GetLatestAsync(50);
            Assert.Equal(8, latest.Count);

            // Verify AccountEmailChanged, AccountPasswordReset, AccountDeactivated, and AccountActivated
            // ALL scrub target FullName and EntityId while preserving acting Admin accountability.
            var emailChangeLog = Assert.Single(latest, l => l.Action == AuditAction.AccountEmailChanged);
            var passwordResetLog = Assert.Single(latest, l => l.Action == AuditAction.AccountPasswordReset);
            var deactivatedLog = Assert.Single(latest, l => l.Action == AuditAction.AccountDeactivated);
            var activatedLog = Assert.Single(latest, l => l.Action == AuditAction.AccountActivated);
            foreach (var mgmtLog in new[] { emailChangeLog, passwordResetLog, deactivatedLog, activatedLog })
            {
                Assert.Equal(users.AdminId, mgmtLog.ActorUserId);
                Assert.Equal(users.AdminEmail, mgmtLog.ActorEmail);
                Assert.Equal(IdentityRoles.Admin, mgmtLog.ActorRole);
                Assert.Null(mgmtLog.EntityId);
                Assert.Null(mgmtLog.CyberCaseId);
                Assert.Contains("[REDACTED_NAME]", mgmtLog.Description, StringComparison.Ordinal);
                Assert.Contains("[REDACTED_NAME]", mgmtLog.FailureReason, StringComparison.Ordinal);
            }

            // Verify pure-staff unlinked/missing-case ReporterIdentityDisclosed records fail closed to generic text
            // while preserving ActorUserId, ActorEmail, ActorRole, and IpAddress!
            var officerUnlinked = Assert.Single(
                latest,
                l => l.Action == AuditAction.ReporterIdentityDisclosed && l.ActorRole == IdentityRoles.Officer);
            Assert.Equal(users.OfficerId, officerUnlinked.ActorUserId);
            Assert.Equal(users.OfficerEmail, officerUnlinked.ActorEmail);
            Assert.Equal("198.51.100.72", officerUnlinked.IpAddress);
            Assert.Null(officerUnlinked.CyberCaseId);
            Assert.Null(officerUnlinked.EntityId);
            Assert.Equal("تم إخفاء تفاصيل سجل الإفصاح التاريخي حمايةً لخصوصية المشتكي.", officerUnlinked.Description);
            Assert.Equal("تم إخفاء تفاصيل سبب الفشل حمايةً لخصوصية المشتكي.", officerUnlinked.FailureReason);

            var adminDangling = Assert.Single(
                latest,
                l => l.Action == AuditAction.ReporterIdentityDisclosed && l.ActorRole == IdentityRoles.Admin);
            Assert.Equal(users.AdminId, adminDangling.ActorUserId);
            Assert.Equal(users.AdminEmail, adminDangling.ActorEmail);
            Assert.Equal("198.51.100.73", adminDangling.IpAddress);
            Assert.Null(adminDangling.CyberCaseId);
            Assert.Null(adminDangling.EntityId);
            Assert.Equal("تم إخفاء تفاصيل سجل الإفصاح التاريخي حمايةً لخصوصية المشتكي.", adminDangling.Description);
            Assert.Null(adminDangling.FailureReason);

            // Verify BOTH dual-role USER+OFFICER unresolved ReporterIdentityDisclosed records (unlinked AND missing case)
            // apply FULL reporter redaction (NO ActorUserId, NO ActorEmail, NO IpAddress, NO UserAgent, ActorRole = USER)!
            var dualUnresolvedLogs = latest
                .Where(l => l.Action == AuditAction.ReporterIdentityDisclosed && l.ActorRole == IdentityRoles.User)
                .ToList();
            Assert.Equal(2, dualUnresolvedLogs.Count);
            Assert.All(dualUnresolvedLogs, entry =>
            {
                Assert.Null(entry.ActorUserId);
                Assert.Null(entry.ActorEmail);
                Assert.Null(entry.IpAddress);
                Assert.Null(entry.UserAgent);
                Assert.Null(entry.CyberCaseId);
                Assert.Null(entry.EntityId);
                Assert.Equal("تم إخفاء تفاصيل سجل الإفصاح التاريخي حمايةً لخصوصية المشتكي.", entry.Description);
                if (entry.FailureReason is not null)
                {
                    Assert.Equal("تم إخفاء تفاصيل سبب الفشل حمايةً لخصوصية المشتكي.", entry.FailureReason);
                }
            });

            var forbiddenTokens = new[]
            {
                dualFullName,
                dualEmail,
                "kh***@example.test",
                dualOfficerId.ToString(),
                dualOfficerId.ToString("N")[..8],
                "203.0.113.80",
                "203.0.113.81",
                "DualUnlinkedUA",
                "DualMissingCaseUA",
                unlinkedReporterName,
                unlinkedReporterEmail,
                "sa***@victim-mail.test",
                "victim-mail.test",
                unlinkedReporterGuid.ToString(),
                unlinkedReporterGuid.ToString("N")[..8],
                missingCaseGuid.ToString(),
                missingCaseGuid.ToString("N")[..8],
                dualMissingCaseGuid.ToString(),
                dualMissingCaseGuid.ToString("N")[..8]
            };

            // Zero forbidden tokens in any DTO field.
            Assert.All(latest, entry =>
            {
                foreach (var field in new[]
                {
                    entry.Description,
                    entry.FailureReason ?? string.Empty,
                    entry.ActorEmail ?? string.Empty,
                    entry.IpAddress ?? string.Empty,
                    entry.UserAgent ?? string.Empty
                })
                {
                    foreach (var forbidden in forbiddenTokens)
                    {
                        Assert.DoesNotContain(forbidden, field, StringComparison.OrdinalIgnoreCase);
                    }
                }
            });

            // Searching by dual-role email/ID/FullName, unlinked reporter name/GUID/email, or missing case GUIDs must return EMPTY!
            foreach (var forbidden in forbiddenTokens)
            {
                Assert.Empty(await adminAudit.SearchAsync(searchTerm: forbidden));
            }

            // Searching by genuinely independent pure Officer and pure Admin still works for staff accountability!
            var officerResults = await adminAudit.SearchAsync(searchTerm: users.OfficerEmail);
            Assert.Equal(users.OfficerId, Assert.Single(officerResults).ActorUserId);

            var adminResults = await adminAudit.SearchAsync(searchTerm: users.AdminEmail);
            Assert.Equal(5, adminResults.Count);
            Assert.All(adminResults, entry =>
            {
                Assert.Equal(users.AdminId, entry.ActorUserId);
                Assert.Null(entry.EntityId);
                Assert.Null(entry.CyberCaseId);
            });

            // Rendered AuditLogs.razor UI via HtmlRenderer preserves pure staff accountability
            // and leaks ZERO dual-role or unlinked reporter tokens!
            var uiServices = new ServiceCollection();
            uiServices.AddSingleton<IAuditService>(adminAudit);
            uiServices.AddSingleton<IAuditIntegrityService>(new StubAuditIntegrityService());
            await using var uiProvider = uiServices.BuildServiceProvider();
            await using var renderer = new HtmlRenderer(uiProvider, NullLoggerFactory.Instance);
            var renderedHtml = await renderer.Dispatcher.InvokeAsync(async () =>
            {
                var output = await renderer.RenderComponentAsync<AuditLogsStaticHost>();
                return output.ToHtmlString();
            });
            var decodedHtml = System.Net.WebUtility.HtmlDecode(renderedHtml);

            Assert.Contains(users.AdminEmail, decodedHtml, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(users.OfficerEmail, decodedHtml, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("198.51.100.72", decodedHtml, StringComparison.Ordinal);
            Assert.Contains("198.51.100.73", decodedHtml, StringComparison.Ordinal);
            Assert.Contains("تم إخفاء تفاصيل سجل الإفصاح التاريخي حمايةً لخصوصية المشتكي.", decodedHtml, StringComparison.Ordinal);

            foreach (var html in new[] { renderedHtml, decodedHtml })
            {
                foreach (var forbidden in forbiddenTokens)
                {
                    Assert.DoesNotContain(forbidden, html, StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        // Underlying database rows are untouched and HMAC hash chain remains intact!
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var integrity = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(integrity.IsIntact);
        Assert.Equal(8, integrity.VerifiedSealedCount);
    }

    private sealed class AuditLogsAccessor : AuditLogs
    {
        public Task RunInitializedAsync() => OnInitializedAsync();
        public void RenderMarkup(Microsoft.AspNetCore.Components.Rendering.RenderTreeBuilder builder) =>
            BuildRenderTree(builder);
    }

    // Host without [RenderMode] so HtmlRenderer can execute the real AuditLogs.razor lifecycle and markup.
    private sealed class AuditLogsStaticHost : ComponentBase
    {
        [Inject] public IAuditService AuditService { get; set; } = default!;
        [Inject] public IAuditIntegrityService AuditIntegrityService { get; set; } = default!;

        private AuditLogsAccessor? _page;

        protected override async Task OnInitializedAsync()
        {
            _page = new AuditLogsAccessor();
            const System.Reflection.BindingFlags flags =
                System.Reflection.BindingFlags.Instance |
                System.Reflection.BindingFlags.Public |
                System.Reflection.BindingFlags.NonPublic;
            typeof(AuditLogs).GetProperty("AuditService", flags)!.SetValue(_page, AuditService);
            typeof(AuditLogs).GetProperty("AuditIntegrityService", flags)!.SetValue(_page, AuditIntegrityService);
            await _page.RunInitializedAsync();
        }

        protected override void BuildRenderTree(Microsoft.AspNetCore.Components.Rendering.RenderTreeBuilder builder) =>
            _page?.RenderMarkup(builder);
    }

    private sealed class StubAuditIntegrityService : IAuditIntegrityService
    {
        public Task<AuditIntegrityReport> VerifyChainAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new AuditIntegrityReport(true, 8, 0, null, null, null, null, DateTime.UtcNow));
    }

    [Fact]
    public async Task AuthorizedCaseService_GetAllForReporterAsync_IncludesOwnerReporterId_AndNeverLeaksToStaff()
    {
        await using var env = await PrivacyTestEnvironment.CreateAsync();
        var users = await env.SeedUsersAsync();
        var reporterCase = await env.SeedHistoricallyDisclosedCaseAsync(users);

        // Seed a second reporter + case to confirm strict owner scoping.
        Guid otherReporterId;
        await using (var scope = env.Services.CreateAsyncScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var otherReporter = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "مشتكي آخر",
                UserName = "other.reporter@example.test",
                Email = "other.reporter@example.test",
                IsActive = true
            };
            Assert.True((await userManager.CreateAsync(otherReporter, "Other!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(otherReporter, IdentityRoles.User)).Succeeded);
            otherReporterId = otherReporter.Id;

            db.CyberCases.Add(new CyberCase
            {
                Id = Guid.NewGuid(),
                CaseNumber = "ACCP-OTHER-REP-009",
                Title = "بلاغ مشتكي آخر",
                Description = "تفاصيل",
                IncidentType = "Other",
                Path = CasePath.FormalReport,
                Status = CaseStatus.New,
                ReporterId = otherReporterId
            });
            await db.SaveChangesAsync();
        }

        // Reporter listing must include ReporterId matching the owner (required by Cases.razor fail-closed check).
        var reporterService = env.CreateAuthorizedCaseService(users.ReporterId, users.ReporterStamp, [IdentityRoles.User]);
        var reporterList = await reporterService.GetAllForReporterAsync(users.ReporterId);

        var ownedItem = Assert.Single(reporterList);
        Assert.Equal(reporterCase.Id, ownedItem.Id);
        Assert.Equal(users.ReporterId, ownedItem.ReporterId);
        Assert.All(reporterList, item => Assert.Equal(users.ReporterId, item.ReporterId));

        // Asking for another reporter's list returns empty.
        Assert.Empty(await reporterService.GetAllForReporterAsync(otherReporterId));

        // Officer listing must NEVER expose ReporterId on any returned case.
        var officerService = env.CreateAuthorizedCaseService(users.OfficerId, users.OfficerStamp, [IdentityRoles.Officer]);
        var officerList = await officerService.GetAllForOfficerAsync();
        Assert.NotEmpty(officerList);
        Assert.All(officerList, item => Assert.Null(item.ReporterId));
    }

    private static void AssertStaffCaseRedacted(CyberCase? item, string reporterEmail, string reporterName)
    {
        Assert.NotNull(item);
        Assert.Null(item!.ReporterId);
        Assert.False(item.IsReporterIdentityDisclosed);
        Assert.Null(item.DisclosedReporterName);
        Assert.Null(item.DisclosedReporterEmail);
        Assert.Null(item.ReporterIdentityDisclosedAtUtc);

        foreach (var msg in item.Messages.Where(m => m.SenderType == MessageSenderType.User))
        {
            Assert.Equal(Guid.Empty, msg.SenderId);
            Assert.Equal(string.Empty, msg.SenderEmail);
            Assert.DoesNotContain(reporterEmail, msg.SenderEmail, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(reporterName, msg.SenderEmail, StringComparison.OrdinalIgnoreCase);
        }

        foreach (var ev in item.EvidenceItems)
        {
            Assert.Null(ev.DisclosedByReporterId);
            foreach (var rev in ev.Revisions)
            {
                Assert.Equal(Guid.Empty, rev.ChangedByReporterId);
            }
        }
    }

    private sealed record SeededUsers(
        Guid AdminId, string AdminEmail, string AdminStamp,
        Guid OfficerId, string OfficerEmail, string OfficerStamp,
        Guid DualAdminOfficerId, string DualAdminOfficerStamp,
        Guid ReporterId, string ReporterName, string ReporterEmail, string ReporterStamp);

    private sealed class PrivacyTestEnvironment : IAsyncDisposable
    {
        private readonly SqliteConnection _connection;
        public ServiceProvider Services { get; }
        public ISecretKeyProvider KeyProvider { get; }

        private PrivacyTestEnvironment(SqliteConnection connection, ServiceProvider services, ISecretKeyProvider keyProvider)
        {
            _connection = connection;
            Services = services;
            KeyProvider = keyProvider;
        }

        public static async Task<PrivacyTestEnvironment> CreateAsync()
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync();
            var keyProvider = new StaticTestSecretKeyProvider();

            var services = new ServiceCollection();
            services.AddLogging();
            services.AddDataProtection();
            services.AddSingleton<ISecretKeyProvider>(keyProvider);
            services.AddSingleton<IPiiMaskingService, PiiMaskingService>();
            var dbOptions = new DbContextOptionsBuilder<AccpDbContext>()
                .UseSqlite(connection)
                .Options;
            services.AddScoped<AccpDbContext>(_ => new SqlitePrivacyDbContext(dbOptions));
            services.AddIdentityCore<ApplicationUser>()
                .AddRoles<IdentityRole<Guid>>()
                .AddEntityFrameworkStores<AccpDbContext>()
                .AddDefaultTokenProviders();
            services.AddScoped<AuditService>();
            services.AddScoped<IAuditService>(sp => sp.GetRequiredService<AuditService>());
            services.AddScoped<INotificationService, NotificationService>();

            var provider = services.BuildServiceProvider();
            await using (var scope = provider.CreateAsyncScope())
            {
                await scope.ServiceProvider.GetRequiredService<AccpDbContext>().Database.EnsureCreatedAsync();
            }

            return new PrivacyTestEnvironment(connection, provider, keyProvider);
        }

        public async Task<SeededUsers> SeedUsersAsync()
        {
            await using var scope = Services.CreateAsyncScope();
            var roles = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

            foreach (var r in new[] { IdentityRoles.Admin, IdentityRoles.Officer, IdentityRoles.User })
                Assert.True((await roles.CreateAsync(new IdentityRole<Guid>(r))).Succeeded);

            var admin = new ApplicationUser
            {
                Id = Guid.NewGuid(), FullName = "Admin User", UserName = "admin@example.test",
                Email = "admin@example.test", IsActive = true, TwoFactorEnabled = true
            };
            Assert.True((await users.CreateAsync(admin, "Admin!Pass#2026")).Succeeded);
            Assert.True((await users.AddToRoleAsync(admin, IdentityRoles.Admin)).Succeeded);

            var officer = new ApplicationUser
            {
                Id = Guid.NewGuid(), FullName = "Officer User", UserName = "officer@example.test",
                Email = "officer@example.test", IsActive = true, TwoFactorEnabled = true
            };
            Assert.True((await users.CreateAsync(officer, "Officer!Pass#2026")).Succeeded);
            Assert.True((await users.AddToRoleAsync(officer, IdentityRoles.Officer)).Succeeded);

            var dual = new ApplicationUser
            {
                Id = Guid.NewGuid(), FullName = "Dual Staff", UserName = "dual@example.test",
                Email = "dual@example.test", IsActive = true, TwoFactorEnabled = true
            };
            Assert.True((await users.CreateAsync(dual, "Dual!Pass#2026")).Succeeded);
            Assert.True((await users.AddToRoleAsync(dual, IdentityRoles.Admin)).Succeeded);
            Assert.True((await users.AddToRoleAsync(dual, IdentityRoles.Officer)).Succeeded);

            var reporter = new ApplicationUser
            {
                Id = Guid.NewGuid(), FullName = "سارة المحمد", UserName = "sara.victim@example.test",
                Email = "sara.victim@example.test", IsActive = true
            };
            Assert.True((await users.CreateAsync(reporter, "Reporter!Pass#2026")).Succeeded);
            Assert.True((await users.AddToRoleAsync(reporter, IdentityRoles.User)).Succeeded);

            return new SeededUsers(
                admin.Id, admin.Email!, (await users.FindByIdAsync(admin.Id.ToString()))!.SecurityStamp!,
                officer.Id, officer.Email!, (await users.FindByIdAsync(officer.Id.ToString()))!.SecurityStamp!,
                dual.Id, (await users.FindByIdAsync(dual.Id.ToString()))!.SecurityStamp!,
                reporter.Id, reporter.FullName, reporter.Email!, (await users.FindByIdAsync(reporter.Id.ToString()))!.SecurityStamp!);
        }

        public async Task<CyberCase> SeedHistoricallyDisclosedCaseAsync(SeededUsers users)
        {
            await using var scope = Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var caseId = Guid.NewGuid();
            var evidenceId = Guid.NewGuid();
            var cyberCase = new CyberCase
            {
                Id = caseId,
                CaseNumber = "ACCP-PRIV-001",
                Title = "بلاغ ابتزاز",
                Description = "وصف الواقعة",
                IncidentType = "Blackmail",
                Path = CasePath.FormalReport,
                Status = CaseStatus.InProgress,
                ReporterId = users.ReporterId,
                AssignedOfficerId = users.OfficerId,
                AssignedOfficerEmail = users.OfficerEmail,
                AssignedAtUtc = DateTime.UtcNow.AddHours(-1),
                // Simulate historical disclosure already persisted in the database.
                IsReporterIdentityDisclosed = true,
                DisclosedReporterName = users.ReporterName,
                DisclosedReporterEmail = users.ReporterEmail,
                ReporterIdentityDisclosedAtUtc = DateTime.UtcNow.AddMinutes(-30),
                Collaborators =
                [
                    new CaseCollaborator
                    {
                        Id = Guid.NewGuid(),
                        CyberCaseId = caseId,
                        OfficerId = users.DualAdminOfficerId,
                        OfficerEmail = "dual@example.test",
                        AddedByAdminId = users.AdminId,
                        AddedByAdminEmail = users.AdminEmail,
                        AddedAtUtc = DateTime.UtcNow.AddMinutes(-45),
                        IsActive = true,
                        RowVersion = [1]
                    }
                ],
                Messages =
                [
                    new CaseMessage
                    {
                        Id = Guid.NewGuid(),
                        CyberCaseId = caseId,
                        Content = "رسالة تاريخية من المشتكي",
                        SenderId = users.ReporterId,
                        SenderEmail = users.ReporterEmail,
                        SenderType = MessageSenderType.User,
                        CreatedAtUtc = DateTime.UtcNow.AddMinutes(-20)
                    }
                ],
                EvidenceItems =
                [
                    new Evidence
                    {
                        Id = evidenceId,
                        CyberCaseId = caseId,
                        OriginalFileName = "proof.pdf",
                        StorageKey = $"{caseId:N}/proof.pdf",
                        ContentType = "application/pdf",
                        Type = EvidenceType.Document,
                        FileSizeBytes = 100,
                        Sha256Hash = new string('b', 64),
                        IsRestricted = true,
                        IsDisclosedToOfficer = true,
                        DisclosedByReporterId = users.ReporterId,
                        DisclosedToOfficerAtUtc = DateTime.UtcNow.AddMinutes(-15),
                        Revisions =
                        [
                            new EvidenceRevision
                            {
                                Id = Guid.NewGuid(),
                                EvidenceId = evidenceId,
                                VersionNumber = 2,
                                OriginalFileName = "proof-v2.pdf",
                                StorageKey = $"{caseId:N}/Revisions/{evidenceId:N}/v2.pdf",
                                ContentType = "application/pdf",
                                Type = EvidenceType.Document,
                                FileSizeBytes = 120,
                                Sha256Hash = new string('c', 64),
                                ChangeType = EvidenceChangeType.ModifiedVersion,
                                ChangeReason = "Updated version with clear screenshot",
                                ChangedByReporterId = users.ReporterId,
                                IsOriginalEvidenceAccessAcknowledged = true
                            }
                        ]
                    }
                ]
            };

            db.CyberCases.Add(cyberCase);
            await db.SaveChangesAsync();
            return cyberCase;
        }

        public AuthorizedCaseService CreateAuthorizedCaseService(Guid userId, string stamp, string[] roles) =>
            new(CreateAuthorization(userId, stamp, roles), Services.GetRequiredService<IServiceScopeFactory>());

        public AuthorizedAuditService CreateAuthorizedAuditService(Guid userId, string stamp, string[] roles)
        {
            var writer = Services.GetRequiredService<AuditService>();
            return new AuthorizedAuditService(
                CreateAuthorization(userId, stamp, roles),
                Services.GetRequiredService<IServiceScopeFactory>(),
                writer,
                Services.GetRequiredService<IPiiMaskingService>());
        }

        public EmployeeManagementService CreateEmployeeManagementService(Guid userId, string stamp, string[] roles) =>
            new(CreateAuthorization(userId, stamp, roles), Services.GetRequiredService<IServiceScopeFactory>());

        public AdminOfficerWorkloadService CreateAdminOfficerWorkloadService(
            Guid userId, string stamp, string[] roles) =>
            new(CreateAuthorization(userId, stamp, roles), Services.GetRequiredService<IServiceScopeFactory>());

        public AdminCaseReopeningService CreateAdminCaseReopeningService(
            Guid userId, string stamp, string[] roles) =>
            new(CreateAuthorization(userId, stamp, roles), Services.GetRequiredService<IServiceScopeFactory>());

        public AuthorizedCaseStaffRequestService CreateAuthorizedCaseStaffRequestService(
            Guid userId, string stamp, string[] roles) =>
            new(CreateAuthorization(userId, stamp, roles), Services.GetRequiredService<IServiceScopeFactory>());

        private CaseAuthorizationService CreateAuthorization(Guid userId, string stamp, string[] roles)
        {
            var options = Services.GetRequiredService<IOptions<IdentityOptions>>();
            var claims = new List<Claim>
            {
                new(options.Value.ClaimsIdentity.UserIdClaimType, userId.ToString()),
                new(options.Value.ClaimsIdentity.SecurityStampClaimType, stamp)
            };
            foreach (var role in roles)
                claims.Add(new Claim(ClaimTypes.Role, role));
            if (roles.Contains(IdentityRoles.Admin) || roles.Contains(IdentityRoles.Officer))
                claims.Add(new Claim("amr", "mfa"));

            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, IdentityConstants.ApplicationScheme));
            return new CaseAuthorizationService(
                new StaticAuthProvider(principal),
                new HttpContextAccessor(),
                Services.GetRequiredService<IServiceScopeFactory>(),
                options,
                new TestWebHostEnvironment());
        }

        public async ValueTask DisposeAsync()
        {
            await Services.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }

    private sealed class SqlitePrivacyDbContext(DbContextOptions<AccpDbContext> options) : AccpDbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.Entity<CaseCollaborator>()
                .Property(item => item.RowVersion)
                .IsRequired()
                .ValueGeneratedNever();
            builder.Entity<CaseStaffRequest>()
                .Property(item => item.RowVersion)
                .IsRequired()
                .ValueGeneratedNever();
            builder.Entity<IntakeConversation>()
                .Property(item => item.RowVersion)
                .IsRequired()
                .ValueGeneratedNever();
        }
    }

    private sealed class StaticAuthProvider(ClaimsPrincipal principal) : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(principal));
    }

    private sealed class StaticTestSecretKeyProvider : ISecretKeyProvider
    {
        private readonly byte[] _key =
        [
            9, 8, 7, 6, 5, 4, 3, 2, 1, 10, 11, 12, 13, 14, 15, 16,
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        ];
        public bool IsProductionKeyConfigured => true;
        public byte[] DeriveKey(string purpose, int lengthBytes = 32) =>
            HKDF.DeriveKey(HashAlgorithmName.SHA256, _key, lengthBytes, info: System.Text.Encoding.UTF8.GetBytes(purpose));
    }

    private sealed class SpyEmailSender : IPasswordResetEmailSender
    {
        public List<(string RecipientEmail, Uri ResetLink)> Deliveries { get; } = [];
        public Task SendPasswordResetLinkAsync(string recipientEmail, Uri resetLink, CancellationToken cancellationToken = default)
        {
            Deliveries.Add((recipientEmail, resetLink));
            return Task.CompletedTask;
        }
    }

    private sealed class TestHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "ACCP.Tests";
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class TestWebHostEnvironment : IWebHostEnvironment
    {
        public string WebRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
        public string ApplicationName { get; set; } = "ACCP.Tests";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public string EnvironmentName { get; set; } = Environments.Production;
    }
}
