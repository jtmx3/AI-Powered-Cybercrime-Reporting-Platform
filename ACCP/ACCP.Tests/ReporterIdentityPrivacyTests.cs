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
using ACCP.Web.Security;
using Microsoft.AspNetCore.Components.Authorization;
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
            if (entry.EntityType == nameof(ApplicationUser))
                Assert.Null(entry.EntityId);
            Assert.DoesNotContain(users.ReporterEmail, entry.Description, StringComparison.OrdinalIgnoreCase);
        }

        var officerEntry = Assert.Single(latest, e => e.ActorRole == IdentityRoles.Officer);
        Assert.Equal(users.OfficerEmail, officerEntry.ActorEmail);

        var forCase = await adminAuditService.GetForCaseAsync(seededCase.Id, 50);
        var caseReporterEntry = Assert.Single(forCase, e => e.Action == AuditAction.ReporterIdentityDisclosed);
        Assert.Null(caseReporterEntry.ActorEmail);
        Assert.Null(caseReporterEntry.ActorUserId);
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

        // 2) Dual-role account acting on OWN case: redacted to anonymous USER with null email/ID/IP/UA!
        var dualOwnedCaseLog = Assert.Single(latest, l => l.CyberCaseId == dualOwnedCaseId);
        Assert.Null(dualOwnedCaseLog.ActorEmail);
        Assert.Null(dualOwnedCaseLog.ActorUserId);
        Assert.Null(dualOwnedCaseLog.IpAddress);
        Assert.Null(dualOwnedCaseLog.UserAgent);
        Assert.Equal(IdentityRoles.User, dualOwnedCaseLog.ActorRole);

        // 3) Dual-role account downloading OWN intake attachment (no CyberCaseId): also redacted!
        var dualAttachmentLog = Assert.Single(latest, l => l.EntityType == nameof(IntakeMessageAttachment));
        Assert.Null(dualAttachmentLog.ActorEmail);
        Assert.Null(dualAttachmentLog.ActorUserId);
        Assert.Null(dualAttachmentLog.IpAddress);
        Assert.Null(dualAttachmentLog.UserAgent);
        Assert.Equal(IdentityRoles.User, dualAttachmentLog.ActorRole);

        // 4) Dual-role account acting as OFFICER on OTHER user's case: accountability preserved!
        var staffWorkLog = Assert.Single(latest, l => l.CyberCaseId == otherCaseId);
        Assert.Equal(dualOfficerEmail, staffWorkLog.ActorEmail);
        Assert.Equal(dualOfficerId, staffWorkLog.ActorUserId);
        Assert.Equal(IdentityRoles.Officer, staffWorkLog.ActorRole);
        Assert.Equal("198.51.100.88", staffWorkLog.IpAddress);

        // 5) Searching by dual-role email or UserId must return ONLY the staff work log, NEVER their own report!
        var byDualEmail = await adminAudit.SearchAsync(searchTerm: dualOfficerEmail);
        var singleEmailHit = Assert.Single(byDualEmail);
        Assert.Equal(otherCaseId, singleEmailHit.CyberCaseId);

        var byDualId = await adminAudit.SearchAsync(searchTerm: dualOfficerId.ToString());
        var singleIdHit = Assert.Single(byDualId);
        Assert.Equal(otherCaseId, singleIdHit.CyberCaseId);

        // 6) Historical DB rows remain untouched and HMAC chain stays 100% intact.
        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
        Assert.Equal(4, report.VerifiedSealedCount);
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
