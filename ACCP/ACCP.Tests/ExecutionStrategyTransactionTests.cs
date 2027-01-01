using System.Data.Common;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using ACCP.Application.Auditing;
using ACCP.Application.Cases;
using ACCP.Application.EvidenceManagement;
using ACCP.Application.Notifications;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using ACCP.Web.Pages.Account;
using ACCP.Web.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ACCP.Tests;

/// <summary>
/// Verifies EF Core execution-strategy compliance, rollback, ChangeTracker reset,
/// and commit-indeterminate verifySucceeded idempotency across all fixed manual-transaction paths.
/// Uses SQLite with a custom retrying ExecutionStrategy (RetriesOnFailure = true) to trigger
/// EF Core's user-initiated transaction guard and simulate pre-commit and post-commit transient faults;
/// this does NOT replace isolated SQL Server transient-fault or concurrency integration tests.
/// </summary>
public sealed class ExecutionStrategyTransactionTests
{
    [Fact]
    public async Task UnwrappedBeginTransaction_UnderRetryingExecutionStrategy_ThrowsInvalidOperationException()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await using var tx = await db.Database.BeginTransactionAsync();
            await db.Users.CountAsync();
        });
    }

    [Fact]
    public async Task CaseService_Operations_SucceedUnderRetryingStrategy_AndRecoverWithoutDuplicates()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var notifications = scope.ServiceProvider.GetRequiredService<INotificationService>();
        var service = new CaseService(db, audit, notifications);

        // Pre-commit transient fault during CreateForReporterAsync -> retries cleanly with 1 case & 1 audit.
        fault.ArmFailBeforeCommit(1);
        var created = await service.CreateForReporterAsync(
            new CyberCase
            {
                Title = "Retryable Case",
                Description = "Case created under retrying strategy",
                IncidentType = "Fraud",
                Path = CasePath.FormalReport
            },
            ids.ReporterId);

        Assert.Equal(2, fault.CommitAttemptCount);
        Assert.Equal(1, await db.CyberCases.CountAsync(c => c.Id == created.Id));
        Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseCreated && a.EntityId == created.Id));

        // Commit-indeterminate fault during AssignToOfficerAsync -> verifySucceeded returns true with no duplicate audit/notification.
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        Assert.True(await service.AssignToOfficerAsync(created.Id, ids.Officer1Id, ids.Officer1Email));
        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseAssigned && a.EntityId == created.Id));
        Assert.Equal(1, await db.UserNotifications.CountAsync(n => n.Type == NotificationType.CaseAssigned));

        // Pre-commit fault during UpdateStatusForOfficerAsync -> retries cleanly.
        fault.ResetCounters();
        fault.ArmFailBeforeCommit(1);
        Assert.True(await service.UpdateStatusForOfficerAsync(created.Id, CaseStatus.InProgress, ids.Officer1Id, ids.Officer1Email));
        Assert.Equal(2, fault.CommitAttemptCount);
        Assert.Equal(1, await db.CaseStatusHistories.CountAsync(h => h.NewStatus == CaseStatus.InProgress));

        // Commit-indeterminate fault during UpdateStatusForOfficerAsync -> no duplicate history or audit.
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        Assert.True(await service.UpdateStatusForOfficerAsync(
            created.Id, CaseStatus.Resolved, ids.Officer1Id, ids.Officer1Email,
            "Resolved with full documented rationale."));
        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(1, await db.CaseStatusHistories.CountAsync(h => h.NewStatus == CaseStatus.Resolved));
        Assert.Equal(2, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseStatusChanged));

        // Commit-indeterminate faults on note, messages, and identity disclosure.
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var note = await service.AddInternalNoteForOfficerAsync(created.Id, "Officer note", ids.Officer1Id, ids.Officer1Email);
        Assert.NotNull(note);
        Assert.Equal(1, await db.Set<CaseNote>().CountAsync());

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var reporterMsg = await service.SendMessageByReporterAsync(created.Id, "Reporter msg", ids.ReporterId, ids.ReporterEmail);
        Assert.NotNull(reporterMsg);
        Assert.Equal(1, await db.CaseMessages.CountAsync(m => m.SenderType == MessageSenderType.User));

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var officerMsg = await service.SendMessageByOfficerAsync(created.Id, "Officer msg", ids.Officer1Id, ids.Officer1Email);
        Assert.NotNull(officerMsg);
        Assert.Equal(1, await db.CaseMessages.CountAsync(m => m.SenderType == MessageSenderType.Officer));

        Assert.False(await service.DiscloseReporterIdentityAsync(created.Id, ids.ReporterId));
        Assert.Equal(0, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.ReporterIdentityDisclosed));

        var report = await new AuditIntegrityService(db, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task CaseService_CreateForReporter_CommitIndeterminateFailure_DoesNotDuplicateCase()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var service = new CaseService(
            db,
            scope.ServiceProvider.GetRequiredService<IAuditService>(),
            scope.ServiceProvider.GetRequiredService<INotificationService>());

        fault.ArmFailAfterCommit(1);
        var created = await service.CreateForReporterAsync(
            new CyberCase
            {
                Title = "Indeterminate Commit Case",
                Description = "Must not duplicate",
                IncidentType = "Phishing",
                Path = CasePath.FormalReport
            },
            ids.ReporterId);

        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(1, await db.CyberCases.CountAsync());
        Assert.Equal(created.Id, (await db.CyberCases.SingleAsync()).Id);
        Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseCreated));
    }

    [Fact]
    public async Task CaseStaffRequestService_AllWritePaths_SucceedUnderRetryingStrategy_AndIdempotentOnCommitFailure()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var cyberCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var service = new CaseStaffRequestService(
            db,
            scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>(),
            scope.ServiceProvider.GetRequiredService<INotificationService>(),
            scope.ServiceProvider.GetRequiredService<IAuditService>());

        // Create with pre-commit retry -> 1 request created.
        fault.ArmFailBeforeCommit(1);
        var req1 = await service.CreateForOfficerAsync(
            cyberCase.Id,
            CaseStaffRequestType.TransferAssignment,
            "Workload transfer required for case coverage.",
            ids.Officer1Id,
            ids.Officer1Email);
        Assert.NotNull(req1);
        Assert.Equal(2, fault.CommitAttemptCount);
        Assert.Equal(1, await db.CaseStaffRequests.CountAsync());

        // Cancel with post-commit indeterminate failure -> verifySucceeded returns true, 1 audit.
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        Assert.True(await service.CancelForOfficerAsync(req1.Id, ids.Officer1Id, ids.Officer1Email));
        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseStaffRequestCancelled));

        // Create second request & reject with post-commit indeterminate failure.
        var req2 = await service.CreateForOfficerAsync(
            cyberCase.Id,
            CaseStaffRequestType.AddCollaborator,
            "Need specialist assistance for digital forensics.",
            ids.Officer1Id,
            ids.Officer1Email);
        Assert.NotNull(req2);

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        Assert.True(await service.RejectForAdminAsync(req2.Id, ids.AdminId, ids.AdminEmail, "Insufficient justification provided."));
        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseStaffRequestRejected));

        // Create third request & approve transfer with post-commit indeterminate failure.
        var req3 = await service.CreateForOfficerAsync(
            cyberCase.Id,
            CaseStaffRequestType.TransferAssignment,
            "Transferring assignment to another available officer.",
            ids.Officer1Id,
            ids.Officer1Email);
        Assert.NotNull(req3);

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        Assert.True(await service.ApproveForAdminAsync(
            req3.Id, ids.Officer2Id, ids.AdminId, ids.AdminEmail, "Approved transfer."));
        Assert.Equal(1, fault.CommitAttemptCount);
        var updatedCase = await db.CyberCases.AsNoTracking().SingleAsync(c => c.Id == cyberCase.Id);
        Assert.Equal(ids.Officer2Id, updatedCase.AssignedOfficerId);
        Assert.Equal(1, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseStaffRequestApproved));
    }

    [Fact]
    public async Task CaseReopeningService_ReopenAsync_RetriesPreCommit_AndIdempotentOnCommitFailure()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        var case1 = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email, CaseStatus.Closed);
        var case2 = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email, CaseStatus.Resolved);

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var service = new CaseReopeningService(
            db,
            scope.ServiceProvider.GetRequiredService<IAuditService>(),
            scope.ServiceProvider.GetRequiredService<INotificationService>());

        var snapshot1 = new CaseReopeningSnapshot(
            case1.Id, case1.CaseNumber, case1.Status, case1.AssignedOfficerId, case1.AssignedAtUtc, 0);
        var snapshot2 = new CaseReopeningSnapshot(
            case2.Id, case2.CaseNumber, case2.Status, case2.AssignedOfficerId, case2.AssignedAtUtc, 0);

        fault.ArmFailBeforeCommit(1);
        Assert.True(await service.ReopenAsync(
            snapshot1, ids.Officer1Id, ids.AdminId, "New evidence requires reopening this closed case."));
        Assert.Equal(2, fault.CommitAttemptCount);
        Assert.Equal(CaseStatus.InProgress, (await db.CyberCases.AsNoTracking().SingleAsync(c => c.Id == case1.Id)).Status);
        Assert.Equal(1, await db.CaseStatusHistories.CountAsync(h => h.CyberCaseId == case1.Id));

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        Assert.True(await service.ReopenAsync(
            snapshot2, ids.Officer2Id, ids.AdminId, "Reviewing reopened case after appeal submission."));
        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(CaseStatus.InProgress, (await db.CyberCases.AsNoTracking().SingleAsync(c => c.Id == case2.Id)).Status);
        Assert.Equal(1, await db.CaseStatusHistories.CountAsync(h => h.CyberCaseId == case2.Id));
        Assert.Equal(2, await db.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseStatusChanged));
    }

    [Fact]
    public async Task EvidenceService_UploadRevisionAsync_RetriesPreCommit_IdempotentOnCommitFailure_AndCleansUpOnExhaustedFailure()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var cyberCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        var tempRoot = Path.Combine(Path.GetTempPath(), "accp-ev-retry-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var hostEnv = new TestHostEnvironment { ContentRootPath = tempRoot };
            Guid evidenceId;
            await using (var seedScope = env.Services.CreateAsyncScope())
            {
                var seedDb = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
                var evidence = new Evidence
                {
                    Id = Guid.NewGuid(),
                    CyberCaseId = cyberCase.Id,
                    OriginalFileName = "initial.pdf",
                    StorageKey = $"{cyberCase.Id:N}/initial.pdf",
                    ContentType = "application/pdf",
                    Type = EvidenceType.Document,
                    FileSizeBytes = 32,
                    Sha256Hash = new string('a', 64),
                    UploadedAtUtc = DateTime.UtcNow
                };
                seedDb.EvidenceItems.Add(evidence);
                await seedDb.SaveChangesAsync();
                evidenceId = evidence.Id;
            }

            await using var scope = env.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var service = new EvidenceService(
                db, hostEnv, scope.ServiceProvider.GetRequiredService<IAuditService>());

            string ResolvePath(string storageKey) =>
                Path.Combine(tempRoot, "App_Data", "Evidence", storageKey.Replace('/', Path.DirectorySeparatorChar));

            // 1. Pre-commit transient fault -> retries cleanly, file preserved on disk.
            var pdfV2 = "%PDF-1.4\n%revision-v2-payload\n%%EOF\n"u8.ToArray();
            fault.ResetCounters();
            fault.ArmFailBeforeCommit(1);
            var rev1 = await service.UploadRevisionAsync(
                new EvidenceRevisionUploadRequest
                {
                    EvidenceId = evidenceId,
                    OriginalFileName = "updated-v2.pdf",
                    FileSizeBytes = pdfV2.Length,
                    Content = new MemoryStream(pdfV2),
                    ChangeType = EvidenceChangeType.ModifiedVersion,
                    ChangeReason = "Corrected timeline details in document",
                    IsOriginalEvidenceAccessAcknowledged = true
                },
                ids.ReporterId);

            Assert.Equal(2, fault.CommitAttemptCount);
            Assert.Equal(2, rev1.VersionNumber);
            Assert.True(File.Exists(ResolvePath(rev1.StorageKey)));
            Assert.Equal(1, await db.EvidenceRevisions.CountAsync(r => r.Id == rev1.Id));

            // 2. Post-commit indeterminate fault -> verifySucceeded returns committed revision, no duplicate.
            var pdfV3 = "%PDF-1.4\n%revision-v3-payload\n%%EOF\n"u8.ToArray();
            fault.ResetCounters();
            fault.ArmFailAfterCommit(1);
            var rev2 = await service.UploadRevisionAsync(
                new EvidenceRevisionUploadRequest
                {
                    EvidenceId = evidenceId,
                    OriginalFileName = "updated-v3.pdf",
                    FileSizeBytes = pdfV3.Length,
                    Content = new MemoryStream(pdfV3),
                    ChangeType = EvidenceChangeType.ModifiedVersion,
                    ChangeReason = "Added supplemental screenshot details",
                    IsOriginalEvidenceAccessAcknowledged = true
                },
                ids.ReporterId);

            Assert.Equal(1, fault.CommitAttemptCount);
            Assert.Equal(3, rev2.VersionNumber);
            Assert.True(File.Exists(ResolvePath(rev2.StorageKey)));
            Assert.Equal(2, await db.EvidenceRevisions.CountAsync());

            // 3. Exhausted transient failures -> throws and deletes orphaned revision file from disk.
            var pdfV4 = "%PDF-1.4\n%revision-v4-payload\n%%EOF\n"u8.ToArray();
            var filesBeforeFailure = Directory.GetFiles(Path.Combine(tempRoot, "App_Data", "Evidence"), "*", SearchOption.AllDirectories).Length;
            fault.ResetCounters();
            fault.ArmFailBeforeCommit(10);
            await Assert.ThrowsAsync<RetryLimitExceededException>(() =>
                service.UploadRevisionAsync(
                    new EvidenceRevisionUploadRequest
                    {
                        EvidenceId = evidenceId,
                        OriginalFileName = "updated-v4.pdf",
                        FileSizeBytes = pdfV4.Length,
                        Content = new MemoryStream(pdfV4),
                        ChangeType = EvidenceChangeType.ModifiedVersion,
                        ChangeReason = "Failure cleanup verification check",
                        IsOriginalEvidenceAccessAcknowledged = true
                    },
                    ids.ReporterId));

            var filesAfterFailure = Directory.GetFiles(Path.Combine(tempRoot, "App_Data", "Evidence"), "*", SearchOption.AllDirectories).Length;
            Assert.Equal(filesBeforeFailure, filesAfterFailure);
            Assert.Equal(2, await db.EvidenceRevisions.CountAsync());
        }
        finally
        {
            if (Directory.Exists(tempRoot))
                Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public async Task AdminCaseReassignmentService_ReassignAsync_RetriesPreCommit_AndIdempotentOnCommitFailure()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var cyberCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        var auth = env.CreateAdminAuthorization(ids.AdminId, ids.AdminSecurityStamp);
        var service = new AdminCaseReassignmentService(
            auth,
            env.Services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<AdminCaseReassignmentService>.Instance);

        var snapshot1 = await service.GetCaseAsync(cyberCase.Id);
        Assert.NotNull(snapshot1);

        // Pre-commit transient fault -> retries and succeeds cleanly.
        fault.ArmFailBeforeCommit(1);
        var result1 = await service.ReassignAsync(snapshot1, ids.Officer2Id, "Reassigning due to scheduled leave.");
        Assert.True(result1.Succeeded);
        Assert.Equal(2, fault.CommitAttemptCount);

        var snapshot2 = await service.GetCaseAsync(cyberCase.Id);
        Assert.NotNull(snapshot2);
        Assert.Equal(ids.Officer2Id, snapshot2.OfficerId);

        // Post-commit indeterminate fault -> verifySucceeded returns Succeeded without duplicating audit/notifications.
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var result2 = await service.ReassignAsync(snapshot2, ids.Officer1Id, "Returning ownership after leave ended.");
        Assert.True(result2.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        await using var checkScope = env.Services.CreateAsyncScope();
        var checkDb = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        Assert.Equal(ids.Officer1Id, (await checkDb.CyberCases.AsNoTracking().SingleAsync(c => c.Id == cyberCase.Id)).AssignedOfficerId);
        Assert.Equal(2, await checkDb.AuditLogs.CountAsync(a => a.Action == AuditAction.CaseAssignmentTransferred));
    }

    [Fact]
    public async Task EmployeeManagementService_AllOperations_SucceedUnderRetryingStrategy_AndIdempotentWithHmacAudit()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        var auth = env.CreateAdminAuthorization(ids.AdminId, ids.AdminSecurityStamp);
        var service = new EmployeeManagementService(
            auth,
            env.Services.GetRequiredService<IServiceScopeFactory>());

        // 1. CreateOfficerAsync with post-commit indeterminate fault -> verifySucceeded returns Created without duplicate user!
        fault.ArmFailAfterCommit(1);
        var createResult = await service.CreateOfficerAsync(
            "New Officer", "new.officer@example.test", "Str0ng!Pass#2026");
        Assert.True(createResult.Succeeded);
        Assert.NotNull(createResult.EmployeeId);
        Assert.Equal(1, fault.CommitAttemptCount);

        var employeeId = createResult.EmployeeId!.Value;
        await using (var checkScope = env.Services.CreateAsyncScope())
        {
            var checkDb = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            Assert.Equal(1, await checkDb.Users.CountAsync(u => u.Email == "new.officer@example.test"));
            Assert.Equal(1, await checkDb.AuditLogs.CountAsync(a => a.Action == AuditAction.AccountCreated && a.EntityId == employeeId));
        }

        // 2. SetOfficerActiveAsync (deactivate) with pre-commit retry.
        var officers = await service.GetOfficersAsync();
        var summary = officers.Single(o => o.Id == employeeId);
        fault.ResetCounters();
        fault.ArmFailBeforeCommit(1);
        var deactivateResult = await service.SetOfficerActiveAsync(employeeId, false, summary.ConcurrencyToken);
        Assert.True(deactivateResult.Succeeded);
        Assert.Equal(2, fault.CommitAttemptCount);

        // 3. SetOfficerActiveAsync (reactivate) with post-commit indeterminate fault (verified via HMAC-sealed AuditLog!).
        summary = (await service.GetOfficersAsync()).Single(o => o.Id == employeeId);
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var reactivateResult = await service.SetOfficerActiveAsync(employeeId, true, summary.ConcurrencyToken);
        Assert.True(reactivateResult.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        // 4. ChangeOfficerEmailAsync with post-commit indeterminate fault.
        summary = (await service.GetOfficersAsync()).Single(o => o.Id == employeeId);
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var emailResult = await service.ChangeOfficerEmailAsync(
            employeeId, "renamed.officer@example.test", summary.ConcurrencyToken);
        Assert.True(emailResult.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        // 5. ResetOfficerPasswordAsync with post-commit indeterminate fault.
        summary = (await service.GetOfficersAsync()).Single(o => o.Id == employeeId);
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var passwordResult = await service.ResetOfficerPasswordAsync(
            employeeId, "An0ther!Str0ng#2026", summary.ConcurrencyToken);
        Assert.True(passwordResult.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var user = await verifyDb.Users.AsNoTracking().SingleAsync(u => u.Id == employeeId);
        Assert.True(user.IsActive);
        Assert.Equal("renamed.officer@example.test", user.Email);
        Assert.Equal(1, await verifyDb.AuditLogs.CountAsync(a => a.Action == AuditAction.AccountEmailChanged && a.EntityId == employeeId));
        Assert.Equal(1, await verifyDb.AuditLogs.CountAsync(a => a.Action == AuditAction.AccountPasswordReset && a.EntityId == employeeId));

        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task EmployeeTwoFactorResetService_ResetOfficerTwoFactorAsync_RetriesPreCommit_AndIdempotentOnCommitFailure()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        var auth = env.CreateAdminAuthorization(ids.AdminId, ids.AdminSecurityStamp);
        var service = new EmployeeTwoFactorResetService(
            auth,
            env.Services.GetRequiredService<IServiceScopeFactory>());

        string token1;
        string token2;
        await using (var s = env.Services.CreateAsyncScope())
        {
            var db = s.ServiceProvider.GetRequiredService<AccpDbContext>();
            token1 = (await db.Users.AsNoTracking().SingleAsync(u => u.Id == ids.Officer1Id)).ConcurrencyStamp!;
            token2 = (await db.Users.AsNoTracking().SingleAsync(u => u.Id == ids.Officer2Id)).ConcurrencyStamp!;
        }

        // Pre-commit retry on Officer1.
        fault.ArmFailBeforeCommit(1);
        var res1 = await service.ResetOfficerTwoFactorAsync(
            ids.Officer1Id, "Officer replaced authenticator phone.", token1);
        Assert.True(res1.Succeeded);
        Assert.Equal(2, fault.CommitAttemptCount);

        // Post-commit indeterminate fault on Officer2 -> verifySucceeded returns Succeeded, single audit.
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var res2 = await service.ResetOfficerTwoFactorAsync(
            ids.Officer2Id, "Officer lost authenticator device.", token2);
        Assert.True(res2.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        await using var checkScope = env.Services.CreateAsyncScope();
        var checkDb = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        Assert.False((await checkDb.Users.AsNoTracking().SingleAsync(u => u.Id == ids.Officer1Id)).TwoFactorEnabled);
        Assert.False((await checkDb.Users.AsNoTracking().SingleAsync(u => u.Id == ids.Officer2Id)).TwoFactorEnabled);
        Assert.Equal(2, await checkDb.AuditLogs.CountAsync(a => a.Action == AuditAction.TwoFactorDisabled));

        var report = await new AuditIntegrityService(checkDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task ReporterPasswordResetService_ResetPasswordAsync_RetriesPreCommit_AndIdempotentOnCommitFailure()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        var spySender = new SpyPasswordResetEmailSender();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AccountRecovery:PublicBaseUrl"] = "https://wathiq.example.test"
            })
            .Build();

        var service = new ReporterPasswordResetService(
            env.Services.GetRequiredService<IServiceScopeFactory>(),
            spySender,
            env.Services.GetRequiredService<IDataProtectionProvider>(),
            config,
            new TestHostEnvironment(),
            new HttpContextAccessor());

        // 1. Pre-commit transient fault -> retries and succeeds; token becomes single-use.
        await service.RequestResetAsync(ids.ReporterEmail);
        var ticket1 = ExtractTokenFromLink(spySender.Deliveries.Last().ResetLink);

        fault.ArmFailBeforeCommit(1);
        var res1 = await service.ResetPasswordAsync(ticket1, "Reset#Pass1!2026");
        Assert.True(res1.Succeeded);
        Assert.Equal(2, fault.CommitAttemptCount);

        // 2. Post-commit indeterminate fault -> verifySucceeded returns Succeeded without false failure or duplicate audit!
        await service.RequestResetAsync(ids.ReporterEmail);
        var ticket2 = ExtractTokenFromLink(spySender.Deliveries.Last().ResetLink);

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var res2 = await service.ResetPasswordAsync(ticket2, "Reset#Pass2!2026");
        Assert.True(res2.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        await using var checkScope = env.Services.CreateAsyncScope();
        var checkDb = checkScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var userManager = checkScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var reporter = await userManager.FindByIdAsync(ids.ReporterId.ToString());
        Assert.NotNull(reporter);
        Assert.True(await userManager.CheckPasswordAsync(reporter!, "Reset#Pass2!2026"));
        Assert.Equal(2, await checkDb.AuditLogs.CountAsync(a => a.Action == AuditAction.AccountPasswordReset && a.EntityId == ids.ReporterId));

        var report = await new AuditIntegrityService(checkDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task EnableTwoFactorModel_OnPostConfirmAsync_RollsBackWrongCode_AndPreservesRecoveryCodesOnCommitIndeterminate()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync(adminTwoFactorEnabled: false);

        // Prepare an enrollment cookie for the Admin in EnrollmentOnly mode.
        var protector = env.Services.GetRequiredService<IDataProtectionProvider>();
        var enrollmentKey = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"; // valid Base32 key

        await using var scope = env.Services.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<AccpDbContext>();
        var userManager = sp.GetRequiredService<UserManager<ApplicationUser>>();
        var store = sp.GetRequiredService<IUserStore<ApplicationUser>>();
        var audit = sp.GetRequiredService<IAuditService>();
        var signInSpy = new TrackingAuthenticationService();
        var httpContext = BuildEnrollmentHttpContext(sp, protector, signInSpy, ids.AdminId, ids.AdminSecurityStamp, enrollmentKey);

        var signInManager = new SignInManager<ApplicationUser>(
            userManager,
            new HttpContextAccessor { HttpContext = httpContext },
            sp.GetRequiredService<IUserClaimsPrincipalFactory<ApplicationUser>>(),
            sp.GetRequiredService<IOptions<IdentityOptions>>(),
            NullLogger<SignInManager<ApplicationUser>>.Instance,
            sp.GetRequiredService<IAuthenticationSchemeProvider>(),
            sp.GetRequiredService<IUserConfirmation<ApplicationUser>>());

        var auth = env.CreateAnonymousAuthorization();
        var pageModel = new EnableTwoFactorModel(
            auth,
            signInManager,
            userManager,
            store,
            db,
            audit,
            NullLogger<EnableTwoFactorModel>.Instance)
        {
            PageContext = new PageContext { HttpContext = httpContext }
        };

        // 1. Wrong code -> transaction rolls back staged key cleanly, AccessFailedCount increments once outside transaction.
        pageModel.Input = new EnableTwoFactorModel.InputModel { Code = "000000" };
        var wrongResult = await pageModel.OnPostConfirmAsync();
        Assert.IsType<PageResult>(wrongResult);
        Assert.False(pageModel.EnrollmentCompleted);
        Assert.Equal(0, signInSpy.SignInCount);
        await using (var verifyWrong = env.Services.CreateAsyncScope())
        {
            var verifyUsers = verifyWrong.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var reloaded = await verifyUsers.FindByIdAsync(ids.AdminId.ToString());
            Assert.NotNull(reloaded);
            Assert.False(reloaded!.TwoFactorEnabled);
            Assert.Equal(1, reloaded.AccessFailedCount);
            Assert.Null(await verifyUsers.GetAuthenticatorKeyAsync(reloaded));
        }

        // 2. Valid TOTP code with commit-indeterminate failure -> verifySucceeded returns true,
        // preserves exact 10 recovery codes, writes single audit, signs in once outside transaction.
        var validCode = ComputeCurrentTotpCode(enrollmentKey);
        pageModel.ModelState.Clear();
        pageModel.Input = new EnableTwoFactorModel.InputModel { Code = validCode };
        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);

        var okResult = await pageModel.OnPostConfirmAsync();
        Assert.IsType<PageResult>(okResult);
        Assert.True(pageModel.EnrollmentCompleted);
        Assert.True(pageModel.TwoFactorEnabled);
        Assert.True(pageModel.SignedInAfterEnrollment);
        Assert.Equal("/admin/employees", pageModel.ContinueUrl);
        Assert.Equal(10, pageModel.RecoveryCodes.Count);
        Assert.Equal(1, fault.CommitAttemptCount);
        Assert.Equal(1, signInSpy.SignInCount);

        await using var verifyOk = env.Services.CreateAsyncScope();
        var verifyDb = verifyOk.ServiceProvider.GetRequiredService<AccpDbContext>();
        var adminAfter = await verifyDb.Users.AsNoTracking().SingleAsync(u => u.Id == ids.AdminId);
        Assert.True(adminAfter.TwoFactorEnabled);
        Assert.Equal(0, adminAfter.AccessFailedCount);
        Assert.Equal(1, await verifyDb.AuditLogs.CountAsync(a => a.Action == AuditAction.TwoFactorEnabled && a.EntityId == ids.AdminId));

        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
        var auditEntry = await verifyDb.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == AuditAction.TwoFactorEnabled && a.EntityId == ids.AdminId);
        Assert.StartsWith("hc1:", auditEntry.CorrelationId);
        Assert.Contains("t2fa-0042", auditEntry.CorrelationId);
        Assert.True(auditEntry.CorrelationId!.Length <= 100);
    }

    [Fact]
    public async Task Rollback_WithClearChangeTrackerBeforeAttemptFalse_RevertsStagedMutationsAndDetachesNewEntities()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var seededCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        Guid existingNotificationId;
        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var seedDb = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var notif = new UserNotification
            {
                Id = Guid.NewGuid(),
                RecipientUserId = ids.ReporterId,
                CyberCaseId = seededCase.Id,
                Type = NotificationType.CaseAssigned,
                Title = "Existing",
                Message = "Must survive rollback",
                CreatedAtUtc = DateTime.UtcNow
            };
            seedDb.UserNotifications.Add(notif);
            await seedDb.SaveChangesAsync();
            existingNotificationId = notif.Id;
        }

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        // Pre-track the case as Unchanged before the transaction (matching CaseService callers).
        var trackedCase = await db.CyberCases.SingleAsync(c => c.Id == seededCase.Id);
        var originalTitle = trackedCase.Title;

        var result = await db.ExecuteInRetryableTransactionAsync<bool>(
            isolationLevel: null,
            async ct =>
            {
                // Stage three kinds of tracked mutations before returning Rollback:
                // 1) Modify a pre-existing tracked entity.
                trackedCase.Title = "Leaked Rolled-Back Title";

                // 2) Add a brand-new entity.
                db.Set<CaseNote>().Add(new CaseNote
                {
                    Id = Guid.NewGuid(),
                    CyberCaseId = seededCase.Id,
                    Content = "Leaked note",
                    OfficerId = ids.Officer1Id,
                    OfficerEmail = ids.Officer1Email,
                    CreatedAtUtc = DateTime.UtcNow
                });

                // 3) Load and mark another entity as Deleted.
                var loadedNotif = await db.UserNotifications.SingleAsync(n => n.Id == existingNotificationId, ct);
                db.UserNotifications.Remove(loadedNotif);

                return TransactionOutcome<bool>.Rollback(false);
            },
            _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
            clearChangeTrackerBeforeAttempt: false);

        Assert.False(result);

        // SaveChanges outside the rolled-back transaction must persist ZERO leaked changes.
        var saved = await db.SaveChangesAsync();
        Assert.Equal(0, saved);

        // Pre-existing entity remains cleanly tracked with its original value.
        Assert.Equal(EntityState.Unchanged, db.Entry(trackedCase).State);
        Assert.Equal(originalTitle, trackedCase.Title);

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        Assert.Equal(originalTitle, (await verifyDb.CyberCases.AsNoTracking().SingleAsync(c => c.Id == seededCase.Id)).Title);
        Assert.Equal(0, await verifyDb.Set<CaseNote>().CountAsync());
        Assert.True(await verifyDb.UserNotifications.AsNoTracking().AnyAsync(n => n.Id == existingNotificationId));
    }

    [Fact]
    public async Task Rollback_AfterSaveChangesInsideCallback_RestoresTrackedValuesAndStates_IncludingDetached()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var seededCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        Guid existingNotificationId;
        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var seedDb = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var notif = new UserNotification
            {
                Id = Guid.NewGuid(),
                RecipientUserId = ids.ReporterId,
                CyberCaseId = seededCase.Id,
                Type = NotificationType.CaseAssigned,
                Title = "Existing Before Tx",
                Message = "Must survive rollback after SaveChanges",
                CreatedAtUtc = DateTime.UtcNow
            };
            seedDb.UserNotifications.Add(notif);
            await seedDb.SaveChangesAsync();
            existingNotificationId = notif.Id;
        }

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        // Pre-track BOTH entities as Unchanged before the transaction starts.
        var trackedCase = await db.CyberCases.SingleAsync(c => c.Id == seededCase.Id);
        var trackedNotif = await db.UserNotifications.SingleAsync(n => n.Id == existingNotificationId);
        var originalTitle = trackedCase.Title;
        var originalStatus = trackedCase.Status;
        var originalNotifMessage = trackedNotif.Message;
        CaseNote? addedNote = null;

        var result = await db.ExecuteInRetryableTransactionAsync<bool>(
            isolationLevel: null,
            async ct =>
            {
                // 1) Mutate pre-tracked entity and call SaveChanges INSIDE the transaction
                //    so EF Core AcceptAllChanges transitions it back to Unchanged with uncommitted values!
                trackedCase.Title = "Uncommitted Title After SaveChanges";
                trackedCase.Status = CaseStatus.InProgress;

                // 2) Delete pre-tracked entity and call SaveChanges INSIDE the transaction
                //    so EF Core AcceptAllChanges transitions it to Detached!
                db.UserNotifications.Remove(trackedNotif);

                // 3) Add a new entity (and link it via navigation) then SaveChanges INSIDE the transaction
                //    so it also transitions from Added to Unchanged!
                addedNote = new CaseNote
                {
                    Id = Guid.NewGuid(),
                    CyberCaseId = seededCase.Id,
                    Content = "Uncommitted Note After SaveChanges",
                    OfficerId = ids.Officer1Id,
                    OfficerEmail = ids.Officer1Email,
                    CreatedAtUtc = DateTime.UtcNow
                };
                db.Set<CaseNote>().Add(addedNote);
                trackedCase.InternalNotes.Add(addedNote);

                await db.SaveChangesAsync(ct);

                // Confirm EF Core actually transitioned all three before we roll back.
                Assert.Equal(EntityState.Unchanged, db.Entry(trackedCase).State);
                Assert.Equal(EntityState.Detached, db.Entry(trackedNotif).State);
                Assert.Equal(EntityState.Unchanged, db.Entry(addedNote).State);

                return TransactionOutcome<bool>.Rollback(false);
            },
            _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
            clearChangeTrackerBeforeAttempt: false);

        Assert.False(result);

        // Pre-tracked modified entity must have BOTH CLR value and OriginalValues restored to pre-tx state.
        Assert.Equal(EntityState.Unchanged, db.Entry(trackedCase).State);
        Assert.Equal(originalTitle, trackedCase.Title);
        Assert.Equal(originalStatus, trackedCase.Status);
        Assert.Equal(originalTitle, db.Entry(trackedCase).OriginalValues.GetValue<string>(nameof(CyberCase.Title)));
        Assert.DoesNotContain(addedNote!, trackedCase.InternalNotes);

        // Pre-tracked deleted entity (which became Detached after SaveChanges) must be restored cleanly.
        Assert.Equal(EntityState.Unchanged, db.Entry(trackedNotif).State);
        Assert.Equal(originalNotifMessage, trackedNotif.Message);

        // Newly added entity must be Detached so it cannot leak later.
        Assert.Equal(EntityState.Detached, db.Entry(addedNote!).State);

        // A later SaveChanges outside the rolled-back transaction must NOT persist any rolled-back value!
        var leakedWrites = await db.SaveChangesAsync();
        Assert.Equal(0, leakedWrites);

        // Even after mutating an unrelated property and saving, the rolled-back status/title must NOT leak.
        trackedNotif.IsRead = true;
        var validWrites = await db.SaveChangesAsync();
        Assert.Equal(1, validWrites);

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var dbCase = await verifyDb.CyberCases.AsNoTracking().SingleAsync(c => c.Id == seededCase.Id);
        Assert.Equal(originalTitle, dbCase.Title);
        Assert.Equal(originalStatus, dbCase.Status);
        Assert.Equal(0, await verifyDb.Set<CaseNote>().CountAsync());
        var dbNotif = await verifyDb.UserNotifications.AsNoTracking().SingleAsync(n => n.Id == existingNotificationId);
        Assert.True(dbNotif.IsRead);
        Assert.Equal(originalNotifMessage, dbNotif.Message);
    }

    [Fact]
    public async Task Rollback_PreExistingModifiedEntity_RestoresCurrentValuesOriginalValuesAndIsModifiedFlags()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var seededCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        var trackedCase = await db.CyberCases.SingleAsync(c => c.Id == seededCase.Id);
        var originalTitle = trackedCase.Title;
        var originalDescription = trackedCase.Description;

        // Modify ONLY Title before entering the transaction (so EntityState == Modified,
        // Title.IsModified == true, Description.IsModified == false).
        const string preAttemptTitle = "Pre-Attempt Intentional Title Edit";
        trackedCase.Title = preAttemptTitle;
        db.ChangeTracker.DetectChanges();
        Assert.Equal(EntityState.Modified, db.Entry(trackedCase).State);
        Assert.True(db.Entry(trackedCase).Property(c => c.Title).IsModified);
        Assert.False(db.Entry(trackedCase).Property(c => c.Description).IsModified);

        var result = await db.ExecuteInRetryableTransactionAsync<bool>(
            isolationLevel: null,
            async ct =>
            {
                // Further mutate Title AND Description, then SaveChanges inside the transaction
                // so EF Core AcceptAllChanges overwrites OriginalValues and clears IsModified!
                trackedCase.Title = "Inside-Tx Rolled-Back Title";
                trackedCase.Description = "Inside-Tx Rolled-Back Description";
                await db.SaveChangesAsync(ct);

                Assert.Equal(EntityState.Unchanged, db.Entry(trackedCase).State);
                Assert.False(db.Entry(trackedCase).Property(c => c.Title).IsModified);
                Assert.False(db.Entry(trackedCase).Property(c => c.Description).IsModified);

                return TransactionOutcome<bool>.Rollback(false);
            },
            _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
            clearChangeTrackerBeforeAttempt: false);

        Assert.False(result);

        // Verify exact restoration of EntityState, CurrentValues, OriginalValues, and per-property IsModified!
        var entry = db.Entry(trackedCase);
        Assert.Equal(EntityState.Modified, entry.State);
        Assert.Equal(preAttemptTitle, trackedCase.Title);
        Assert.Equal(preAttemptTitle, entry.CurrentValues.GetValue<string>(nameof(CyberCase.Title)));
        Assert.Equal(originalTitle, entry.OriginalValues.GetValue<string>(nameof(CyberCase.Title)));
        Assert.True(entry.Property(c => c.Title).IsModified);

        Assert.Equal(originalDescription, trackedCase.Description);
        Assert.Equal(originalDescription, entry.CurrentValues.GetValue<string>(nameof(CyberCase.Description)));
        Assert.Equal(originalDescription, entry.OriginalValues.GetValue<string>(nameof(CyberCase.Description)));
        Assert.False(entry.Property(c => c.Description).IsModified);

        // Subsequent SaveChanges outside the transaction must persist ONLY the pre-attempt Title edit,
        // never the rolled-back Title or Description!
        var persisted = await db.SaveChangesAsync();
        Assert.Equal(1, persisted);

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var finalCase = await verifyDb.CyberCases.AsNoTracking().SingleAsync(c => c.Id == seededCase.Id);
        Assert.Equal(preAttemptTitle, finalCase.Title);
        Assert.Equal(originalDescription, finalCase.Description);
    }

    [Fact]
    public async Task Rollback_PreExistingRelationshipsChangedOrRemoved_RestoresNavigationAndForeignKeys()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var caseA = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);
        var caseB = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        Guid noteToReparentId;
        Guid noteToRemoveId;
        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var seedDb = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var note1 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Existing note 1",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = DateTime.UtcNow
            };
            var note2 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Existing note 2",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = DateTime.UtcNow
            };
            seedDb.Set<CaseNote>().AddRange(note1, note2);
            await seedDb.SaveChangesAsync();
            noteToReparentId = note1.Id;
            noteToRemoveId = note2.Id;
        }

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        // Pre-load both cases WITH their InternalNotes collection navigations.
        var trackedCaseA = await db.CyberCases
            .Include(c => c.InternalNotes)
            .SingleAsync(c => c.Id == caseA.Id);
        var trackedCaseB = await db.CyberCases
            .Include(c => c.InternalNotes)
            .SingleAsync(c => c.Id == caseB.Id);

        var noteToReparent = trackedCaseA.InternalNotes.Single(n => n.Id == noteToReparentId);
        var noteToRemove = trackedCaseA.InternalNotes.Single(n => n.Id == noteToRemoveId);

        var result = await db.ExecuteInRetryableTransactionAsync<bool>(
            isolationLevel: null,
            async ct =>
            {
                // 1) Re-parent an existing related entity from caseA to caseB.
                trackedCaseA.InternalNotes.Remove(noteToReparent);
                noteToReparent.CyberCaseId = trackedCaseB.Id;
                noteToReparent.CyberCase = trackedCaseB;
                trackedCaseB.InternalNotes.Add(noteToReparent);

                // 2) Remove another existing related entity from caseA and delete it.
                trackedCaseA.InternalNotes.Remove(noteToRemove);
                db.Set<CaseNote>().Remove(noteToRemove);

                await db.SaveChangesAsync(ct);

                Assert.Empty(trackedCaseA.InternalNotes);
                Assert.Contains(noteToReparent, trackedCaseB.InternalNotes);
                Assert.Equal(EntityState.Detached, db.Entry(noteToRemove).State);

                return TransactionOutcome<bool>.Rollback(false);
            },
            _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
            clearChangeTrackerBeforeAttempt: false);

        Assert.False(result);

        // Both pre-existing relationships must be fully restored in memory and ChangeTracker!
        Assert.Equal(2, trackedCaseA.InternalNotes.Count);
        Assert.Contains(noteToReparent, trackedCaseA.InternalNotes);
        Assert.Contains(noteToRemove, trackedCaseA.InternalNotes);
        Assert.Empty(trackedCaseB.InternalNotes);

        Assert.Equal(caseA.Id, noteToReparent.CyberCaseId);
        Assert.Same(trackedCaseA, noteToReparent.CyberCase);
        Assert.Equal(EntityState.Unchanged, db.Entry(noteToReparent).State);
        Assert.Equal(caseA.Id, db.Entry(noteToReparent).OriginalValues.GetValue<Guid>(nameof(CaseNote.CyberCaseId)));

        Assert.Equal(caseA.Id, noteToRemove.CyberCaseId);
        Assert.Same(trackedCaseA, noteToRemove.CyberCase);
        Assert.Equal(EntityState.Unchanged, db.Entry(noteToRemove).State);
        Assert.Equal(caseA.Id, db.Entry(noteToRemove).OriginalValues.GetValue<Guid>(nameof(CaseNote.CyberCaseId)));

        // SaveChanges outside the transaction must persist ZERO unintended relationship changes.
        Assert.Equal(0, await db.SaveChangesAsync());

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var dbNotes = await verifyDb.Set<CaseNote>().AsNoTracking().ToListAsync();
        Assert.Equal(2, dbNotes.Count);
        Assert.All(dbNotes, note => Assert.Equal(caseA.Id, note.CyberCaseId));
    }

    [Fact]
    public async Task Rollback_RelationshipFixupWithoutInclude_IsLoadedFalse_RestoresGraphAndSurvivesDetectChangesAndSaveChanges()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var caseA = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);
        var caseB = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);
        var caseC = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        Guid noteToReparentId;
        Guid noteToRemoveId;
        Guid noteOnUnloadedCaseId;
        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var seedDb = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var note1 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Fixup note 1",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = DateTime.UtcNow
            };
            var note2 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Fixup note 2",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = DateTime.UtcNow
            };
            var note3 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseC.Id,
                Content = "Unloaded principal note 3",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = DateTime.UtcNow
            };
            seedDb.Set<CaseNote>().AddRange(note1, note2, note3);
            await seedDb.SaveChangesAsync();
            noteToReparentId = note1.Id;
            noteToRemoveId = note2.Id;
            noteOnUnloadedCaseId = note3.Id;
        }

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        // Load principals and dependents via SEPARATE queries WITHOUT Include(...)
        // so collection navigations are populated strictly by EF Core relationship fixup (IsLoaded == false)
        // and noteOnUnloadedCase.CyberCase starts unloaded (Reference.IsLoaded == false).
        var trackedCaseA = await db.CyberCases.SingleAsync(c => c.Id == caseA.Id);
        var trackedCaseB = await db.CyberCases.SingleAsync(c => c.Id == caseB.Id);
        var noteToReparent = await db.Set<CaseNote>().SingleAsync(n => n.Id == noteToReparentId);
        var noteToRemove = await db.Set<CaseNote>().SingleAsync(n => n.Id == noteToRemoveId);
        var noteOnUnloadedCase = await db.Set<CaseNote>().SingleAsync(n => n.Id == noteOnUnloadedCaseId);

        Assert.False(db.Entry(trackedCaseA).Collection(c => c.InternalNotes).IsLoaded);
        Assert.False(db.Entry(trackedCaseB).Collection(c => c.InternalNotes).IsLoaded);
        Assert.False(db.Entry(noteOnUnloadedCase).Reference(n => n.CyberCase).IsLoaded);
        Assert.Null(noteOnUnloadedCase.CyberCase);

        Assert.Equal(2, trackedCaseA.InternalNotes.Count);
        Assert.Empty(trackedCaseB.InternalNotes);
        Assert.Same(trackedCaseA, noteToReparent.CyberCase);
        Assert.Same(trackedCaseA, noteToRemove.CyberCase);

        CaseNote? addedInsideTransaction = null;

        var result = await db.ExecuteInRetryableTransactionAsync<bool>(
            isolationLevel: null,
            async ct =>
            {
                // 1) Re-parent an existing fixup-linked entity from caseA to caseB.
                trackedCaseA.InternalNotes.Remove(noteToReparent);
                noteToReparent.CyberCaseId = trackedCaseB.Id;
                noteToReparent.CyberCase = trackedCaseB;
                trackedCaseB.InternalNotes.Add(noteToReparent);

                // 2) Remove and delete a second fixup-linked entity.
                trackedCaseA.InternalNotes.Remove(noteToRemove);
                db.Set<CaseNote>().Remove(noteToRemove);

                // 3) Re-parent the note whose reference started unloaded (IsLoaded == false) to caseB.
                noteOnUnloadedCase.CyberCaseId = trackedCaseB.Id;
                noteOnUnloadedCase.CyberCase = trackedCaseB;
                trackedCaseB.InternalNotes.Add(noteOnUnloadedCase);

                // 4) Stage and save a brand-new note linked to caseB.
                addedInsideTransaction = new CaseNote
                {
                    Id = Guid.NewGuid(),
                    CyberCaseId = trackedCaseB.Id,
                    CyberCase = trackedCaseB,
                    Content = "Rolled-back new note",
                    OfficerId = ids.Officer1Id,
                    OfficerEmail = ids.Officer1Email,
                    CreatedAtUtc = DateTime.UtcNow
                };
                trackedCaseB.InternalNotes.Add(addedInsideTransaction);
                db.Set<CaseNote>().Add(addedInsideTransaction);

                await db.SaveChangesAsync(ct);

                Assert.Empty(trackedCaseA.InternalNotes);
                Assert.Equal(3, trackedCaseB.InternalNotes.Count);
                Assert.Equal(EntityState.Detached, db.Entry(noteToRemove).State);
                Assert.Equal(EntityState.Unchanged, db.Entry(addedInsideTransaction).State);

                return TransactionOutcome<bool>.Rollback(false);
            },
            _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
            clearChangeTrackerBeforeAttempt: false);

        Assert.False(result);
        Assert.NotNull(addedInsideTransaction);

        // Verify FKs, references, collections, and IsLoaded flags immediately after rollback.
        Assert.Equal(caseA.Id, noteToReparent.CyberCaseId);
        Assert.Same(trackedCaseA, noteToReparent.CyberCase);
        Assert.Equal(caseA.Id, noteToRemove.CyberCaseId);
        Assert.Same(trackedCaseA, noteToRemove.CyberCase);
        Assert.Equal(caseC.Id, noteOnUnloadedCase.CyberCaseId);
        Assert.Null(noteOnUnloadedCase.CyberCase);

        Assert.Equal(2, trackedCaseA.InternalNotes.Count);
        Assert.Contains(noteToReparent, trackedCaseA.InternalNotes);
        Assert.Contains(noteToRemove, trackedCaseA.InternalNotes);
        Assert.Empty(trackedCaseB.InternalNotes);
        Assert.Equal(EntityState.Detached, db.Entry(addedInsideTransaction!).State);

        Assert.False(db.Entry(trackedCaseA).Collection(c => c.InternalNotes).IsLoaded);
        Assert.False(db.Entry(trackedCaseB).Collection(c => c.InternalNotes).IsLoaded);
        Assert.False(db.Entry(noteOnUnloadedCase).Reference(n => n.CyberCase).IsLoaded);

        // Explicitly run DetectChanges() and verify EF Core does NOT re-dirty any entity
        // or overwrite restored FKs from stale internal relationship snapshots!
        db.ChangeTracker.DetectChanges();

        Assert.Equal(5, db.ChangeTracker.Entries().Count());
        Assert.All(db.ChangeTracker.Entries(), e => Assert.Equal(EntityState.Unchanged, e.State));
        Assert.Equal(caseA.Id, noteToReparent.CyberCaseId);
        Assert.Same(trackedCaseA, noteToReparent.CyberCase);
        Assert.Equal(caseA.Id, noteToRemove.CyberCaseId);
        Assert.Same(trackedCaseA, noteToRemove.CyberCase);
        Assert.Equal(caseC.Id, noteOnUnloadedCase.CyberCaseId);
        Assert.Null(noteOnUnloadedCase.CyberCase);
        Assert.Equal(2, trackedCaseA.InternalNotes.Count);
        Assert.Empty(trackedCaseB.InternalNotes);

        // Subsequent SaveChanges outside the transaction must persist ZERO changes!
        Assert.Equal(0, await db.SaveChangesAsync());

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var dbNotes = await verifyDb.Set<CaseNote>().AsNoTracking().ToListAsync();
        Assert.Equal(3, dbNotes.Count);
        Assert.Equal(caseA.Id, dbNotes.Single(n => n.Id == noteToReparentId).CyberCaseId);
        Assert.Equal(caseA.Id, dbNotes.Single(n => n.Id == noteToRemoveId).CyberCaseId);
        Assert.Equal(caseC.Id, dbNotes.Single(n => n.Id == noteOnUnloadedCaseId).CyberCaseId);
    }

    [Fact]
    public async Task Rollback_OrderedListNavigation_RestoresExactOriginalSequenceAfterRollbackDetectChangesAndSaveChanges()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var caseA = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);
        var caseB = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        Guid note1Id;
        Guid note2Id;
        Guid note3Id;
        await using (var seedScope = env.Services.CreateAsyncScope())
        {
            var seedDb = seedScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var t0 = DateTime.UtcNow.AddMinutes(-3);
            var n1 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Ordered note 1 (first)",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = t0
            };
            var n2 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Ordered note 2 (kept middle)",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = t0.AddMinutes(1)
            };
            var n3 = new CaseNote
            {
                Id = Guid.NewGuid(),
                CyberCaseId = caseA.Id,
                Content = "Ordered note 3 (last)",
                OfficerId = ids.Officer1Id,
                OfficerEmail = ids.Officer1Email,
                CreatedAtUtc = t0.AddMinutes(2)
            };
            seedDb.Set<CaseNote>().AddRange(n1, n2, n3);
            await seedDb.SaveChangesAsync();
            note1Id = n1.Id;
            note2Id = n2.Id;
            note3Id = n3.Id;
        }

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();

        // Load tracked cases and 3 notes in an explicit ordered sequence [note1, note2, note3]
        // (InternalNotes is a List<CaseNote>, an ordered IList collection).
        var trackedCaseA = await db.CyberCases.SingleAsync(c => c.Id == caseA.Id);
        var trackedCaseB = await db.CyberCases.SingleAsync(c => c.Id == caseB.Id);
        var note1 = await db.Set<CaseNote>().SingleAsync(n => n.Id == note1Id);
        var note2 = await db.Set<CaseNote>().SingleAsync(n => n.Id == note2Id);
        var note3 = await db.Set<CaseNote>().SingleAsync(n => n.Id == note3Id);

        Assert.IsAssignableFrom<IList<CaseNote>>(trackedCaseA.InternalNotes);
        var originalOrder = trackedCaseA.InternalNotes.ToList();
        Assert.Equal([note1, note2, note3], originalOrder);

        var result = await db.ExecuteInRetryableTransactionAsync<bool>(
            isolationLevel: null,
            async ct =>
            {
                // Move index 0 (note1) to caseB, keep index 1 (note2) in place, and delete index 2 (note3).
                trackedCaseA.InternalNotes.Remove(note1);
                note1.CyberCaseId = trackedCaseB.Id;
                note1.CyberCase = trackedCaseB;
                trackedCaseB.InternalNotes.Add(note1);

                trackedCaseA.InternalNotes.Remove(note3);
                db.Set<CaseNote>().Remove(note3);

                await db.SaveChangesAsync(ct);

                Assert.Equal([note2], trackedCaseA.InternalNotes.ToList());
                Assert.Equal([note1], trackedCaseB.InternalNotes.ToList());
                Assert.Equal(EntityState.Detached, db.Entry(note3).State);

                return TransactionOutcome<bool>.Rollback(false);
            },
            _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
            clearChangeTrackerBeforeAttempt: false);

        Assert.False(result);

        // 1) Immediately after rollback: exact original List sequence [note1, note2, note3] is restored!
        Assert.True(originalOrder.SequenceEqual(trackedCaseA.InternalNotes));
        Assert.Empty(trackedCaseB.InternalNotes);
        Assert.Equal(caseA.Id, note1.CyberCaseId);
        Assert.Same(trackedCaseA, note1.CyberCase);
        Assert.Equal(caseA.Id, note3.CyberCaseId);
        Assert.Same(trackedCaseA, note3.CyberCase);

        // 2) After DetectChanges(): order and Unchanged state remain exact!
        db.ChangeTracker.DetectChanges();
        Assert.True(originalOrder.SequenceEqual(trackedCaseA.InternalNotes));
        Assert.Empty(trackedCaseB.InternalNotes);
        Assert.All(db.ChangeTracker.Entries(), e => Assert.Equal(EntityState.Unchanged, e.State));

        // 3) After SaveChanges(): zero leaked writes and exact sequence preserved!
        Assert.Equal(0, await db.SaveChangesAsync());
        Assert.True(originalOrder.SequenceEqual(trackedCaseA.InternalNotes));

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var dbNotes = await verifyDb.Set<CaseNote>().AsNoTracking().ToListAsync();
        Assert.Equal(3, dbNotes.Count);
        Assert.All(dbNotes, n => Assert.Equal(caseA.Id, n.CyberCaseId));
    }

    [Fact]
    public async Task ExceptionAfterSaveChangesInsideCallback_RetriesCleanlyOnTransientFault_AndClearsTrackerOnNonRetryableFault()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var seededCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);
        var originalTitle = seededCase.Title;

        // Part A: Transient exception thrown AFTER SaveChangesAsync inside callback ->
        // ExecutionStrategy rolls back Attempt 1, clears ChangeTracker, and retries cleanly on Attempt 2.
        await using (var retryScope = env.Services.CreateAsyncScope())
        {
            var db = retryScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var attempts = 0;

            var committed = await db.ExecuteInRetryableTransactionAsync<bool>(
                isolationLevel: null,
                async ct =>
                {
                    attempts++;
                    Assert.Empty(db.ChangeTracker.Entries());

                    var loadedCase = await db.CyberCases.SingleAsync(c => c.Id == seededCase.Id, ct);
                    Assert.Equal(originalTitle, loadedCase.Title);
                    Assert.Equal(0, await db.Set<CaseNote>().CountAsync(ct));

                    if (attempts == 1)
                    {
                        loadedCase.Title = "Attempt 1 uncommitted title";
                        db.Set<CaseNote>().Add(new CaseNote
                        {
                            Id = Guid.NewGuid(),
                            CyberCaseId = seededCase.Id,
                            Content = "Attempt 1 uncommitted note",
                            OfficerId = ids.Officer1Id,
                            OfficerEmail = ids.Officer1Email,
                            CreatedAtUtc = DateTime.UtcNow
                        });

                        await db.SaveChangesAsync(ct);
                        Assert.Equal(EntityState.Unchanged, db.Entry(loadedCase).State);

                        throw new SimulatedTransientDbException();
                    }

                    loadedCase.Title = "Attempt 2 committed title";
                    db.Set<CaseNote>().Add(new CaseNote
                    {
                        Id = Guid.NewGuid(),
                        CyberCaseId = seededCase.Id,
                        Content = "Attempt 2 committed note",
                        OfficerId = ids.Officer1Id,
                        OfficerEmail = ids.Officer1Email,
                        CreatedAtUtc = DateTime.UtcNow
                    });

                    await db.SaveChangesAsync(ct);
                    return TransactionOutcome<bool>.Commit(true);
                },
                _ => Task.FromResult(new ExecutionResult<bool>(false, false)));

            Assert.True(committed);
            Assert.Equal(2, attempts);
        }

        await using (var verifyRetryScope = env.Services.CreateAsyncScope())
        {
            var verifyDb = verifyRetryScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var finalCase = await verifyDb.CyberCases.AsNoTracking().SingleAsync(c => c.Id == seededCase.Id);
            Assert.Equal("Attempt 2 committed title", finalCase.Title);

            var notes = await verifyDb.Set<CaseNote>().AsNoTracking().ToListAsync();
            var onlyNote = Assert.Single(notes);
            Assert.Equal("Attempt 2 committed note", onlyNote.Content);
        }

        // Part B: Non-retryable exception thrown AFTER SaveChangesAsync inside callback (with clearChangeTrackerBeforeAttempt: false) ->
        // transaction rolls back, ChangeTracker is cleared so later DetectChanges/SaveChanges leaks nothing!
        await using (var failScope = env.Services.CreateAsyncScope())
        {
            var db = failScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var trackedCase = await db.CyberCases.SingleAsync(c => c.Id == seededCase.Id);
            var attempts = 0;

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.ExecuteInRetryableTransactionAsync<bool>(
                    isolationLevel: null,
                    async ct =>
                    {
                        attempts++;
                        trackedCase.Title = "Non-retryable uncommitted title";
                        db.Set<CaseNote>().Add(new CaseNote
                        {
                            Id = Guid.NewGuid(),
                            CyberCaseId = seededCase.Id,
                            Content = "Non-retryable uncommitted note",
                            OfficerId = ids.Officer1Id,
                            OfficerEmail = ids.Officer1Email,
                            CreatedAtUtc = DateTime.UtcNow
                        });

                        await db.SaveChangesAsync(ct);
                        throw new InvalidOperationException("Simulated non-retryable domain error.");
                    },
                    _ => Task.FromResult(new ExecutionResult<bool>(false, false)),
                    clearChangeTrackerBeforeAttempt: false));

            Assert.Equal(1, attempts);
            Assert.Empty(db.ChangeTracker.Entries());

            db.ChangeTracker.DetectChanges();
            Assert.Equal(0, await db.SaveChangesAsync());
        }

        await using (var verifyFailScope = env.Services.CreateAsyncScope())
        {
            var verifyDb = verifyFailScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var finalCase = await verifyDb.CyberCases.AsNoTracking().SingleAsync(c => c.Id == seededCase.Id);
            Assert.Equal("Attempt 2 committed title", finalCase.Title);
            Assert.Equal(1, await verifyDb.Set<CaseNote>().CountAsync());
        }
    }

    [Fact]
    public async Task OperationCorrelationKey_PreservesHttpTraceId_FitsAuditHashChainLimit_AndMatchesHasCommittedAudit()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();

        var traceSamples = new[]
        {
            (Input: (string?)"req-0042", ExpectedTail: "req-0042"),
            (Input: (string?)"0HN8G3K1Q2ABC:00000099", ExpectedTail: "BC:00000099"),
            (Input: (string?)"trace|with|pipe\r\n", ExpectedTail: "e_with_pipe"),
            (Input: (string?)null, ExpectedTail: string.Empty)
        };

        await using var scope = env.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var audit = scope.ServiceProvider.GetRequiredService<IAuditService>();

        foreach (var sample in traceSamples)
        {
            var key = ExecutionStrategyTransactionExtensions.NewOperationCorrelationKey(sample.Input);
            Assert.True(key.Length <= 31, $"Key '{key}' exceeded 31-char AuditHashChain suffix limit.");
            Assert.DoesNotContain('|', key);
            if (!string.IsNullOrEmpty(sample.ExpectedTail))
            {
                Assert.EndsWith(sample.ExpectedTail, key, StringComparison.Ordinal);
            }

            var entry = await audit.WriteAsync(new AuditLogRequest
            {
                Action = AuditAction.AccountPasswordReset,
                ActorUserId = ids.ReporterId,
                ActorRole = IdentityRoles.User,
                EntityType = nameof(ApplicationUser),
                EntityId = ids.ReporterId,
                Description = "Trace correlation verification test.",
                IsSuccessful = true,
                CorrelationId = key
            });

            Assert.StartsWith("hc1:", entry.CorrelationId);
            Assert.True(entry.CorrelationId!.Length <= 100);
            Assert.EndsWith("|" + key, entry.CorrelationId);
            Assert.True(await db.HasCommittedAuditAsync(AuditAction.AccountPasswordReset, ids.ReporterId, key));
        }

        // Verify ReporterPasswordResetService preserves HttpContext.TraceIdentifier tail in sealed audit log.
        var spySender = new SpyPasswordResetEmailSender();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AccountRecovery:PublicBaseUrl"] = "https://wathiq.example.test"
            })
            .Build();
        var httpContext = new DefaultHttpContext { TraceIdentifier = "0HN8G3K1Q2XYZ:00000777" };
        var resetService = new ReporterPasswordResetService(
            env.Services.GetRequiredService<IServiceScopeFactory>(),
            spySender,
            env.Services.GetRequiredService<IDataProtectionProvider>(),
            config,
            new TestHostEnvironment(),
            new HttpContextAccessor { HttpContext = httpContext });

        await resetService.RequestResetAsync(ids.ReporterEmail);
        var ticket = ExtractTokenFromLink(spySender.Deliveries.Last().ResetLink);
        var resetResult = await resetService.ResetPasswordAsync(ticket, "Trace#Check!2026");
        Assert.True(resetResult.Succeeded);

        var latestAudit = await db.AuditLogs.AsNoTracking()
            .Where(a => a.Action == AuditAction.AccountPasswordReset && a.EntityId == ids.ReporterId)
            .OrderByDescending(a => a.CreatedAtUtc)
            .FirstAsync();
        Assert.Contains("YZ:00000777", latestAudit.CorrelationId);
        Assert.True(latestAudit.CorrelationId!.Length <= 100);

        var report = await new AuditIntegrityService(db, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    [Fact]
    public async Task AdminCaseReassignmentService_AuditCorrelationKey_DistinguishesOperationsOnSameCase()
    {
        var fault = new FaultInjectingTransactionInterceptor();
        await using var env = await TestEnvironment.CreateAsync(fault);
        var ids = await env.SeedUsersAsync();
        var cyberCase = await env.SeedAssignedCaseAsync(ids.ReporterId, ids.Officer1Id, ids.Officer1Email);

        var auth = env.CreateAdminAuthorization(ids.AdminId, ids.AdminSecurityStamp);
        var service = new AdminCaseReassignmentService(
            auth,
            env.Services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<AdminCaseReassignmentService>.Instance);

        var snapshot = await service.GetCaseAsync(cyberCase.Id);
        Assert.NotNull(snapshot);

        fault.ResetCounters();
        fault.ArmFailAfterCommit(1);
        var result = await service.ReassignAsync(snapshot, ids.Officer2Id, "Audit-bound commit verification check.");
        Assert.True(result.Succeeded);
        Assert.Equal(1, fault.CommitAttemptCount);

        await using var verifyScope = env.Services.CreateAsyncScope();
        var verifyDb = verifyScope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var auditEntry = await verifyDb.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.Action == AuditAction.CaseAssignmentTransferred && a.EntityId == cyberCase.Id);
        Assert.StartsWith("hc1:", auditEntry.CorrelationId);
        Assert.Contains("|tx:", auditEntry.CorrelationId);

        // An unrelated operation key must NOT match this committed reassignment even though row state matches.
        var unrelatedKey = ExecutionStrategyTransactionExtensions.NewOperationCorrelationKey();
        Assert.False(await verifyDb.HasCommittedAuditAsync(
            AuditAction.CaseAssignmentTransferred, cyberCase.Id, unrelatedKey));

        var report = await new AuditIntegrityService(verifyDb, env.KeyProvider).VerifyChainAsync();
        Assert.True(report.IsIntact);
    }

    private static string ExtractTokenFromLink(Uri link)
    {
        var query = link.Query.TrimStart('?');
        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length == 2 && kv[0] == "token")
                return Uri.UnescapeDataString(kv[1]);
        }
        throw new InvalidOperationException("Token parameter missing from reset link.");
    }

    private static DefaultHttpContext BuildEnrollmentHttpContext(
        IServiceProvider scopeProvider,
        IDataProtectionProvider protector,
        TrackingAuthenticationService authService,
        Guid userId,
        string securityStamp,
        string enrollmentKey)
    {
        var staffProtector = protector
            .CreateProtector("ACCP.StaffEnrollment.PasswordVerified.v1")
            .ToTimeLimitedDataProtector();
        var staffCookie = staffProtector.Protect(
            JsonSerializer.Serialize(new { UserId = userId, SecurityStamp = securityStamp }),
            TimeSpan.FromMinutes(10));

        var pageProtector = protector
            .CreateProtector("ACCP.Account.TwoFactorEnrollment.v1")
            .ToTimeLimitedDataProtector();
        var pageCookie = pageProtector.Protect(
            JsonSerializer.Serialize(new { UserId = userId, SecurityStamp = securityStamp, Key = enrollmentKey }),
            TimeSpan.FromMinutes(10));

        var requestServices = new ServiceCollection();
        requestServices.AddSingleton(protector);
        requestServices.AddSingleton<IAuthenticationService>(authService);
        requestServices.AddSingleton(scopeProvider.GetRequiredService<AccpDbContext>());
        requestServices.AddSingleton(scopeProvider.GetRequiredService<UserManager<ApplicationUser>>());
        requestServices.AddSingleton(scopeProvider.GetRequiredService<IOptions<IdentityOptions>>());

        var http = new DefaultHttpContext
        {
            RequestServices = requestServices.BuildServiceProvider(),
            TraceIdentifier = "t2fa-0042"
        };
        http.Request.Scheme = "https";
        var staffCookieName = StaffTwoFactorFlow.GetHelperCookieName(
            StaffTwoFactorFlow.StaffEnrollmentCookieBaseName,
            isDevelopment: false);
        var pageCookieName = StaffTwoFactorFlow.GetHelperCookieName(
            StaffTwoFactorFlow.TwoFactorEnrollmentCookieBaseName,
            isDevelopment: false);
        http.Request.Headers.Cookie =
            $"{staffCookieName}={Uri.EscapeDataString(staffCookie)}; {pageCookieName}={Uri.EscapeDataString(pageCookie)}";
        return http;
    }

    private static string ComputeCurrentTotpCode(string base32Secret)
    {
        var key = Base32Decode(base32Secret);
        var timestep = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        var counterBytes = BitConverter.GetBytes(timestep);
        if (BitConverter.IsLittleEndian)
            Array.Reverse(counterBytes);

        using var hmac = new HMACSHA1(key);
        var hash = hmac.ComputeHash(counterBytes);
        var offset = hash[^1] & 0x0F;
        var binary =
            ((hash[offset] & 0x7F) << 24) |
            ((hash[offset + 1] & 0xFF) << 16) |
            ((hash[offset + 2] & 0xFF) << 8) |
            (hash[offset + 3] & 0xFF);
        return (binary % 1_000_000).ToString("D6");
    }

    private static byte[] Base32Decode(string input)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var cleaned = input.Trim().Replace(" ", string.Empty).Replace("-", string.Empty).ToUpperInvariant();
        var output = new List<byte>(cleaned.Length * 5 / 8);
        int buffer = 0;
        int bitsLeft = 0;
        foreach (var ch in cleaned)
        {
            var val = alphabet.IndexOf(ch);
            if (val < 0)
                throw new FormatException("Invalid Base32 character.");
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        return output.ToArray();
    }

    private sealed class SimulatedTransientDbException()
        : DbException("Simulated transient SQL failure.");

    private sealed class RetryingTestExecutionStrategy(ExecutionStrategyDependencies dependencies)
        : ExecutionStrategy(dependencies, maxRetryCount: 3, maxRetryDelay: TimeSpan.FromMilliseconds(1))
    {
        protected override bool ShouldRetryOn(Exception exception) =>
            exception is SimulatedTransientDbException ||
            exception.InnerException is SimulatedTransientDbException;
    }

    private sealed class RetryingTestExecutionStrategyFactory(ExecutionStrategyDependencies dependencies)
        : IExecutionStrategyFactory
    {
        public IExecutionStrategy Create() => new RetryingTestExecutionStrategy(dependencies);
    }

    private sealed class SqliteTestAccpDbContext(DbContextOptions<AccpDbContext> options)
        : AccpDbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);

            // SQLite does not auto-generate SQL Server rowversion values.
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

    private sealed class FaultInjectingTransactionInterceptor : DbTransactionInterceptor
    {
        private int _failBeforeCommitRemaining;
        private int _failAfterCommitRemaining;

        public int CommitAttemptCount { get; private set; }

        public void ArmFailBeforeCommit(int count) => _failBeforeCommitRemaining = count;
        public void ArmFailAfterCommit(int count) => _failAfterCommitRemaining = count;

        public void ResetCounters()
        {
            CommitAttemptCount = 0;
            _failBeforeCommitRemaining = 0;
            _failAfterCommitRemaining = 0;
        }

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default)
        {
            CommitAttemptCount++;
            if (_failBeforeCommitRemaining > 0)
            {
                _failBeforeCommitRemaining--;
                throw new SimulatedTransientDbException();
            }
            return base.TransactionCommittingAsync(transaction, eventData, result, cancellationToken);
        }

        public override Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default)
        {
            if (_failAfterCommitRemaining > 0)
            {
                _failAfterCommitRemaining--;
                throw new SimulatedTransientDbException();
            }
            return base.TransactionCommittedAsync(transaction, eventData, cancellationToken);
        }
    }

    private sealed record SeededIds(
        Guid AdminId,
        string AdminEmail,
        string AdminSecurityStamp,
        Guid Officer1Id,
        string Officer1Email,
        Guid Officer2Id,
        string Officer2Email,
        Guid ReporterId,
        string ReporterEmail);

    private sealed class TestEnvironment : IAsyncDisposable
    {
        private readonly SqliteConnection _connection;
        private readonly FaultInjectingTransactionInterceptor _interceptor;
        public ServiceProvider Services { get; }
        public ISecretKeyProvider KeyProvider { get; }

        private TestEnvironment(
            SqliteConnection connection,
            FaultInjectingTransactionInterceptor interceptor,
            ServiceProvider services,
            ISecretKeyProvider keyProvider)
        {
            _connection = connection;
            _interceptor = interceptor;
            Services = services;
            KeyProvider = keyProvider;
        }

        public static async Task<TestEnvironment> CreateAsync(
            FaultInjectingTransactionInterceptor interceptor)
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
                .ReplaceService<IExecutionStrategy, RetryingTestExecutionStrategy>()
                .ReplaceService<IExecutionStrategyFactory, RetryingTestExecutionStrategyFactory>()
                .AddInterceptors(interceptor)
                .Options;
            services.AddScoped<AccpDbContext>(_ => new SqliteTestAccpDbContext(dbOptions));
            services.AddIdentityCore<ApplicationUser>()
                .AddRoles<IdentityRole<Guid>>()
                .AddEntityFrameworkStores<AccpDbContext>()
                .AddDefaultTokenProviders();
            services.AddAuthentication();
            services.AddScoped<IAuditService, AuditService>();
            services.AddScoped<INotificationService, NotificationService>();

            var provider = services.BuildServiceProvider();
            await using (var scope = provider.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
                await db.Database.EnsureCreatedAsync();
            }

            interceptor.ResetCounters();
            return new TestEnvironment(connection, interceptor, provider, keyProvider);
        }

        public async Task<SeededIds> SeedUsersAsync(bool adminTwoFactorEnabled = true)
        {
            await using var scope = Services.CreateAsyncScope();
            var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

            foreach (var roleName in new[] { IdentityRoles.Admin, IdentityRoles.Officer, IdentityRoles.User })
            {
                if (!await roleManager.RoleExistsAsync(roleName))
                    Assert.True((await roleManager.CreateAsync(new IdentityRole<Guid>(roleName))).Succeeded);
            }

            var admin = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "System Admin",
                UserName = "admin@example.test",
                Email = "admin@example.test",
                IsActive = true,
                TwoFactorEnabled = adminTwoFactorEnabled,
                LockoutEnabled = true
            };
            Assert.True((await userManager.CreateAsync(admin, "Admin!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(admin, IdentityRoles.Admin)).Succeeded);

            var officer1 = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "Officer One",
                UserName = "officer1@example.test",
                Email = "officer1@example.test",
                IsActive = true,
                TwoFactorEnabled = true,
                LockoutEnabled = true
            };
            Assert.True((await userManager.CreateAsync(officer1, "Officer1!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(officer1, IdentityRoles.Officer)).Succeeded);

            var officer2 = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "Officer Two",
                UserName = "officer2@example.test",
                Email = "officer2@example.test",
                IsActive = true,
                TwoFactorEnabled = true,
                LockoutEnabled = true
            };
            Assert.True((await userManager.CreateAsync(officer2, "Officer2!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(officer2, IdentityRoles.Officer)).Succeeded);

            var reporter = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "Reporter User",
                UserName = "reporter@example.test",
                Email = "reporter@example.test",
                IsActive = true,
                LockoutEnabled = true
            };
            Assert.True((await userManager.CreateAsync(reporter, "Reporter!Pass#2026")).Succeeded);
            Assert.True((await userManager.AddToRoleAsync(reporter, IdentityRoles.User)).Succeeded);

            var refreshedAdmin = await userManager.FindByIdAsync(admin.Id.ToString());
            _interceptor.ResetCounters();
            return new SeededIds(
                admin.Id, admin.Email!, refreshedAdmin!.SecurityStamp!,
                officer1.Id, officer1.Email!,
                officer2.Id, officer2.Email!,
                reporter.Id, reporter.Email!);
        }

        public async Task<CyberCase> SeedAssignedCaseAsync(
            Guid reporterId,
            Guid officerId,
            string officerEmail,
            CaseStatus status = CaseStatus.Assigned)
        {
            await using var scope = Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
            var cyberCase = new CyberCase
            {
                Id = Guid.NewGuid(),
                CaseNumber = "ACCP-TEST-" + Guid.NewGuid().ToString("N")[..8],
                Title = "Seeded Case",
                Description = "Seeded formal case",
                IncidentType = "Other",
                Path = CasePath.FormalReport,
                Status = status,
                ReporterId = reporterId,
                AssignedOfficerId = officerId,
                AssignedOfficerEmail = officerEmail,
                AssignedAtUtc = DateTime.UtcNow.AddHours(-2)
            };
            db.CyberCases.Add(cyberCase);
            await db.SaveChangesAsync();
            _interceptor.ResetCounters();
            return cyberCase;
        }

        public CaseAuthorizationService CreateAdminAuthorization(Guid adminId, string securityStamp)
        {
            var identityOptions = Services.GetRequiredService<IOptions<IdentityOptions>>();
            var identity = new ClaimsIdentity(
                [
                    new Claim(identityOptions.Value.ClaimsIdentity.UserIdClaimType, adminId.ToString()),
                    new Claim(identityOptions.Value.ClaimsIdentity.SecurityStampClaimType, securityStamp),
                    new Claim(ClaimTypes.Role, IdentityRoles.Admin),
                    new Claim("amr", "mfa")
                ],
                IdentityConstants.ApplicationScheme);

            return new CaseAuthorizationService(
                new StaticAuthStateProvider(new ClaimsPrincipal(identity)),
                new HttpContextAccessor(),
                Services.GetRequiredService<IServiceScopeFactory>(),
                identityOptions,
                new TestWebHostEnvironment());
        }

        public CaseAuthorizationService CreateAnonymousAuthorization() =>
            new(
                new StaticAuthStateProvider(new ClaimsPrincipal(new ClaimsIdentity())),
                new HttpContextAccessor(),
                Services.GetRequiredService<IServiceScopeFactory>(),
                Services.GetRequiredService<IOptions<IdentityOptions>>(),
                new TestWebHostEnvironment());

        public async ValueTask DisposeAsync()
        {
            await Services.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }

    private sealed class StaticAuthStateProvider(ClaimsPrincipal principal) : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(principal));
    }

    private sealed class StaticTestSecretKeyProvider : ISecretKeyProvider
    {
        private readonly byte[] _masterKey =
        [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        ];

        public bool IsProductionKeyConfigured => true;

        public byte[] DeriveKey(string purpose, int lengthBytes = 32) =>
            HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                _masterKey,
                lengthBytes,
                info: System.Text.Encoding.UTF8.GetBytes(purpose));
    }

    private sealed class SpyPasswordResetEmailSender : IPasswordResetEmailSender
    {
        public List<(string RecipientEmail, Uri ResetLink)> Deliveries { get; } = [];

        public Task SendPasswordResetLinkAsync(
            string recipientEmail,
            Uri resetLink,
            CancellationToken cancellationToken = default)
        {
            Deliveries.Add((recipientEmail, resetLink));
            return Task.CompletedTask;
        }
    }

    private sealed class TrackingAuthenticationService : IAuthenticationService
    {
        public int SignInCount { get; private set; }
        public int SignOutCount { get; private set; }

        public Task<AuthenticateResult> AuthenticateAsync(HttpContext context, string? scheme) =>
            Task.FromResult(AuthenticateResult.NoResult());

        public Task ChallengeAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) =>
            Task.CompletedTask;

        public Task ForbidAsync(HttpContext context, string? scheme, AuthenticationProperties? properties) =>
            Task.CompletedTask;

        public Task SignInAsync(HttpContext context, string? scheme, ClaimsPrincipal principal, AuthenticationProperties? properties)
        {
            SignInCount++;
            return Task.CompletedTask;
        }

        public Task SignOutAsync(HttpContext context, string? scheme, AuthenticationProperties? properties)
        {
            SignOutCount++;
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
