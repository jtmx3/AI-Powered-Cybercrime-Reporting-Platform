using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace ACCP.Web.Security;

/// <summary>
/// Handles authorized downloads for <c>/intake-attachments/{id}</c> using the same
/// access, officer disclosure, integrity, sandbox-header, and audit rules applied to
/// restricted case evidence.
/// </summary>
public static class IntakeAttachmentDownloadHandler
{
    public static async Task<IResult> HandleAsync(
        Guid id,
        ClaimsPrincipal currentUser,
        HttpContext httpContext,
        AccpDbContext dbContext,
        CaseAuthorizationService authorizationService,
        IAuditService auditService,
        IDataEncryptionService encryptionService)
    {
        var ct = httpContext.RequestAborted;

        var actor = await authorizationService.GetCurrentActorAsync(ct);
        if (actor is null)
        {
            await WriteAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                cyberCaseId: null,
                entityId: id,
                description: "تم رفض محاولة فتح مرفق محادثة بسبب هوية مستخدم غير صالحة.",
                isSuccessful: false,
                failureReason: "تعذر التعرف على معرّف المستخدم أو استيفاء شروط الجلسة.",
                ct);

            return Results.Unauthorized();
        }

        // Load lightweight metadata first so unauthorized requests never read encrypted BLOBs.
        var item = await dbContext.IntakeMessageAttachments
            .AsNoTracking()
            .Where(x => x.Id == id)
            .Select(x => new
            {
                x.Id,
                x.ReporterId,
                x.OriginalFileName,
                x.ContentType,
                x.Sha256Hash,
                CyberCaseId = x.Conversation.CyberCaseId,
                ConversationReporterId = x.Conversation.ReporterId
            })
            .FirstOrDefaultAsync(ct);

        if (item is null)
        {
            await WriteAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                cyberCaseId: null,
                entityId: id,
                description: "تم رفض محاولة فتح مرفق محادثة غير متاح.",
                isSuccessful: false,
                failureReason: "مرفق المحادثة غير موجود.",
                ct);

            return Results.NotFound();
        }

        bool isReporterOwner =
            actor.HasRole(IdentityRoles.User) &&
            item.ReporterId == actor.UserId &&
            item.ConversationReporterId == actor.UserId;

        bool officerCanViewAttachment = false;
        if (!isReporterOwner &&
            actor.HasRole(IdentityRoles.Officer) &&
            item.CyberCaseId is { } caseId)
        {
            var decision = await authorizationService.CheckAsync(
                caseId,
                CasePermission.ReadDetails,
                ct);

            if (decision.IsAllowed &&
                decision.Actor?.UserId == actor.UserId &&
                decision.Actor.HasRole(IdentityRoles.Officer))
            {
                // Intake attachments are copied to case evidence as restricted by default.
                // Enforce the exact same disclosure rule used by /evidence/{id}/view:
                // an officer can view the attachment only when a matching evidence record
                // on this case is non-restricted or explicitly disclosed by the reporter.
                var normalizedHash = item.Sha256Hash?.Trim().ToUpperInvariant();
                if (!string.IsNullOrWhiteSpace(normalizedHash))
                {
                    officerCanViewAttachment = await dbContext.EvidenceItems
                        .AsNoTracking()
                        .AnyAsync(
                            evidence =>
                                evidence.CyberCaseId == caseId &&
                                evidence.Sha256Hash != null &&
                                evidence.Sha256Hash.ToUpper() == normalizedHash &&
                                (!evidence.IsRestricted || evidence.IsDisclosedToOfficer),
                            ct);
                }
            }
        }

        if (!isReporterOwner && !officerCanViewAttachment)
        {
            await WriteAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                cyberCaseId: item.CyberCaseId,
                entityId: item.Id,
                description: "تم رفض محاولة فتح مرفق محادثة دون صلاحية أو قبل موافقة الإفصاح.",
                isSuccessful: false,
                failureReason: "المستخدم لا يملك صلاحية عرض مرفق المحادثة.",
                ct);

            // Return 404 identical to non-existent records to prevent existence disclosure.
            return Results.NotFound();
        }

        var encryptedData = await dbContext.IntakeMessageAttachments
            .AsNoTracking()
            .Where(x => x.Id == item.Id)
            .Select(x => x.Data)
            .FirstOrDefaultAsync(ct);

        if (encryptedData is null)
        {
            return Results.NotFound();
        }

        byte[] decryptedBytes;
        try
        {
            decryptedBytes = encryptionService.DecryptBytes(
                encryptedData,
                AesGcmDataEncryptionService.IntakeAttachmentPurpose);
        }
        catch (CryptographicException)
        {
            await WriteAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                cyberCaseId: item.CyberCaseId,
                entityId: item.Id,
                description: "فشل فك تشفير مرفق المحادثة أو اكتشاف تلاعب محتمل ببيانات التخزين.",
                isSuccessful: false,
                failureReason: "AES-GCM authentication failed.",
                ct);

            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }

        if (!VerifySha256ConstantTime(decryptedBytes, item.Sha256Hash))
        {
            await WriteAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                cyberCaseId: item.CyberCaseId,
                entityId: item.Id,
                description: "فشل التحقق من بصمة SHA-256 لمرفق المحادثة؛ تم منع العرض لاحتمال التلاعب.",
                isSuccessful: false,
                failureReason: "SHA-256 integrity mismatch.",
                ct);

            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }

        var rangeAudit = FileDownloadRangeAudit.Evaluate(
            httpContext.Request,
            decryptedBytes.LongLength);

        if (rangeAudit.ShouldWriteViewAudit)
        {
            await WriteAuditAsync(
                auditService,
                dbContext,
                AuditAction.EvidenceViewed,
                currentUser,
                cyberCaseId: item.CyberCaseId,
                entityId: item.Id,
                description: FileDownloadRangeAudit.FormatAuditDescription(
                    "تم فتح مرفق محادثة بعد التحقق من الصلاحية وسلامته.",
                    rangeAudit,
                    decryptedBytes.LongLength),
                isSuccessful: true,
                failureReason: null,
                ct);
        }

        ApplySandboxHeaders(httpContext);

        bool isPdf = string.Equals(item.ContentType, "application/pdf", StringComparison.OrdinalIgnoreCase);
        string? downloadName = isPdf ? SanitizeDownloadFileName(item.OriginalFileName, "attachment.pdf") : null;

        return Results.File(
            decryptedBytes,
            item.ContentType,
            fileDownloadName: downloadName,
            enableRangeProcessing: true);
    }

    private static void ApplySandboxHeaders(HttpContext httpContext)
    {
        httpContext.Response.Headers.CacheControl =
            "no-store, no-cache, must-revalidate";
        httpContext.Response.Headers.Pragma = "no-cache";
        httpContext.Response.Headers["X-Content-Type-Options"] = "nosniff";
        httpContext.Response.Headers["X-Frame-Options"] = "DENY";
        httpContext.Response.Headers["Referrer-Policy"] = "no-referrer";
        httpContext.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; sandbox";
    }

    private static bool VerifySha256ConstantTime(byte[] content, string? expectedHex)
    {
        if (string.IsNullOrWhiteSpace(expectedHex))
        {
            return false;
        }

        var actualHex = Convert.ToHexString(SHA256.HashData(content));
        var actualBytes = Encoding.ASCII.GetBytes(actualHex.ToUpperInvariant());
        var expectedBytes = Encoding.ASCII.GetBytes(expectedHex.Trim().ToUpperInvariant());

        return actualBytes.Length == expectedBytes.Length &&
               CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    public static string SanitizeDownloadFileName(string? originalName, string fallback)
    {
        var raw = (originalName ?? string.Empty).Replace('\\', '/');
        var lastSlash = raw.LastIndexOf('/');
        var fileName = (lastSlash >= 0 ? raw[(lastSlash + 1)..] : raw).Trim();
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Any(char.IsControl) || fileName is "." or "..")
        {
            return fallback;
        }

        if (fileName.Length > 180)
        {
            var ext = Path.GetExtension(fileName);
            if (ext.Length > 0 && ext.Length <= 16)
            {
                var stemLength = Math.Max(1, 180 - ext.Length);
                fileName = fileName[..stemLength] + ext;
            }
            else
            {
                fileName = fileName[..180];
            }
        }

        return fileName;
    }

    private static async Task WriteAuditAsync(
        IAuditService auditService,
        AccpDbContext dbContext,
        AuditAction action,
        ClaimsPrincipal currentUser,
        Guid? cyberCaseId,
        Guid entityId,
        string description,
        bool isSuccessful,
        string? failureReason,
        CancellationToken cancellationToken)
    {
        string? userIdValue = currentUser.FindFirstValue(ClaimTypes.NameIdentifier);
        Guid? actorUserId = Guid.TryParse(userIdValue, out Guid parsedUserId)
            ? parsedUserId
            : null;

        string? actorEmail = null;
        var roles = new List<string>();

        if (actorUserId is { } accountId && accountId != Guid.Empty)
        {
            actorEmail = await dbContext.Users
                .AsNoTracking()
                .Where(user => user.Id == accountId)
                .Select(user => user.Email)
                .FirstOrDefaultAsync(cancellationToken);

            roles = await dbContext.UserRoles
                .Where(userRole => userRole.UserId == accountId)
                .Join(
                    dbContext.Roles,
                    userRole => userRole.RoleId,
                    role => role.Id,
                    (_, role) => role.Name)
                .Where(name => name != null)
                .Select(name => name!)
                .ToListAsync(cancellationToken);
        }

        bool isReporterOwner = false;
        if (actorUserId is { } reporterCandidateId && reporterCandidateId != Guid.Empty)
        {
            if (cyberCaseId is { } targetCaseId && targetCaseId != Guid.Empty)
            {
                isReporterOwner = await dbContext.CyberCases
                    .AsNoTracking()
                    .AnyAsync(c => c.Id == targetCaseId && c.ReporterId == reporterCandidateId, cancellationToken);
            }

            if (!isReporterOwner && entityId is { } targetAttachmentId && targetAttachmentId != Guid.Empty)
            {
                isReporterOwner = await dbContext.IntakeMessageAttachments
                    .AsNoTracking()
                    .AnyAsync(a => a.Id == targetAttachmentId && a.Message.Conversation.ReporterId == reporterCandidateId, cancellationToken);
            }
        }

        string actorRole =
            isReporterOwner
                ? IdentityRoles.User
                : roles.Contains(IdentityRoles.Officer)
                    ? IdentityRoles.Officer
                    : roles.Contains("SUPERVISOR")
                        ? "SUPERVISOR"
                        : roles.Contains(IdentityRoles.User)
                            ? IdentityRoles.User
                            : roles.Contains(IdentityRoles.Admin)
                                ? IdentityRoles.Admin
                                : "UNKNOWN";

        string? auditedActorEmail =
            !isReporterOwner && actorRole is IdentityRoles.Admin or IdentityRoles.Officer or "SUPERVISOR"
                ? actorEmail
                : null;

        await auditService.WriteAsync(
            new AuditLogRequest
            {
                Action = action,
                ActorUserId = actorUserId,
                ActorEmail = auditedActorEmail,
                ActorRole = actorRole,
                CyberCaseId = cyberCaseId,
                EntityType = nameof(IntakeMessageAttachment),
                EntityId = entityId,
                Description = description,
                IsSuccessful = isSuccessful,
                FailureReason = failureReason
            },
            cancellationToken);
    }
}
