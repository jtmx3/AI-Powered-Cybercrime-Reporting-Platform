using ACCP.Application.CaseStaffing;
using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Security;

public sealed class AuthorizedCaseStaffRequestService
    : ICaseStaffRequestService
{
    private readonly CaseAuthorizationService _authorization;
    private readonly IServiceScopeFactory _scopeFactory;

    public AuthorizedCaseStaffRequestService(
        CaseAuthorizationService authorization,
        IServiceScopeFactory scopeFactory)
    {
        _authorization = authorization;
        _scopeFactory = scopeFactory;
    }

    public Task<CaseStaffRequest?> CreateForOfficerAsync(
        Guid cyberCaseId,
        CaseStaffRequestType requestType,
        string reason,
        Guid officerId,
        string officerEmail) =>
        ExecuteAsync<CaseStaffRequest?>(
            IdentityRoles.Officer,
            officerId,
            async (service, actor, email) =>
            {
                var decision = await _authorization.CheckAsync(
                    cyberCaseId,
                    CasePermission.ManageStaffing);

                if (!decision.IsAllowed ||
                    decision.Actor?.UserId != actor.UserId)
                {
                    throw AccessDenied();
                }

                return await service.CreateForOfficerAsync(
                    cyberCaseId,
                    requestType,
                    reason,
                    actor.UserId,
                    email);
            });

    public async Task<List<CaseStaffRequest>> GetForOfficerAsync(
        Guid officerId)
    {
        var requests = await ExecuteAsync<List<CaseStaffRequest>>(
            IdentityRoles.Officer,
            officerId,
            (service, actor, _) =>
                service.GetForOfficerAsync(actor.UserId));
        await RedactReporterIdentityEmailsAsync(requests);
        return requests;
    }

    public async Task<List<CaseStaffRequest>> GetForAdminAsync(
        CaseStaffRequestStatus? status = null)
    {
        await RequireAdminAsync();

        if (status.HasValue && !Enum.IsDefined(status.Value))
            throw new ArgumentOutOfRangeException(nameof(status));

        await using var scope = _scopeFactory.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<AccpDbContext>();

        var query = AdminReadQuery(db);

        if (status.HasValue)
            query = query.Where(item => item.Status == status.Value);

        var requests = await query
            .OrderByDescending(item => item.CreatedAtUtc)
            .ThenBy(item => item.Id)
            .ToListAsync();
        await RedactReporterIdentityEmailsAsync(requests);
        return requests;
    }

    public async Task<CaseStaffRequest?> GetByIdForAdminAsync(
        Guid requestId)
    {
        await RequireAdminAsync();

        if (requestId == Guid.Empty)
            return null;

        await using var scope = _scopeFactory.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<AccpDbContext>();

        var request = await AdminReadQuery(db)
            .FirstOrDefaultAsync(item => item.Id == requestId);
        if (request is not null)
            await RedactReporterIdentityEmailsAsync([request]);
        return request;
    }

    // لا نحمل كائن القضية كاملًا.
    // الحقول غير المحددة هنا لا تُقرأ من قاعدة البيانات.
    private static IQueryable<CaseStaffRequest> AdminReadQuery(
        AccpDbContext db) =>
        db.CaseStaffRequests
            .AsNoTracking()
            .Where(item =>
                item.CyberCase.Path == CasePath.FormalReport)
            .Select(item => new CaseStaffRequest
            {
                Id = item.Id,
                CyberCaseId = item.CyberCaseId,

                CyberCase = new CyberCase
                {
                    Id = item.CyberCaseId,
                    CaseNumber = item.CyberCase.CaseNumber,
                    AssignedOfficerId =
                        item.CyberCase.AssignedOfficerId,
                    Path = item.CyberCase.Path
                },

                RequestedByOfficerId = item.RequestedByOfficerId,
                RequestedByOfficerEmail = item.RequestedByOfficerEmail,
                RequestType = item.RequestType,
                Reason = item.Reason,
                Status = item.Status,
                TargetOfficerId = item.TargetOfficerId,
                TargetOfficerEmail = item.TargetOfficerEmail,
                ReviewedByAdminId = item.ReviewedByAdminId,
                ReviewedByAdminEmail = item.ReviewedByAdminEmail,
                DecisionNote = item.DecisionNote,
                CreatedAtUtc = item.CreatedAtUtc,
                ReviewedAtUtc = item.ReviewedAtUtc,
                RowVersion = item.RowVersion
            });

    public Task<bool> ApproveForAdminAsync(
        Guid requestId,
        Guid targetOfficerId,
        Guid adminId,
        string adminEmail,
        string? decisionNote) =>
        ExecuteAsync<bool>(
            IdentityRoles.Admin,
            adminId,
            (service, actor, email) =>
                service.ApproveForAdminAsync(
                    requestId,
                    targetOfficerId,
                    actor.UserId,
                    email,
                    decisionNote));

    public Task<bool> RejectForAdminAsync(
        Guid requestId,
        Guid adminId,
        string adminEmail,
        string decisionNote) =>
        ExecuteAsync<bool>(
            IdentityRoles.Admin,
            adminId,
            (service, actor, email) =>
                service.RejectForAdminAsync(
                    requestId,
                    actor.UserId,
                    email,
                    decisionNote));

    public Task<bool> CancelForOfficerAsync(
        Guid requestId,
        Guid officerId,
        string officerEmail) =>
        ExecuteAsync<bool>(
            IdentityRoles.Officer,
            officerId,
            (service, actor, email) =>
                service.CancelForOfficerAsync(
                    requestId,
                    actor.UserId,
                    email));

    private async Task RequireAdminAsync()
    {
        var actor = await _authorization.GetCurrentActorAsync();

        if (actor is null ||
            !actor.IsAuthenticated ||
            !actor.IsActive ||
            actor.UserId == Guid.Empty ||
            !actor.HasRole(IdentityRoles.Admin))
        {
            throw AccessDenied();
        }
    }

    private async Task<T> ExecuteAsync<T>(
        string requiredRole,
        Guid? expectedActorId,
        Func<CaseStaffRequestService, CaseAccessActor, string, Task<T>>
            operation)
    {
        var actor = await _authorization.GetCurrentActorAsync();

        if (actor is null ||
            !actor.IsAuthenticated ||
            !actor.IsActive ||
            actor.UserId == Guid.Empty ||
            !actor.HasRole(requiredRole) ||
            (expectedActorId.HasValue &&
             expectedActorId.Value != actor.UserId))
        {
            throw AccessDenied();
        }

        await using var scope = _scopeFactory.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<AccpDbContext>();

        var email = await db.Users
            .AsNoTracking()
            .Where(user =>
                user.Id == actor.UserId && user.IsActive)
            .Select(user => user.Email)
            .SingleOrDefaultAsync();

        if (string.IsNullOrWhiteSpace(email))
            throw AccessDenied();

        var service =
            ActivatorUtilities.CreateInstance<CaseStaffRequestService>(
                scope.ServiceProvider);

        return await operation(service, actor, email.Trim());
    }

    private async Task RedactReporterIdentityEmailsAsync(
        IReadOnlyCollection<CaseStaffRequest> requests)
    {
        if (requests.Count == 0)
            return;

        var caseIds = requests.Select(item => item.CyberCaseId).Distinct().ToArray();
        var relatedUserIds = requests
            .SelectMany(item => new[]
            {
                item.RequestedByOfficerId,
                item.TargetOfficerId.GetValueOrDefault(),
                item.ReviewedByAdminId.GetValueOrDefault()
            })
            .Where(id => id != Guid.Empty)
            .Distinct()
            .ToArray();

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AccpDbContext>();
        var reporterByCase = await db.CyberCases
            .AsNoTracking()
            .Where(item => caseIds.Contains(item.Id))
            .Select(item => new { item.Id, item.ReporterId })
            .ToDictionaryAsync(item => item.Id, item => item.ReporterId);
        var userReporterIds = await db.UserRoles
            .Join(
                db.Roles,
                membership => membership.RoleId,
                role => role.Id,
                (membership, role) => new { membership.UserId, role.Name })
            .Where(item => item.Name == IdentityRoles.User &&
                relatedUserIds.Contains(item.UserId))
            .Select(item => item.UserId)
            .ToListAsync();
        var reporterIds = userReporterIds.ToHashSet();

        bool IsReporter(Guid userId, Guid caseId) =>
            reporterIds.Contains(userId) ||
            (reporterByCase.TryGetValue(caseId, out var caseReporterId) &&
             caseReporterId == userId);

        foreach (var request in requests)
        {
            if (IsReporter(request.RequestedByOfficerId, request.CyberCaseId))
                request.RequestedByOfficerEmail = string.Empty;

            if (request.TargetOfficerId is { } targetId &&
                IsReporter(targetId, request.CyberCaseId))
                request.TargetOfficerEmail = null;

            if (request.ReviewedByAdminId is { } reviewerId &&
                IsReporter(reviewerId, request.CyberCaseId))
                request.ReviewedByAdminEmail = null;
        }
    }

    private static UnauthorizedAccessException AccessDenied() =>
        new(
            "لا تملك صلاحية تنفيذ هذا الإجراء، " +
            "أو انتهت صلاحية جلستك. سجّل الدخول مجددًا.");
}
