using ACCP.Application.Auditing;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Web.Security;

/// <summary>
/// Admin-only authorization decorator around AuditIntegrityService.
/// </summary>
public sealed class AuthorizedAuditIntegrityService : IAuditIntegrityService
{
    private readonly CaseAuthorizationService _authorization;
    private readonly IServiceScopeFactory _scopeFactory;

    public AuthorizedAuditIntegrityService(
        CaseAuthorizationService authorization,
        IServiceScopeFactory scopeFactory)
    {
        _authorization = authorization;
        _scopeFactory = scopeFactory;
    }

    public async Task<AuditIntegrityReport> VerifyChainAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var actor = await _authorization.GetCurrentActorAsync(cancellationToken);
        if (actor is null ||
            !actor.IsAuthenticated ||
            !actor.IsActive ||
            actor.UserId == Guid.Empty ||
            !actor.HasRole(IdentityRoles.Admin))
        {
            throw new UnauthorizedAccessException(
                "التحقق من سلامة سجل التدقيق متاح للمدير فقط.");
        }

        await using var scope = _scopeFactory.CreateAsyncScope();
        var verifier = scope.ServiceProvider.GetRequiredService<AuditIntegrityService>();
        return await verifier.VerifyChainAsync(cancellationToken);
    }
}
