using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace ACCP.Web.Security;

public static class StaffTwoFactorFlow
{
    public const string StaffEnrollmentCookieBaseName = "ACCP.StaffEnrollment";
    public const string PendingTwoFactorCookieBaseName = "ACCP.PendingTwoFactor";
    public const string TwoFactorEnrollmentCookieBaseName = "ACCP.TwoFactorEnrollment";

    private const string Purpose =
        "ACCP.StaffEnrollment.PasswordVerified.v1";

    public static readonly TimeSpan EnrollmentLifetime =
        TimeSpan.FromMinutes(15);
    private static readonly TimeSpan Lifetime = EnrollmentLifetime;

    public static bool IsDevelopment(HttpContext context) =>
        context.RequestServices?.GetService<IWebHostEnvironment>()?.IsDevelopment() == true;

    public static string GetHelperCookieName(string baseName, bool isDevelopment) =>
        isDevelopment ? baseName : "__Host-" + baseName;

    public static string GetHelperCookieName(HttpContext context, string baseName) =>
        GetHelperCookieName(baseName, IsDevelopment(context));

    public static CookieOptions CreateHelperCookieOptions(
        HttpContext context,
        TimeSpan maxAge,
        bool isDevelopment) => new()
        {
            HttpOnly = true,
            Secure = !isDevelopment || context.Request.IsHttps,
            SameSite = SameSiteMode.Strict,
            IsEssential = true,
            Path = "/",
            Domain = null,
            MaxAge = maxAge
        };

    public static CookieOptions CreateHelperCookieOptions(
        HttpContext context,
        TimeSpan maxAge) =>
        CreateHelperCookieOptions(context, maxAge, IsDevelopment(context));

    public static void AppendHelperCookie(
        HttpContext context,
        string baseName,
        string value,
        TimeSpan maxAge) =>
        context.Response.Cookies.Append(
            GetHelperCookieName(context, baseName),
            value,
            CreateHelperCookieOptions(context, maxAge));

    public static bool TryGetHelperCookie(
        HttpContext context,
        string baseName,
        out string? value) =>
        context.Request.Cookies.TryGetValue(
            GetHelperCookieName(context, baseName),
            out value);

    public static void DeleteHelperCookie(
        HttpContext context,
        string baseName)
    {
        var options = CreateHelperCookieOptions(context, TimeSpan.Zero);
        context.Response.Cookies.Delete(
            GetHelperCookieName(context, baseName),
            options);
    }

    public static async Task BeginEnrollmentAsync(
        HttpContext context,
        ApplicationUser passwordVerifiedUser,
        string expectedSecurityStamp)
    {
        var db = context.RequestServices
            .GetRequiredService<AccpDbContext>();

        var current = await db.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(
                user => user.Id == passwordVerifiedUser.Id,
                context.RequestAborted);

        if (current is null ||
            !CanEnroll(current) ||
            string.IsNullOrWhiteSpace(expectedSecurityStamp) ||
            !string.Equals(
                current.SecurityStamp,
                expectedSecurityStamp,
                StringComparison.Ordinal) ||
            !await IsStaffAsync(
                db,
                current.Id,
                context.RequestAborted))
        {
            ClearEnrollment(context);

            throw new InvalidOperationException(
                "تغيّرت حالة الحساب. أعد تسجيل الدخول.");
        }

        var signIn = context.RequestServices
            .GetRequiredService<SignInManager<ApplicationUser>>();

        await signIn.SignOutAsync();
        await signIn.ForgetTwoFactorClientAsync();

        context.User = new ClaimsPrincipal(new ClaimsIdentity());

        DeleteHelperCookie(context, PendingTwoFactorCookieBaseName);
        DeleteHelperCookie(context, TwoFactorEnrollmentCookieBaseName);

        var payload = JsonSerializer.Serialize(
            new EnrollmentTicket(
                current.Id,
                current.SecurityStamp!));

        AppendHelperCookie(
            context,
            StaffEnrollmentCookieBaseName,
            Protector(context).Protect(payload, Lifetime),
            Lifetime);
    }

    public static async Task<ApplicationUser?>
        GetEnrollmentUserAsync(HttpContext context)
    {
        var ticket = ReadTicket(context);

        if (ticket is null)
        {
            ClearEnrollment(context);
            return null;
        }

        var db = context.RequestServices
            .GetRequiredService<AccpDbContext>();

        var users = context.RequestServices
            .GetRequiredService<UserManager<ApplicationUser>>();

        var user = await users.FindByIdAsync(
            ticket.UserId.ToString());

        if (user is not null)
        {
            await db.Entry(user)
                .ReloadAsync(context.RequestAborted);
        }

        if (user is null ||
            db.Entry(user).State == EntityState.Detached ||
            !CanEnroll(user) ||
            !string.Equals(
                user.SecurityStamp,
                ticket.SecurityStamp,
                StringComparison.Ordinal) ||
            !await IsStaffAsync(
                db,
                user.Id,
                context.RequestAborted))
        {
            ClearEnrollment(context);
            return null;
        }

        return user;
    }

    public static void ClearEnrollment(HttpContext context) =>
        DeleteHelperCookie(context, StaffEnrollmentCookieBaseName);

    public static bool HasCompletedTwoFactor(
        ClaimsPrincipal principal) =>
        principal.Identities.Any(identity =>
            identity.IsAuthenticated &&
            identity.AuthenticationType ==
                IdentityConstants.ApplicationScheme &&
            identity.HasClaim("amr", "mfa"));

    public static IApplicationBuilder UseRequiredOfficerTwoFactor(
        this IApplicationBuilder app)
    {
        return app.Use(async (context, next) =>
        {
            if (IsStaticAssetRequest(context.Request.Path))
            {
                await next(context);
                return;
            }

            if (context.User.Identity?.IsAuthenticated == true &&
                !await IsApplicationSessionAllowedAsync(context))
            {
                var signIn = context.RequestServices
                    .GetRequiredService<
                        SignInManager<ApplicationUser>>();

                await signIn.SignOutAsync();
                await signIn.ForgetTwoFactorClientAsync();

                context.User =
                    new ClaimsPrincipal(new ClaimsIdentity());

                ClearEnrollment(context);
            }

            await next(context);
        });
    }

    private static readonly HashSet<string> KnownRootStaticAssets = new(StringComparer.OrdinalIgnoreCase)
    {
        "/app.css",
        "/ACCP.Web.styles.css",
        "/wathiq-tokens.css",
        "/wathiq-auth.css",
        "/wathiq-brand.css",
        "/favicon.svg",
        "/favicon.png",
        "/favicon.ico",
        "/wathiq-crest.svg",
        "/wathiq-emblem.svg"
    };

    // Match only explicit static asset prefixes and known root assets instead of arbitrary
    // extension suffixes so crafted *.css / *.png URLs never bypass MFA enforcement (L-06 / NEW-M-02).
    public static bool IsStaticAssetRequest(PathString path)
    {
        var value = path.Value;
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        return value.StartsWith("/_framework/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/_content/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/lib/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/css/", StringComparison.OrdinalIgnoreCase)
            || value.StartsWith("/js/", StringComparison.OrdinalIgnoreCase)
            || KnownRootStaticAssets.Contains(value);
    }

    private static async Task<bool>
        IsApplicationSessionAllowedAsync(HttpContext context)
    {
        var users = context.RequestServices
            .GetRequiredService<UserManager<ApplicationUser>>();

        var options = users.Options.ClaimsIdentity;

        if (!Guid.TryParse(
                context.User.FindFirstValue(
                    options.UserIdClaimType),
                out var id))
        {
            return false;
        }

        var stamp = context.User.FindFirstValue(
            options.SecurityStampClaimType);

        var db = context.RequestServices
            .GetRequiredService<AccpDbContext>();

        var user = await db.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(
                item => item.Id == id,
                context.RequestAborted);

        if (user is null ||
            !user.IsActive ||
            string.IsNullOrWhiteSpace(stamp) ||
            string.IsNullOrWhiteSpace(user.SecurityStamp) ||
            !string.Equals(
                user.SecurityStamp,
                stamp,
                StringComparison.Ordinal) ||
            IsLocked(user))
        {
            return false;
        }

        var roleNames = await db.UserRoles
            .Where(membership => membership.UserId == user.Id)
            .Join(
                db.Roles,
                membership => membership.RoleId,
                role => role.Id,
                (_, role) => role.NormalizedName)
            .ToListAsync(context.RequestAborted);

        var isOfficer = roleNames.Contains(IdentityRoles.Officer);
        var isAdmin = roleNames.Contains(IdentityRoles.Admin);
        if (!isOfficer && !isAdmin)
        {
            return true;
        }

        var environment = context.RequestServices
            .GetRequiredService<IWebHostEnvironment>();
        var localExemption =
            LocalDevelopmentMfaExemption.HasValidPrincipalClaim(
                context.User,
                environment,
                user.Email,
                isAdmin) &&
            LocalDevelopmentMfaExemption.IsLoopbackRequest(context);

        if (localExemption)
        {
            return true;
        }

        return user.TwoFactorEnabled &&
            HasCompletedTwoFactor(context.User);
    }

    private static bool CanEnroll(ApplicationUser user) =>
        user.IsActive &&
        !user.TwoFactorEnabled &&
        !string.IsNullOrWhiteSpace(user.SecurityStamp) &&
        !IsLocked(user);

    private static bool IsLocked(ApplicationUser user) =>
        user.LockoutEnabled &&
        user.LockoutEnd is { } end &&
        end > DateTimeOffset.UtcNow;

    private static Task<bool> IsStaffAsync(
        AccpDbContext db,
        Guid id,
        CancellationToken cancellationToken) =>
        db.UserRoles
            .Where(membership => membership.UserId == id)
            .Join(
                db.Roles,
                membership => membership.RoleId,
                role => role.Id,
                (_, role) => role.NormalizedName)
            .AnyAsync(
                role =>
                    role == IdentityRoles.Officer ||
                    role == IdentityRoles.Admin,
                cancellationToken);

    private static EnrollmentTicket? ReadTicket(
        HttpContext context)
    {
        if (!TryGetHelperCookie(
                context,
                StaffEnrollmentCookieBaseName,
                out var value) ||
            string.IsNullOrWhiteSpace(value) ||
            value.Length > 4096)
        {
            return null;
        }

        try
        {
            var ticket =
                JsonSerializer.Deserialize<EnrollmentTicket>(
                    Protector(context).Unprotect(value));

            return ticket is not null &&
                ticket.UserId != Guid.Empty &&
                !string.IsNullOrWhiteSpace(ticket.SecurityStamp)
                    ? ticket
                    : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static ITimeLimitedDataProtector Protector(
        HttpContext context) =>
        context.RequestServices
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector(Purpose)
            .ToTimeLimitedDataProtector();

    private sealed record EnrollmentTicket(
        Guid UserId,
        string SecurityStamp);
}
