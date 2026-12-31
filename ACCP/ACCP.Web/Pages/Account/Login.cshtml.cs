using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Security.Claims;
using ACCP.Application.Auditing;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Web.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace ACCP.Web.Pages.Account;

[AllowAnonymous]
[EnableRateLimiting("auth-login")]
[ResponseCache(
    Duration = 0,
    Location = ResponseCacheLocation.None,
    NoStore = true)]
[RequestSizeLimit(16 * 1024)]
public class LoginModel : PageModel
{
    public const string InvalidCredentialsMessage =
        "البريد الإلكتروني أو كلمة المرور غير صحيحة.";

    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IAuditService _auditService;
    private readonly AccpDbContext _db;
    private readonly IWebHostEnvironment _environment;
    private static readonly ApplicationUser DummyUser = new() { Id = Guid.Empty, UserName = "dummy@invalid.local" };
    private static readonly object DummyHashLock = new();
    private static string? _dummyHash;

    public LoginModel(
        SignInManager<ApplicationUser> signInManager,
        UserManager<ApplicationUser> userManager,
        IAuditService auditService,
        AccpDbContext db,
        IWebHostEnvironment environment)
    {
        _signInManager = signInManager;
        _userManager = userManager;
        _auditService = auditService;
        _db = db;
        _environment = environment;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string ReturnUrl { get; set; } = string.Empty;

    public void OnGet(string? returnUrl = null)
    {
        ReturnUrl = GetSafeReturnUrl(returnUrl);
        SetResponseHeaders();
    }

    public async Task<IActionResult> OnPostAsync(
        string? returnUrl = null)
    {
        ReturnUrl = GetSafeReturnUrl(returnUrl);
        SetResponseHeaders();

        await _signInManager.SignOutAsync();

        HttpContext.User =
            new ClaimsPrincipal(new ClaimsIdentity());

        await ClearPendingLoginAsync();
        StaffTwoFactorFlow.ClearEnrollment(HttpContext);

        StaffTwoFactorFlow.DeleteHelperCookie(
            HttpContext,
            StaffTwoFactorFlow.TwoFactorEnrollmentCookieBaseName);

        if (!ModelState.IsValid)
        {
            return LoginPage();
        }

        var attemptedEmail = Input.Email.Trim();

        var user = await _userManager.FindByEmailAsync(
            attemptedEmail);

        if (user is null)
        {
            // موازنة زمن التحقق عبر تجزئة Argon2id وهمية لمنع كشف الحسابات المسجّلة.
            VerifyDummyPassword(Input.Password);

            await WriteLoginAuditAsync(
                AuditAction.UserLoginFailed,
                null,
                attemptedEmail,
                "UNKNOWN",
                false,
                "البريد الإلكتروني غير مسجل.");

            ModelState.AddModelError(
                string.Empty,
                InvalidCredentialsMessage);

            return LoginPage();
        }

        var actorRole = await GetUserRoleAsync(user);

        if (!user.IsActive)
        {
            // موازنة الزمن وإرجاع رسالة موحّدة لمنع التمييز بين الحساب المعطّل وغير الموجود.
            VerifyDummyPassword(Input.Password);

            await WriteLoginAuditAsync(
                AuditAction.UserLoginFailed,
                user,
                attemptedEmail,
                actorRole,
                false,
                "الحساب غير فعال.");

            ModelState.AddModelError(
                string.Empty,
                InvalidCredentialsMessage);

            return LoginPage();
        }

        var expectedStamp = user.SecurityStamp;
        var expectedTwoFactor = user.TwoFactorEnabled;
        var isOfficer = await _userManager.IsInRoleAsync(
            user,
            IdentityRoles.Officer);
        var isAdmin = await _userManager.IsInRoleAsync(
            user,
            IdentityRoles.Admin);
        var localMfaExempt =
            LocalDevelopmentMfaExemption.IsEnabledForLogin(
                HttpContext,
                _environment,
                user.Email,
                isAdmin);

        var enrollmentRequired = !user.TwoFactorEnabled &&
            (isOfficer || isAdmin) &&
            !localMfaExempt;

        // L-02: Privileged staff/admin accounts never receive persistent "RememberMe" cookies.
        var effectiveRememberMe = Input.RememberMe && !isOfficer && !isAdmin;

        Microsoft.AspNetCore.Identity.SignInResult result =
            enrollmentRequired || localMfaExempt
                ? await _signInManager.CheckPasswordSignInAsync(
                    user,
                    Input.Password,
                    lockoutOnFailure: true)
                : await _signInManager.PasswordSignInAsync(
                    user,
                    Input.Password,
                    effectiveRememberMe,
                    lockoutOnFailure: true);

        if (result.Succeeded || result.RequiresTwoFactor)
        {
            await _db.Entry(user).ReloadAsync();

            if (_db.Entry(user).State == EntityState.Detached ||
                !user.IsActive ||
                string.IsNullOrWhiteSpace(expectedStamp) ||
                !string.Equals(
                    user.SecurityStamp,
                    expectedStamp,
                    StringComparison.Ordinal) ||
                user.TwoFactorEnabled != expectedTwoFactor ||
                (result.RequiresTwoFactor &&
                 !user.TwoFactorEnabled) ||
                (result.Succeeded &&
                 user.TwoFactorEnabled &&
                 !localMfaExempt))
            {
                await _signInManager.SignOutAsync();
                await _signInManager.ForgetTwoFactorClientAsync();
                await ClearPendingLoginAsync();

                await WriteLoginAuditAsync(
                    AuditAction.UserLoginFailed,
                    user,
                    attemptedEmail,
                    await GetUserRoleAsync(user),
                    false,
                    "تغيّرت حالة الحساب أو لم يكتمل التحقق بخطوتين.");

                ModelState.AddModelError(
                    string.Empty,
                    "تغيّرت حالة الحساب أو يلزم التحقق بخطوتين. " +
                    "أعد تسجيل الدخول.");

                return LoginPage();
            }

            actorRole = await GetUserRoleAsync(user);
        }

        if (result.Succeeded)
        {
            var currentOfficer = await _userManager.IsInRoleAsync(
                user,
                IdentityRoles.Officer);
            var currentAdmin = await _userManager.IsInRoleAsync(
                user,
                IdentityRoles.Admin);
            var currentStaff = currentOfficer || currentAdmin;

            if (localMfaExempt &&
                !LocalDevelopmentMfaExemption.IsEnabledForLogin(
                    HttpContext,
                    _environment,
                    user.Email,
                    currentAdmin))
            {
                return await RejectChangedEnrollmentAsync(
                    user,
                    attemptedEmail,
                    actorRole);
            }

            if (localMfaExempt)
            {
                await _signInManager.SignInWithClaimsAsync(
                    user,
                    isPersistent: false,
                    [
                        new Claim(
                            LocalDevelopmentMfaExemption.ClaimType,
                            LocalDevelopmentMfaExemption.ClaimValue),
                        new Claim(
                            LocalDevelopmentMfaExemption.ExpiresAtClaimType,
                            DateTimeOffset.UtcNow
                                .Add(LocalDevelopmentMfaExemption.Lifetime)
                                .ToUnixTimeSeconds()
                                .ToString(CultureInfo.InvariantCulture))
                    ]);
            }

            if (enrollmentRequired && !currentStaff)
            {
                return await RejectChangedEnrollmentAsync(
                    user,
                    attemptedEmail,
                    actorRole);
            }

            if (!user.TwoFactorEnabled && currentStaff &&
                !localMfaExempt)
            {
                try
                {
                    await StaffTwoFactorFlow.BeginEnrollmentAsync(
                        HttpContext,
                        user,
                        expectedStamp!);
                }
                catch (InvalidOperationException)
                {
                    return await RejectChangedEnrollmentAsync(
                        user,
                        attemptedEmail,
                        actorRole);
                }

                ClearPassword();

                return LocalRedirect("/account/two-factor");
            }

            try
            {
                await WriteLoginAuditAsync(
                    AuditAction.UserLoggedIn,
                    user,
                    attemptedEmail,
                    actorRole,
                    true);
            }
            catch
            {
                await _signInManager.SignOutAsync();

                ModelState.AddModelError(
                    string.Empty,
                    "تعذر إكمال تسجيل الدخول. حاول مجددًا.");

                return LoginPage();
            }

            ClearPassword();

            if (!string.IsNullOrWhiteSpace(ReturnUrl))
            {
                return LocalRedirect(ReturnUrl);
            }

            if (actorRole == IdentityRoles.Admin)
            {
                return LocalRedirect("/admin/employees");
            }

            if (actorRole == IdentityRoles.Officer)
            {
                return LocalRedirect("/officer/dashboard");
            }

            return LocalRedirect("/cases");
        }

        if (result.IsLockedOut)
        {
            // موازنة زمن التحقق وإرجاع نفس الرسالة الموحّدة لمنع كشف الحسابات المقفلة (M-10).
            VerifyDummyPassword(Input.Password);

            await WriteLoginAuditAsync(
                AuditAction.UserLoginFailed,
                user,
                attemptedEmail,
                actorRole,
                false,
                "تم قفل الحساب مؤقتًا بسبب تكرار المحاولات الفاشلة.");

            ModelState.AddModelError(
                string.Empty,
                InvalidCredentialsMessage);

            return LoginPage();
        }

        if (result.IsNotAllowed)
        {
            // موازنة زمن التحقق وإرجاع الرسالة الموحّدة عند عدم السماح بالدخول (مثل البريد غير المؤكد — NEW-M-08).
            VerifyDummyPassword(Input.Password);

            await WriteLoginAuditAsync(
                AuditAction.UserLoginFailed,
                user,
                attemptedEmail,
                actorRole,
                false,
                "الحساب غير مؤهل لتسجيل الدخول حاليًا.");

            ModelState.AddModelError(
                string.Empty,
                InvalidCredentialsMessage);

            return LoginPage();
        }

        if (result.RequiresTwoFactor)
        {
            LoginTwoFactorModel.BindPendingLogin(
                HttpContext,
                user,
                effectiveRememberMe);

            ClearPassword();

            return LocalRedirect(
                string.IsNullOrEmpty(ReturnUrl)
                    ? "/login/two-factor"
                    : "/login/two-factor?returnUrl=" +
                      Uri.EscapeDataString(ReturnUrl));
        }

        await WriteLoginAuditAsync(
            AuditAction.UserLoginFailed,
            user,
            attemptedEmail,
            actorRole,
            false,
            "كلمة المرور غير صحيحة.");

        ModelState.AddModelError(
            string.Empty,
            InvalidCredentialsMessage);

        return LoginPage();
    }

    private async Task<PageResult> RejectChangedEnrollmentAsync(
        ApplicationUser user,
        string attemptedEmail,
        string actorRole)
    {
        await _signInManager.SignOutAsync();
        await _signInManager.ForgetTwoFactorClientAsync();
        await ClearPendingLoginAsync();

        StaffTwoFactorFlow.ClearEnrollment(HttpContext);

        await WriteLoginAuditAsync(
            AuditAction.UserLoginFailed,
            user,
            attemptedEmail,
            actorRole,
            false,
            "تغيّرت حالة الحساب أثناء بدء تفعيل المصادقة الثنائية.");

        ModelState.AddModelError(
            string.Empty,
            "تغيّرت حالة الحساب. أعد تسجيل الدخول.");

        return LoginPage();
    }

    private void VerifyDummyPassword(string providedPassword)
    {
        var hash = Volatile.Read(ref _dummyHash);
        if (hash is null)
        {
            lock (DummyHashLock)
            {
                hash = _dummyHash;
                if (hash is null)
                {
                    hash = _userManager.PasswordHasher.HashPassword(DummyUser, "Dummy!Timing#Guard2026");
                    Volatile.Write(ref _dummyHash, hash);
                }
            }
        }

        _ = _userManager.PasswordHasher.VerifyHashedPassword(DummyUser, hash, providedPassword);
    }

    private PageResult LoginPage()
    {
        ClearPassword();
        return Page();
    }

    private void ClearPassword()
    {
        Input.Password = string.Empty;

        if (ModelState.TryGetValue(
                "Input.Password",
                out var entry))
        {
            entry.RawValue = null;
            entry.AttemptedValue = null;
        }
    }

    private async Task ClearPendingLoginAsync()
    {
        StaffTwoFactorFlow.DeleteHelperCookie(
            HttpContext,
            StaffTwoFactorFlow.PendingTwoFactorCookieBaseName);

        await HttpContext.SignOutAsync(
            IdentityConstants.TwoFactorUserIdScheme);
    }

    private void SetResponseHeaders()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers.Pragma = "no-cache";
        Response.Headers["X-Content-Type-Options"] = "nosniff";
    }

    private async Task<string> GetUserRoleAsync(
        ApplicationUser user)
    {
        if (await _userManager.IsInRoleAsync(
                user,
                IdentityRoles.Admin))
        {
            return IdentityRoles.Admin;
        }

        if (await _userManager.IsInRoleAsync(
                user,
                IdentityRoles.Officer))
        {
            return IdentityRoles.Officer;
        }

        return IdentityRoles.User;
    }

    private async Task WriteLoginAuditAsync(
        AuditAction action,
        ApplicationUser? user,
        string attemptedEmail,
        string actorRole,
        bool isSuccessful,
        string? failureReason = null)
    {
        var actorEmail = string.IsNullOrWhiteSpace(user?.Email)
            ? attemptedEmail
            : user.Email;

        bool hasUserRole =
            user is not null &&
            await _userManager.IsInRoleAsync(user, IdentityRoles.User);

        bool isReporterActor =
            hasUserRole ||
            string.Equals(
                actorRole,
                IdentityRoles.User,
                StringComparison.OrdinalIgnoreCase);

        string auditedRole = isReporterActor
            ? IdentityRoles.User
            : actorRole;

        string? auditedActorEmail =
            !isReporterActor && auditedRole is IdentityRoles.Admin or IdentityRoles.Officer
                ? actorEmail
                : null;

        await _auditService.WriteAsync(
            new AuditLogRequest
            {
                Action = action,
                ActorUserId = isReporterActor ? null : user?.Id,
                ActorEmail = auditedActorEmail,
                ActorRole = auditedRole,
                EntityType = nameof(ApplicationUser),
                EntityId = isReporterActor ? null : user?.Id,
                Description = isSuccessful
                    ? "تم تسجيل الدخول بنجاح."
                    : "فشلت محاولة تسجيل الدخول.",
                IsSuccessful = isSuccessful,
                FailureReason = failureReason,
                IpAddress = isReporterActor
                    ? null
                    : HttpContext.Connection.RemoteIpAddress?.ToString(),
                UserAgent = isReporterActor
                    ? null
                    : Request.Headers["User-Agent"].ToString(),
                CorrelationId = HttpContext.TraceIdentifier
            });
    }

    private string GetSafeReturnUrl(string? returnUrl)
    {
        if (!string.IsNullOrWhiteSpace(returnUrl) &&
            Url.IsLocalUrl(returnUrl))
        {
            return returnUrl;
        }

        return string.Empty;
    }

    public class InputModel
    {
        [Required(ErrorMessage = "البريد الإلكتروني مطلوب.")]
        [EmailAddress(
            ErrorMessage = "صيغة البريد الإلكتروني غير صحيحة.")]
        [StringLength(
            256,
            ErrorMessage = "البريد الإلكتروني طويل جدًا.")]
        public string Email { get; set; } = string.Empty;

        [Required(ErrorMessage = "كلمة المرور مطلوبة.")]
        [DataType(DataType.Password)]
        [StringLength(
            128,
            ErrorMessage = "كلمة المرور طويلة جدًا.")]
        public string Password { get; set; } = string.Empty;

        public bool RememberMe { get; set; }
    }
}
