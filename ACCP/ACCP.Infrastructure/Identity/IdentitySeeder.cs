using ACCP.Application.Auditing;
using ACCP.Domain.Enums;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace ACCP.Infrastructure.Identity;

public static class IdentitySeeder
{
    private const string AdminEmailVariable =
        "ACCP_ADMIN_EMAIL";

    private const string AdminPasswordVariable =
        "ACCP_ADMIN_PASSWORD";

    private const string OfficerResetEmailVariable =
        "ACCP_OFFICER_RESET_EMAIL";

    private const string OfficerResetPasswordVariable =
        "ACCP_OFFICER_RESET_PASSWORD";

    public static async Task SeedRolesAsync(
        IServiceProvider serviceProvider)
    {
        using IServiceScope scope =
            serviceProvider.CreateScope();

        RoleManager<IdentityRole<Guid>> roleManager =
            scope.ServiceProvider
                .GetRequiredService<
                    RoleManager<IdentityRole<Guid>>>();

        UserManager<ApplicationUser> userManager =
            scope.ServiceProvider
                .GetRequiredService<
                    UserManager<ApplicationUser>>();

        IAuditService? auditService =
            scope.ServiceProvider.GetService<IAuditService>();

        string[] roleNames =
        [
            IdentityRoles.User,
            IdentityRoles.Officer,
            IdentityRoles.Admin
        ];

        foreach (string roleName in roleNames)
        {
            bool roleExists =
                await roleManager.RoleExistsAsync(roleName);

            if (!roleExists)
            {
                IdentityResult roleResult =
                    await roleManager.CreateAsync(
                        new IdentityRole<Guid>(roleName));

                EnsureSucceeded(
                    roleResult,
                    $"تعذر إنشاء الدور {roleName}.");
            }
        }

        await SeedAdminFromEnvironmentAsync(
            userManager,
            auditService);

        await ResetOfficerPasswordFromEnvironmentAsync(
            userManager,
            auditService);
    }

    private static async Task SeedAdminFromEnvironmentAsync(
        UserManager<ApplicationUser> userManager,
        IAuditService? auditService)
    {
        string? adminEmail =
            Environment.GetEnvironmentVariable(
                AdminEmailVariable)
            ?.Trim();

        string? adminPassword =
            Environment.GetEnvironmentVariable(
                AdminPasswordVariable);

        bool emailProvided =
            !string.IsNullOrWhiteSpace(adminEmail);

        bool passwordProvided =
            !string.IsNullOrWhiteSpace(adminPassword);

        // إذا لم تُمرر بيانات المدير، يستمر تشغيل المشروع طبيعيًا.
        if (!emailProvided && !passwordProvided)
        {
            return;
        }

        if (!emailProvided || !passwordProvided)
        {
            throw new InvalidOperationException(
                "يجب تحديد ACCP_ADMIN_EMAIL وACCP_ADMIN_PASSWORD معًا.");
        }

        ApplicationUser? adminUser =
            await userManager.FindByEmailAsync(
                adminEmail!);

        var createdNewAdmin = false;
        if (adminUser is null)
        {
            adminUser = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                UserName = adminEmail,
                Email = adminEmail,
                FullName = "مدير النظام",
                IsActive = true,
                EmailConfirmed = true,
                CreatedAtUtc = DateTime.UtcNow
            };

            IdentityResult createResult =
                await userManager.CreateAsync(
                    adminUser,
                    adminPassword!);

            EnsureSucceeded(
                createResult,
                "تعذر إنشاء حساب المدير.");
            createdNewAdmin = true;
        }

        var reactivatedAdmin = false;
        if (!adminUser.IsActive || !adminUser.EmailConfirmed)
        {
            reactivatedAdmin = !adminUser.IsActive;
            adminUser.IsActive = true;
            adminUser.EmailConfirmed = true;

            IdentityResult updateResult =
                await userManager.UpdateAsync(
                    adminUser);

            EnsureSucceeded(
                updateResult,
                "تعذر تفعيل حساب المدير.");
        }

        bool isAdmin =
            await userManager.IsInRoleAsync(
                adminUser,
                IdentityRoles.Admin);

        var grantedAdminRole = false;
        if (!isAdmin)
        {
            IdentityResult addToRoleResult =
                await userManager.AddToRoleAsync(
                    adminUser,
                    IdentityRoles.Admin);

            EnsureSucceeded(
                addToRoleResult,
                "تعذر منح الحساب صلاحية المدير.");
            grantedAdminRole = true;
        }

        // L-05 / NEW-M-07: Emit sealed SYSTEM audit entries for startup admin creation, reactivation, or promotion.
        if (auditService is not null && (createdNewAdmin || reactivatedAdmin || grantedAdminRole))
        {
            var action = createdNewAdmin
                ? AuditAction.AccountCreated
                : AuditAction.AccountActivated;

            var description = createdNewAdmin
                ? "تم إنشاء حساب المدير وتفعيله عبر متغيرات التهيئة عند بدء التشغيل."
                : grantedAdminRole
                    ? "تم منح صلاحية المدير وتفعيل الحساب عبر متغيرات التهيئة عند بدء التشغيل."
                    : "تمت إعادة تفعيل حساب المدير عبر متغيرات التهيئة عند بدء التشغيل.";

            await auditService.WriteAsync(new AuditLogRequest
            {
                Action = action,
                ActorUserId = null,
                ActorEmail = null,
                ActorRole = "SYSTEM",
                EntityType = nameof(ApplicationUser),
                EntityId = adminUser.Id,
                Description = description,
                IsSuccessful = true
            });
        }
    }

    private static async Task ResetOfficerPasswordFromEnvironmentAsync(
        UserManager<ApplicationUser> userManager,
        IAuditService? auditService)
    {
        string? officerEmail =
            Environment.GetEnvironmentVariable(
                OfficerResetEmailVariable)
            ?.Trim();

        string? newPassword =
            Environment.GetEnvironmentVariable(
                OfficerResetPasswordVariable);

        bool emailProvided =
            !string.IsNullOrWhiteSpace(officerEmail);

        bool passwordProvided =
            !string.IsNullOrWhiteSpace(newPassword);

        // بدون المتغيرين لا يتم تنفيذ أي تغيير على حسابات الموظفين.
        if (!emailProvided && !passwordProvided)
        {
            return;
        }

        if (!emailProvided || !passwordProvided)
        {
            throw new InvalidOperationException(
                "يجب تحديد ACCP_OFFICER_RESET_EMAIL و" +
                "ACCP_OFFICER_RESET_PASSWORD معًا.");
        }

        ApplicationUser? officer =
            await userManager.FindByEmailAsync(
                officerEmail!);

        if (officer is null)
        {
            throw new InvalidOperationException(
                $"لم يتم العثور على حساب الموظف {officerEmail}.");
        }

        bool isOfficer =
            await userManager.IsInRoleAsync(
                officer,
                IdentityRoles.Officer);

        if (!isOfficer)
        {
            throw new InvalidOperationException(
                $"الحساب {officerEmail} لا يحمل صلاحية موظف.");
        }

        if (!officer.IsActive)
        {
            throw new InvalidOperationException(
                $"حساب الموظف {officerEmail} غير فعال.");
        }

        if (newPassword!.Length < 12)
        {
            throw new InvalidOperationException(
                "كلمة مرور الموظف في ACCP_OFFICER_RESET_PASSWORD يجب ألا تقل عن 12 حرفًا.");
        }

        string resetToken =
            await userManager.GeneratePasswordResetTokenAsync(
                officer);

        IdentityResult resetResult =
            await userManager.ResetPasswordAsync(
                officer,
                resetToken,
                newPassword!);

        EnsureSucceeded(
            resetResult,
            $"تعذر إعادة تعيين كلمة مرور الموظف {officerEmail}.");

        if (auditService is not null)
        {
            await auditService.WriteAsync(new AuditLogRequest
            {
                Action = AuditAction.AccountPasswordReset,
                ActorUserId = null,
                ActorEmail = null,
                ActorRole = "SYSTEM",
                EntityType = nameof(ApplicationUser),
                EntityId = officer.Id,
                Description = "تمت إعادة تعيين كلمة مرور حساب موظف عبر متغيرات التهيئة عند بدء التشغيل.",
                IsSuccessful = true
            });
        }
    }

    private static void EnsureSucceeded(
        IdentityResult result,
        string message)
    {
        if (result.Succeeded)
        {
            return;
        }

        string errors = string.Join(
            " | ",
            result.Errors.Select(error =>
                error.Description));

        throw new InvalidOperationException(
            $"{message} {errors}");
    }
}
