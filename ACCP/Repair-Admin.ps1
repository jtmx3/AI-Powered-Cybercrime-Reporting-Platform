param(
    [Parameter(Mandatory = $true)][string]$Email,
    [string]$ProjectRoot = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
$accpRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path
$accpWebPath = Join-Path $accpRoot 'ACCP.Web'
$accpInfrastructureProject = Join-Path $accpRoot 'ACCP.Infrastructure\ACCP.Infrastructure.csproj'
if (!(Test-Path -LiteralPath $accpInfrastructureProject) -or
    !(Test-Path -LiteralPath (Join-Path $accpWebPath 'appsettings.json'))) {
    throw 'Save this script in the ACCP solution folder, or pass -ProjectRoot.'
}
if ([string]::IsNullOrWhiteSpace($Email)) {
    throw 'Email must not be empty.'
}

$securePassword = Read-Host 'New Admin Password (hidden; min 12 chars, upper/lower/digit/symbol)' -AsSecureString
$plainPassword = $null
try {
    $plainPassword = [System.Net.NetworkCredential]::new('', $securePassword).Password
    if ([string]::IsNullOrWhiteSpace($plainPassword)) {
        throw 'Password must not be empty.'
    }

    $accpWorkDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('ACCP.AdminRecovery.' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $accpWorkDirectory | Out-Null
    $accpTempProject = Join-Path $accpWorkDirectory 'AdminRecovery.csproj'
    $accpProjectReference = [System.Security.SecurityElement]::Escape($accpInfrastructureProject)

    $accpProjectSource = @"
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
    <ProjectReference Include="$accpProjectReference" />
  </ItemGroup>
</Project>
"@

    $accpProgramSource = @'
using System.ComponentModel.DataAnnotations;
using System.Data;
using ACCP.Application.Auditing;
using ACCP.Application.Security;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

public static class RecoveryProgram
{
    public static async Task<int> Main()
    {
        try
        {
            var root = Environment.GetEnvironmentVariable("ACCP_RECOVERY_ROOT")
                ?? throw new InvalidOperationException("Missing project folder.");
            var email = Environment.GetEnvironmentVariable("ACCP_RECOVERY_EMAIL")
                ?? throw new InvalidOperationException("Missing email.");
            var password = Environment.GetEnvironmentVariable("ACCP_RECOVERY_PASSWORD")
                ?? throw new InvalidOperationException("Missing password.");
            Environment.SetEnvironmentVariable("ACCP_RECOVERY_PASSWORD", null);

            var environmentName = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
                ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT")
                ?? Environments.Production;
            var webRoot = Path.Combine(root, "ACCP.Web");

            var configBuilder = new ConfigurationBuilder()
                .SetBasePath(webRoot)
                .AddJsonFile("appsettings.json", optional: false);

            if (string.Equals(environmentName, Environments.Development, StringComparison.OrdinalIgnoreCase))
            {
                configBuilder.AddJsonFile("appsettings.Development.json", optional: true);
            }

            var configuration = configBuilder
                .AddEnvironmentVariables()
                .Build();
            var connection = configuration.GetConnectionString("DefaultConnection")
                ?? throw new InvalidOperationException("Missing DefaultConnection.");

            var hostEnvironment = new RecoveryHostEnvironment(environmentName, webRoot);

            var services = new ServiceCollection();
            services.AddLogging(options => options.SetMinimumLevel(LogLevel.Warning));
            services.AddSingleton<IConfiguration>(configuration);
            services.AddSingleton<IHostEnvironment>(hostEnvironment);

            var kmsProvider = (configuration["Security:KeyManagement:Provider"] ?? "Environment").Trim();
            if (string.Equals(kmsProvider, "HashiCorpVault", StringComparison.OrdinalIgnoreCase))
            {
                services.AddSingleton<ISecretKeyProvider, HashiCorpVaultKeyProvider>();
            }
            else
            {
                services.AddSingleton<ISecretKeyProvider, EnvironmentKeyManagementService>();
            }

            services.AddSingleton<IDataEncryptionService, AesGcmDataEncryptionService>();
            services.AddSingleton<IPiiMaskingService, PiiMaskingService>();
            services.AddDataProtection();
            services.AddDbContext<AccpDbContext>(options =>
                options.UseSqlServer(connection)
                    .ReplaceService<IModelCacheKeyFactory, AccpModelCacheKeyFactory>());
            services.AddScoped<IAuditService, AuditService>();
            services.AddScoped<IPasswordHasher<ApplicationUser>, Argon2idPasswordHasher>();
            services.AddIdentityCore<ApplicationUser>(RecoveryCore.ConfigureIdentity)
                .AddRoles<IdentityRole<Guid>>()
                .AddEntityFrameworkStores<AccpDbContext>()
                .AddDefaultTokenProviders();

            await using var provider = services.BuildServiceProvider();
            await using var scope = provider.CreateAsyncScope();
            var sp = scope.ServiceProvider;
            var db = sp.GetRequiredService<AccpDbContext>();
            var user = await RecoveryCore.RepairAsync(
                db,
                sp.GetRequiredService<UserManager<ApplicationUser>>(),
                sp.GetRequiredService<RoleManager<IdentityRole<Guid>>>(),
                sp.GetRequiredService<IAuditService>(),
                email,
                password);

            Console.WriteLine("ADMIN_READY: " + user.Email);
            Console.WriteLine("Password verified (Argon2id). Account active; ADMIN role verified; lockout cleared; sealed audit entry written.");
            Console.WriteLine("Database: " + db.Database.GetDbConnection().Database);
            Console.WriteLine("TwoFactorEnabled: " + user.TwoFactorEnabled);
            return 0;
        }
        catch (Exception ex)
        {
            // Only safe operation codes are printed, never connection strings or credentials.
            var detail = ex is RecoveryException safe ? safe.Message
                : ex is SqlException sql ? "SQL_ERROR_" + sql.Number
                : ex.GetType().Name;
            Console.Error.WriteLine("RECOVERY_FAILED: " + detail);
            return 1;
        }
    }
}

public static class RecoveryCore
{
    // Enforces strong staff/admin password standards (min 12 chars, full character classes).
    public static void ConfigureIdentity(IdentityOptions options)
    {
        options.User.RequireUniqueEmail = true;
        options.Password.RequiredLength = 12;
        options.Password.RequireLowercase = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireDigit = true;
        options.Password.RequireNonAlphanumeric = true;
    }

    public static async Task<ApplicationUser> RepairAsync(
        AccpDbContext db,
        UserManager<ApplicationUser> users,
        RoleManager<IdentityRole<Guid>> roles,
        IAuditService auditService,
        string email,
        string password)
    {
        email = email.Trim();
        if (!new EmailAddressAttribute().IsValid(email))
            throw new RecoveryException("INVALID_EMAIL_FORMAT");

        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        if (!await roles.RoleExistsAsync(IdentityRoles.Admin))
            Ensure(await roles.CreateAsync(new IdentityRole<Guid> { Id = Guid.NewGuid(), Name = IdentityRoles.Admin }));

        var user = await users.FindByEmailAsync(email);
        var isNewAccount = user is null;
        if (user is null)
        {
            user = new ApplicationUser
            {
                Id = Guid.NewGuid(), UserName = email, Email = email,
                FullName = "System administrator", IsActive = true,
                EmailConfirmed = true, CreatedAtUtc = DateTime.UtcNow
            };
            Ensure(await users.CreateAsync(user, password));
        }
        else
        {
            user.IsActive = true;
            user.EmailConfirmed = true;
            var token = await users.GeneratePasswordResetTokenAsync(user);
            Ensure(await users.ResetPasswordAsync(user, token, password));
        }

        if (!await users.IsInRoleAsync(user, IdentityRoles.Admin))
            Ensure(await users.AddToRoleAsync(user, IdentityRoles.Admin));
        Ensure(await users.SetLockoutEndDateAsync(user, null));
        Ensure(await users.ResetAccessFailedCountAsync(user));
        Ensure(await users.UpdateSecurityStampAsync(user));

        if (!user.IsActive || !await users.CheckPasswordAsync(user, password) ||
            !await users.IsInRoleAsync(user, IdentityRoles.Admin) || await users.IsLockedOutAsync(user))
            throw new RecoveryException("VERIFICATION_FAILED");

        // Write a KMS-sealed forensic AuditLog entry inside the same Serializable transaction.
        await auditService.WriteAsync(new AuditLogRequest
        {
            Action = isNewAccount ? AuditAction.AccountCreated : AuditAction.AccountPasswordReset,
            ActorUserId = null,
            ActorEmail = null,
            ActorRole = "SYSTEM",
            EntityType = nameof(ApplicationUser),
            EntityId = user.Id,
            Description = isNewAccount
                ? "Administrator account created via Repair-Admin recovery script (Argon2id)."
                : "Administrator credentials reset and account unlocked via Repair-Admin recovery script (Argon2id).",
            IsSuccessful = true
        });

        // Existing authenticator keys, MFA flags and recovery codes are preserved.
        await transaction.CommitAsync();
        return user;
    }

    private static void Ensure(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new RecoveryException("IDENTITY_ERROR: " + string.Join(",", result.Errors.Select(error => error.Code)));
    }
}

public sealed class RecoveryHostEnvironment : IHostEnvironment
{
    public RecoveryHostEnvironment(string environmentName, string contentRootPath)
    {
        EnvironmentName = environmentName;
        ContentRootPath = contentRootPath;
        ContentRootFileProvider = new PhysicalFileProvider(contentRootPath);
    }

    public string EnvironmentName { get; set; }
    public string ApplicationName { get; set; } = "ACCP.Web";
    public string ContentRootPath { get; set; }
    public IFileProvider ContentRootFileProvider { get; set; }
}

public sealed class RecoveryException : Exception
{
    public RecoveryException(string message) : base(message) { }
}
'@

    $accpSucceeded = $false
    try {
        Set-Content -LiteralPath $accpTempProject -Value $accpProjectSource -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $accpWorkDirectory 'Program.cs') -Value $accpProgramSource -Encoding UTF8
        $env:ACCP_RECOVERY_ROOT = $accpRoot
        $env:ACCP_RECOVERY_EMAIL = $Email.Trim()
        $env:ACCP_RECOVERY_PASSWORD = $plainPassword
        $plainPassword = $null
        & dotnet run --project $accpTempProject --verbosity quiet
        if ($LASTEXITCODE -ne 0) {
            throw 'Recovery did not complete. Send the RECOVERY_FAILED line or build error.'
        }
        $accpSucceeded = $true
    }
    finally {
        foreach ($accpVariable in @('ACCP_RECOVERY_ROOT', 'ACCP_RECOVERY_EMAIL', 'ACCP_RECOVERY_PASSWORD',
            'ACCP_ADMIN_EMAIL', 'ACCP_ADMIN_PASSWORD', 'ACCP_OFFICER_RESET_EMAIL', 'ACCP_OFFICER_RESET_PASSWORD')) {
            Remove-Item -LiteralPath "Env:\$accpVariable" -ErrorAction SilentlyContinue
        }
        Remove-Item -LiteralPath $accpWorkDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($accpSucceeded) {
        Write-Host "Ready. Sign in with: $Email"
        & dotnet run --project $accpWebPath
    }
}
finally {
    $plainPassword = $null
    if ($null -ne $securePassword) {
        $securePassword.Dispose()
    }
}
