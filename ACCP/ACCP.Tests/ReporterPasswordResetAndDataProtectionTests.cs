using ACCP.Application.Security;
using ACCP.Domain.Entities;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Web.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace ACCP.Tests;

public sealed class ReporterPasswordResetAndDataProtectionTests
{
    [Fact]
    public async Task RequestResetAsync_SendsToStoredAccountEmail_NotRawRequestInput()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection();
        services.AddDbContext<AccpDbContext>(options => options.UseSqlite(connection));
        services.AddIdentityCore<ApplicationUser>()
            .AddRoles<IdentityRole<Guid>>()
            .AddEntityFrameworkStores<AccpDbContext>()
            .AddDefaultTokenProviders();

        await using var provider = services.BuildServiceProvider();

        await using (var initScope = provider.CreateAsyncScope())
        {
            var db = initScope.ServiceProvider.GetRequiredService<AccpDbContext>();
            await db.Database.EnsureCreatedAsync();

            var roleManager = initScope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();
            await roleManager.CreateAsync(new IdentityRole<Guid>(IdentityRoles.User));
            await roleManager.CreateAsync(new IdentityRole<Guid>(IdentityRoles.Officer));

            var userManager = initScope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

            const string storedReporterEmail = "Reporter.Stored@example.test";
            var reporter = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "Test Reporter",
                UserName = storedReporterEmail,
                Email = storedReporterEmail,
                IsActive = true
            };
            var createReporter = await userManager.CreateAsync(reporter, "Str0ng!Pass#2026");
            Assert.True(createReporter.Succeeded);
            var addUserRole = await userManager.AddToRoleAsync(reporter, IdentityRoles.User);
            Assert.True(addUserRole.Succeeded);

            const string storedOfficerEmail = "Officer.Stored@example.test";
            var officer = new ApplicationUser
            {
                Id = Guid.NewGuid(),
                FullName = "Test Officer",
                UserName = storedOfficerEmail,
                Email = storedOfficerEmail,
                IsActive = true
            };
            var createOfficer = await userManager.CreateAsync(officer, "Str0ng!Pass#2026");
            Assert.True(createOfficer.Succeeded);
            var addOfficerRole = await userManager.AddToRoleAsync(officer, IdentityRoles.Officer);
            Assert.True(addOfficerRole.Succeeded);
        }

        var spySender = new SpyPasswordResetEmailSender();
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["AccountRecovery:PublicBaseUrl"] = "https://wathiq.example.test"
            })
            .Build();

        var service = new ReporterPasswordResetService(
            provider.GetRequiredService<IServiceScopeFactory>(),
            spySender,
            provider.GetRequiredService<IDataProtectionProvider>(),
            config,
            new TestHostEnvironment(),
            new HttpContextAccessor());

        // Request uses different casing and surrounding whitespace than stored user.Email.
        await service.RequestResetAsync("  reporter.stored@example.test  ");

        var delivery = Assert.Single(spySender.Deliveries);
        Assert.Equal("Reporter.Stored@example.test", delivery.RecipientEmail, StringComparer.Ordinal);
        Assert.Equal("https", delivery.ResetLink.Scheme);
        Assert.Equal("wathiq.example.test", delivery.ResetLink.Host);
        Assert.Equal("/reset-password", delivery.ResetLink.AbsolutePath);

        // Staff accounts must never use reporter self-service password reset.
        await service.RequestResetAsync("officer.stored@example.test");
        Assert.Single(spySender.Deliveries);
    }

    [Fact]
    public void DataProtection_PersistKeysToFileSystem_CreatesAndReusesKeyRingInFreshDirectory()
    {
        var tempKeyDir = Path.Combine(
            Path.GetTempPath(),
            "accp-dp-test-" + Guid.NewGuid().ToString("N"));

        try
        {
            var keyDirectory = new DirectoryInfo(tempKeyDir);
            keyDirectory.Create();

            string protectedPayload;
            var writerServices = new ServiceCollection();
            writerServices.AddDataProtection()
                .SetApplicationName("WATHIQ.ACCP")
                .PersistKeysToFileSystem(keyDirectory);

            using (var writerProvider = writerServices.BuildServiceProvider())
            {
                var protector = writerProvider
                    .GetRequiredService<IDataProtectionProvider>()
                    .CreateProtector("ACCP.RuntimeKeyRingTest.v1");

                protectedPayload = protector.Protect("runtime-key-ring-check");
            }

            var generatedKeyFiles = Directory.GetFiles(tempKeyDir, "key-*.xml");
            Assert.NotEmpty(generatedKeyFiles);

            var readerServices = new ServiceCollection();
            readerServices.AddDataProtection()
                .SetApplicationName("WATHIQ.ACCP")
                .PersistKeysToFileSystem(keyDirectory);

            using (var readerProvider = readerServices.BuildServiceProvider())
            {
                var protector = readerProvider
                    .GetRequiredService<IDataProtectionProvider>()
                    .CreateProtector("ACCP.RuntimeKeyRingTest.v1");

                Assert.Equal("runtime-key-ring-check", protector.Unprotect(protectedPayload));
            }
        }
        finally
        {
            if (Directory.Exists(tempKeyDir))
            {
                Directory.Delete(tempKeyDir, recursive: true);
            }
        }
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

    private sealed class TestHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "ACCP.Tests";
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
