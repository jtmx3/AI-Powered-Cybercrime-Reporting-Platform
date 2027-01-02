using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.RateLimiting;
using ACCP.Application.Auditing;
using ACCP.Application.Cases;
using ACCP.Application.Chat;
using ACCP.Application.EvidenceManagement;
using ACCP.Application.Notifications;
using ACCP.Application.Security;
using ACCP.Domain.Enums;
using ACCP.Infrastructure.Data;
using ACCP.Infrastructure.Identity;
using ACCP.Infrastructure.Security;
using ACCP.Infrastructure.Services;
using ACCP.Web.Components;
using ACCP.Web.Security;
using ACCP.Web.Services;
using ACCP.Web.Services.Chat;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Options;
using EvidenceEntity = ACCP.Domain.Entities.Evidence;
using EvidenceRevisionEntity = ACCP.Domain.Entities.EvidenceRevision;

var builder = WebApplication.CreateBuilder(args);

// المرحلة 1: تحصين Kestrel ومنع هجمات MitM وDDoS وSlowloris وضغط الحمولة (Payload Pressure).
builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 15 * 1024 * 1024; // 15 MB hard ceiling
    options.Limits.MaxRequestHeaderCount = 64;
    options.Limits.MaxRequestHeadersTotalSize = 16 * 1024; // 16 KB max headers
    options.Limits.MaxRequestLineSize = 4 * 1024;          // 4 KB max URL line
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(15);
    options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(60);
    options.Limits.MinRequestBodyDataRate =
        new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(10));
    options.Limits.MinResponseDataRate =
        new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(10));

    var maxConnections = builder.Configuration.GetValue<long?>("Security:Kestrel:MaxConcurrentConnections") ?? 2000;
    var maxUpgraded = builder.Configuration.GetValue<long?>("Security:Kestrel:MaxConcurrentUpgradedConnections") ?? 1000;
    options.Limits.MaxConcurrentConnections = maxConnections;
    options.Limits.MaxConcurrentUpgradedConnections = maxUpgraded;

    bool allowTls12Fallback =
        builder.Environment.IsDevelopment() ||
        builder.Configuration.GetValue<bool>("Security:Tls:AllowTls12Fallback");

    options.ConfigureHttpsDefaults(httpsOptions =>
    {
        httpsOptions.SslProtocols = allowTls12Fallback
            ? SslProtocols.Tls13 | SslProtocols.Tls12
            : SslProtocols.Tls13;
    });
});

// تخزين مؤقت في الذاكرة للصفحات العامة غير المصادق عليها لتخفيف الضغط عند الذروة.
builder.Services.AddOutputCache(options =>
{
    options.AddPolicy("PublicAnonymousCache", policy =>
        policy.Expire(TimeSpan.FromSeconds(60))
              .SetVaryByHeader("Accept-Encoding")
              .SetLocking(true));
});

builder.Services.AddHsts(options =>
{
    options.Preload = true;
    options.IncludeSubDomains = true;
    options.MaxAge = TimeSpan.FromDays(365);
});

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders =
        ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.ForwardLimit = 1;

    var configuredProxies = builder.Configuration
        .GetSection("Security:ForwardedHeaders:KnownProxies")
        .Get<string[]>();

    if (configuredProxies is { Length: > 0 })
    {
        foreach (var proxy in configuredProxies)
        {
            if (IPAddress.TryParse(proxy?.Trim(), out var ip))
            {
                options.KnownProxies.Add(ip);
            }
        }
    }

    var configuredNetworks = builder.Configuration
        .GetSection("Security:ForwardedHeaders:KnownNetworks")
        .Get<string[]>();

    if (configuredNetworks is { Length: > 0 })
    {
        foreach (var cidr in configuredNetworks)
        {
            if (!string.IsNullOrWhiteSpace(cidr) &&
                System.Net.IPNetwork.TryParse(cidr.Trim(), out var network))
            {
                options.KnownIPNetworks.Add(network);
            }
        }
    }
});

builder.Services.AddHttpContextAccessor();

// المرحلة 2: إدارة المفاتيح (KMS: Environment أو HashiCorp Vault)، التشفير AES-256-GCM، إخفاء PII، وفحص الأدلة (Heuristic + ClamAV).
var kmsProvider = (builder.Configuration["Security:KeyManagement:Provider"] ?? "Environment").Trim();
if (string.Equals(kmsProvider, "HashiCorpVault", StringComparison.OrdinalIgnoreCase))
{
    builder.Services.AddSingleton<ISecretKeyProvider, HashiCorpVaultKeyProvider>();
}
else
{
    builder.Services.AddSingleton<ISecretKeyProvider, EnvironmentKeyManagementService>();
}

builder.Services.AddSingleton<IDataEncryptionService, AesGcmDataEncryptionService>();
builder.Services.AddSingleton<IPiiMaskingService, PiiMaskingService>();
builder.Services.AddSingleton<HeuristicEvidenceMalwareScanner>();
builder.Services.AddSingleton<IEvidenceMalwareScanner>(sp =>
    new ClamAvEvidenceMalwareScanner(
        sp.GetRequiredService<HeuristicEvidenceMalwareScanner>(),
        sp.GetRequiredService<IConfiguration>(),
        sp.GetRequiredService<ILogger<ClamAvEvidenceMalwareScanner>>()));

var connectionString =
    builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException(
        "Database connection string was not found.");

builder.Services.AddDbContext<AccpDbContext>(options =>
    options.UseSqlServer(connectionString, sqlOptions =>
        {
            sqlOptions.CommandTimeout(15);
            sqlOptions.MaxBatchSize(100);
            sqlOptions.EnableRetryOnFailure(
                maxRetryCount: 3,
                maxRetryDelay: TimeSpan.FromSeconds(5),
                errorNumbersToAdd: null);
        })
        .ReplaceService<IModelCacheKeyFactory, AccpModelCacheKeyFactory>());

// خدمات الصلاحيات وإدارة الموظفين.
builder.Services.AddScoped<CaseAuthorizationService>();
builder.Services.AddScoped<EmployeeManagementService>();

builder.Services.AddScoped<
    ACCP.Web.Security.AdminOfficerWorkloadService>();

builder.Services.AddScoped<
    ACCP.Web.Security.AdminCaseReassignmentService>();

builder.Services.AddScoped<
    ACCP.Web.Security.AdminCaseReopeningService>();

builder.Services.AddScoped<
    ACCP.Web.Security.EmployeeTwoFactorResetService>();

// سجل التدقيق وسلسلة الحيازة الجنائية (HMAC-SHA256 Hash Chain).
builder.Services.AddScoped<
    ACCP.Infrastructure.Services.AuditService>();

builder.Services.AddScoped<
    IAuditService,
    ACCP.Web.Security.AuthorizedAuditService>();

builder.Services.AddScoped<
    ACCP.Infrastructure.Services.AuditIntegrityService>();

builder.Services.AddScoped<
    IAuditIntegrityService,
    ACCP.Web.Security.AuthorizedAuditIntegrityService>();

// الإشعارات.
builder.Services.AddScoped<
    ACCP.Infrastructure.Services.NotificationService>();

builder.Services.AddScoped<
    INotificationService,
    ACCP.Web.Security.AuthorizedNotificationService>();

// حفظ مفاتيح DataProtection خارج wwwroot مع عزل اسم التطبيق وتشفير المفاتيح المخزنة على القرص (M-08).
var dataProtectionKeysDir = new DirectoryInfo(
    Path.Combine(builder.Environment.ContentRootPath, "App_Data", "DataProtectionKeys"));
dataProtectionKeysDir.Create();

var dataProtectionBuilder = builder.Services.AddDataProtection()
    .SetApplicationName("WATHIQ.ACCP")
    .PersistKeysToFileSystem(dataProtectionKeysDir);

var dpCertPath = (builder.Configuration["Security:DataProtection:CertificatePath"] ?? string.Empty).Trim();
var dpUseDpapi = builder.Configuration.GetValue<bool>("Security:DataProtection:UseDpapi");
if (!string.IsNullOrWhiteSpace(dpCertPath))
{
    var dpCertPassword = Environment.GetEnvironmentVariable("ACCP_DATAPROTECTION_CERT_PASSWORD")
        ?? builder.Configuration["Security:DataProtection:CertificatePassword"];
    var dpCertificate = X509CertificateLoader.LoadPkcs12FromFile(dpCertPath, dpCertPassword);
    dataProtectionBuilder.ProtectKeysWithCertificate(dpCertificate);
}
else if (dpUseDpapi)
{
    if (!OperatingSystem.IsWindows())
    {
        throw new PlatformNotSupportedException(
            "Security:DataProtection:UseDpapi is only supported on Windows. Configure KMS or an X.509 certificate on Linux.");
    }

    dataProtectionBuilder.ProtectKeysWithDpapi();
}
else
{
    builder.Services.AddOptions<KeyManagementOptions>()
        .Configure<ISecretKeyProvider>((options, keyProvider) =>
        {
            options.XmlEncryptor = new KmsDataProtectionXmlEncryptor(keyProvider);
        });
}

// استعادة كلمة المرور عبر طابور خلفي غير حاجب (M-10) لمنع كشف الحسابات عبر زمن SMTP.
builder.Services.AddOptions<SmtpPasswordResetOptions>()
    .Bind(builder.Configuration.GetSection("Email:Smtp"));

builder.Services.AddScoped<SmtpPasswordResetEmailSender>();
builder.Services.AddSingleton<IPasswordResetEmailQueue, PasswordResetEmailQueue>();
builder.Services.AddHostedService<PasswordResetEmailBackgroundService>();
builder.Services.AddScoped<
    IPasswordResetEmailSender,
    QueuedPasswordResetEmailSender>();

builder.Services.AddScoped<ReporterPasswordResetService>();

// القضايا والطلبات والأدلة.
builder.Services.AddScoped<
    ICaseService,
    AuthorizedCaseService>();

builder.Services.AddScoped<
    ACCP.Application.CaseStaffing.ICaseStaffRequestService,
    ACCP.Web.Security.AuthorizedCaseStaffRequestService>();

builder.Services.AddScoped<
    IEvidenceService,
    AuthorizedEvidenceService>();

// المرحلة 3: تشفير كلمات المرور باستخدام Argon2id وحماية التسجيل عبر SignalR.
builder.Services.AddScoped<IPasswordHasher<ApplicationUser>, Argon2idPasswordHasher>();
builder.Services.AddSingleton<IRegistrationRateLimiter, RegistrationRateLimiter>();

// الهوية.
builder.Services
    .AddIdentity<ApplicationUser, IdentityRole<Guid>>(options =>
        AccpIdentitySecurityPolicy.ConfigureIdentityOptions(options, builder.Configuration))
    .AddEntityFrameworkStores<AccpDbContext>()
    .AddDefaultTokenProviders();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.Name = builder.Environment.IsDevelopment()
        ? "ACCP.Authentication"
        : "__Host-ACCP.Authentication";
    options.Cookie.Path = "/";
    options.LoginPath = "/login";
    options.AccessDeniedPath = "/access-denied";
    options.ExpireTimeSpan = TimeSpan.FromHours(2);
    options.SlidingExpiration = true;
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
        ? CookieSecurePolicy.SameAsRequest
        : CookieSecurePolicy.Always;

    options.Events ??= new Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationEvents();
    var previousOnSigningIn = options.Events.OnSigningIn;
    options.Events.OnSigningIn = async context =>
    {
        context.Properties.Items["accp.session.issued_utc"] =
            DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

        if (previousOnSigningIn is not null)
        {
            await previousOnSigningIn(context);
        }
    };

    var previousOnValidatePrincipal = options.Events.OnValidatePrincipal;
    options.Events.OnValidatePrincipal = async context =>
    {
        if (previousOnValidatePrincipal is not null)
        {
            await previousOnValidatePrincipal(context);
        }

        if (context.Principal?.Identity?.IsAuthenticated != true)
        {
            return;
        }

        // حد زمني مطلق للجلسة (8 ساعات) يمنع بقاء جلسة مسروقة صالحة للأبد عبر SlidingExpiration.
        if (!context.Properties.Items.TryGetValue("accp.session.issued_utc", out var issuedRaw) ||
            !long.TryParse(issuedRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var issuedUnix) ||
            DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(issuedUnix) > TimeSpan.FromHours(8))
        {
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        }
    };
});

// NEW-M-03: تحصين كوكيز ASP.NET Identity المساعدة (التحقق الثنائي المؤقت، تذكر الجهاز، والمصادقة الخارجية)
// ببادئة __Host- وSameSite=Strict وSecurePolicy=Always خارج بيئة Development.
builder.Services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(
    IdentityConstants.TwoFactorUserIdScheme,
    options => AccpIdentitySecurityPolicy.ConfigureHelperIdentityCookie(
        options,
        "ACCP.Identity.TwoFactorUserId",
        builder.Environment.IsDevelopment(),
        TimeSpan.FromMinutes(5)));

builder.Services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(
    IdentityConstants.TwoFactorRememberMeScheme,
    options => AccpIdentitySecurityPolicy.ConfigureHelperIdentityCookie(
        options,
        "ACCP.Identity.TwoFactorRememberMe",
        builder.Environment.IsDevelopment(),
        TimeSpan.FromMinutes(5)));

builder.Services.Configure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>(
    IdentityConstants.ExternalScheme,
    options => AccpIdentitySecurityPolicy.ConfigureHelperIdentityCookie(
        options,
        "ACCP.Identity.External",
        builder.Environment.IsDevelopment(),
        TimeSpan.FromMinutes(5)));

// تحصين كوكي Antiforgery بوسم Secure (SameAsRequest في Development وAlways في الإنتاج) وبادئة __Host- خارج Development.
builder.Services.AddAntiforgery(options =>
    AccpIdentitySecurityPolicy.ConfigureAntiforgeryOptions(
        options,
        builder.Environment.IsDevelopment()));

builder.Services.Configure<SecurityStampValidatorOptions>(options =>
{
    // تقليص نافذة التحقق من 30 دقيقة إلى دقيقتين لإبطال الجلسات بسرعة على مسارات HTTP والأدلة.
    options.ValidationInterval = TimeSpan.FromMinutes(2);
    options.OnRefreshingPrincipal = context =>
    {
        var current = context.CurrentPrincipal;
        var refreshed = context.NewPrincipal;

        if (current is null || refreshed is null)
            return Task.CompletedTask;

        var oldId = current.FindFirstValue(
            ClaimTypes.NameIdentifier);

        var newId = refreshed.FindFirstValue(
            ClaimTypes.NameIdentifier);

        var oldStamp = current.FindFirstValue(
            "AspNet.Identity.SecurityStamp");

        var newStamp = refreshed.FindFirstValue(
            "AspNet.Identity.SecurityStamp");

        if (StaffTwoFactorFlow.HasCompletedTwoFactor(current) &&
            Guid.TryParse(oldId, out var accountId) &&
            accountId != Guid.Empty &&
            Guid.TryParse(newId, out var refreshedId) &&
            refreshedId == accountId &&
            !string.IsNullOrWhiteSpace(oldStamp) &&
            string.Equals(
                oldStamp,
                newStamp,
                StringComparison.Ordinal) &&
            refreshed.Identity is ClaimsIdentity identity &&
            identity.AuthenticationType ==
                IdentityConstants.ApplicationScheme &&
            !identity.HasClaim("amr", "mfa"))
        {
            identity.AddClaim(new Claim("amr", "mfa"));
        }

        if (Guid.TryParse(oldId, out var exemptAccountId) &&
            exemptAccountId != Guid.Empty &&
            Guid.TryParse(newId, out var refreshedExemptId) &&
            refreshedExemptId == exemptAccountId &&
            !string.IsNullOrWhiteSpace(oldStamp) &&
            string.Equals(
                oldStamp,
                newStamp,
                StringComparison.Ordinal) &&
            current.HasClaim(
                LocalDevelopmentMfaExemption.ClaimType,
                LocalDevelopmentMfaExemption.ClaimValue) &&
            current.FindFirst(
                LocalDevelopmentMfaExemption.ExpiresAtClaimType) is { } expiryClaim &&
            refreshed.Identity is ClaimsIdentity exemptIdentity &&
            exemptIdentity.AuthenticationType ==
                IdentityConstants.ApplicationScheme &&
            !exemptIdentity.HasClaim(
                LocalDevelopmentMfaExemption.ClaimType,
                LocalDevelopmentMfaExemption.ClaimValue))
        {
            exemptIdentity.AddClaim(new Claim(
                LocalDevelopmentMfaExemption.ClaimType,
                LocalDevelopmentMfaExemption.ClaimValue));
            exemptIdentity.AddClaim(new Claim(
                LocalDevelopmentMfaExemption.ExpiresAtClaimType,
                expiryClaim.Value));
        }

        return Task.CompletedTask;
    };
});

builder.Services.AddAuthorization();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<AuthenticationStateProvider, AccpRevalidatingAuthenticationStateProvider>();

// تحصين دوائر Blazor Server وSignalR ضد استنزاف الذاكرة (Circuit Exhaustion DoS).
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents(options =>
    {
        options.DetailedErrors = builder.Environment.IsDevelopment();
        options.DisconnectedCircuitMaxRetained = 50;
        options.DisconnectedCircuitRetentionPeriod = TimeSpan.FromMinutes(2);
        options.MaxBufferedUnacknowledgedRenderBatches = 10;
    })
    .AddHubOptions(options =>
    {
        options.MaximumReceiveMessageSize = 128 * 1024; // 128 KB max SignalR frame
        options.ClientTimeoutInterval = TimeSpan.FromSeconds(60);
    });

builder.Services.AddRazorPages();

// حماية DDoS وتقييد الطلبات (Global + Auth + Recovery + Evidence).
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode =
        StatusCodes.Status429TooManyRequests;

    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
    {
        var ip = GetClientIp(context);

        // NEW-M-02 / L-06: Apply a higher finite static-asset quota strictly to known static prefixes
        // and root files (never GetNoLimiter and never arbitrary *.css / *.png paths).
        if (StaffTwoFactorFlow.IsStaticAssetRequest(context.Request.Path))
        {
            return RateLimitPartition.GetFixedWindowLimiter(
                $"static:{ip}",
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = 600,
                    Window = TimeSpan.FromMinutes(1),
                    QueueLimit = 0,
                    AutoReplenishment = true
                });
        }

        return RateLimitPartition.GetFixedWindowLimiter(
            $"global:{ip}",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 120,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            });
    });

    options.AddPolicy(
        "auth-login",
        context => PostIpPartition(context, "auth-login", permitLimit: 10, windowMinutes: 5));

    // عزل تنزيل ورفع وفك تشفير الأدلة والمرفقات (Bulkhead) لمنع استنزاف الذاكرة تحت الضغط.
    options.AddConcurrencyLimiter("evidence-view", limiterOptions =>
    {
        limiterOptions.PermitLimit = 24;
        limiterOptions.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
        limiterOptions.QueueLimit = 32;
    });

    options.AddPolicy(
        "reporter-recovery-request",
        context => RecoveryPartition(context, 3));

    options.AddPolicy(
        "reporter-recovery-reset",
        context => RecoveryPartition(context, 10));

    options.OnRejected = async (context, cancellationToken) =>
    {
        var response = context.HttpContext.Response;

        response.StatusCode =
            StatusCodes.Status429TooManyRequests;

        response.ContentType = "text/plain; charset=utf-8";
        response.Headers["Cache-Control"] = "no-store";

        if (context.Lease.TryGetMetadata(
            MetadataName.RetryAfter,
            out var retryAfter))
        {
            response.Headers["Retry-After"] =
                Math.Max(
                    1,
                    Math.Ceiling(retryAfter.TotalSeconds))
                .ToString(
                    CultureInfo.InvariantCulture);
        }

        await response.WriteAsync(
            "تجاوزت الحد المسموح من المحاولات. انتظر بضع دقائق ثم حاول مجددًا.",
            cancellationToken);
    };
});

// المرحلة 4: حواجز الأمان للذكاء الاصطناعي (AI Guardrails + عزل السياق + System Prompt الصارم).
builder.Services.AddSingleton<IIntakePromptGuard, IntakePromptGuard>();
builder.Services.AddScoped<UnavailableCaseIntakeAssistant>();
builder.Services.Configure<OllamaAssistantOptions>(
    builder.Configuration.GetSection("AI:Ollama"));
// NEW-H-02: تعطيل إعادة التوجيه التلقائي (AllowAutoRedirect = false) لمنع تجاوز قائمة AllowedRemoteHosts / HTTPS عبر ردود 3xx.
builder.Services.AddHttpClient<OllamaCaseIntakeAssistant>((serviceProvider, client) =>
{
    var options = serviceProvider
        .GetRequiredService<IOptions<OllamaAssistantOptions>>()
        .Value;
    client.BaseAddress = options.GetValidatedEndpoint();
    client.Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds);
})
.ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    SslOptions =
    {
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
    }
});
builder.Services.AddHttpClient<OllamaIntakeImageAnalyzer>((serviceProvider, client) =>
{
    var options = serviceProvider
        .GetRequiredService<IOptions<OllamaAssistantOptions>>()
        .Value;
    if (options.HasSecureEndpoint)
    {
        client.BaseAddress = options.GetValidatedEndpoint();
    }
    client.Timeout = Timeout.InfiniteTimeSpan;
})
.ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    SslOptions =
    {
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
    }
});
builder.Services.AddHttpClient(GatewayBackedNsfwImageClassifier.HttpClientName, client =>
{
    client.Timeout = TimeSpan.FromSeconds(20);
})
.ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    SslOptions =
    {
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
    }
});
builder.Services.AddHttpClient(OllamaGatewayAudioTranscriber.HttpClientName, client =>
{
    client.Timeout = TimeSpan.FromSeconds(45);
})
.ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    SslOptions =
    {
        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
    }
});
builder.Services.AddScoped<IIntakeImageAnalyzer>(serviceProvider =>
    serviceProvider.GetRequiredService<OllamaIntakeImageAnalyzer>());
builder.Services.AddScoped<IIntakeAudioTranscriber, OllamaGatewayAudioTranscriber>();
builder.Services.AddScoped<ICaseIntakeAssistant>(sp =>
{
    var ollamaOptions = sp
        .GetRequiredService<IOptions<OllamaAssistantOptions>>()
        .Value;
    var safeEndpointForEnvironment = builder.Environment.IsDevelopment()
        ? ollamaOptions.HasSecureLocalEndpoint || ollamaOptions.HasSecureRemoteEndpoint
        : ollamaOptions.HasSecureRemoteEndpoint;
    ICaseIntakeAssistant provider = ollamaOptions.Enabled && safeEndpointForEnvironment
        ? sp.GetRequiredService<OllamaCaseIntakeAssistant>()
        : sp.GetRequiredService<UnavailableCaseIntakeAssistant>();

    return new GuardedCaseIntakeAssistant(
        provider,
        sp.GetRequiredService<IIntakePromptGuard>(),
        sp.GetRequiredService<ILogger<GuardedCaseIntakeAssistant>>());
});

builder.Services.AddScoped<
    ACCP.Application.Chat.IIntakeConversationService,
    ACCP.Web.Services.Chat.IntakeConversationService>();

builder.Services.AddScoped<
    ACCP.Application.Chat.IIntakeAssistantWorkflow,
    ACCP.Web.Services.Chat.IntakeAssistantWorkflow>();

builder.Services.AddScoped<
    ACCP.Application.Chat.IIntakeFormalReportService,
    ACCP.Web.Services.Chat.IntakeFormalReportService>();

builder.Services.Configure<ACCP.Infrastructure.Security.OnnxSensitiveMediaOptions>(options =>
{
    builder.Configuration
        .GetSection(ACCP.Infrastructure.Security.OnnxSensitiveMediaOptions.SectionName)
        .Bind(options);
    options.ContentRootPath = builder.Environment.ContentRootPath;
});
builder.Services.AddSingleton<ACCP.Infrastructure.Security.LocalIntakeSensitiveMediaGate>();
builder.Services.AddSingleton<ACCP.Infrastructure.Security.FalconsaiOnnxNsfwClassifier>();
builder.Services.AddSingleton<ACCP.Infrastructure.Security.ILocalNsfwImageClassifier>(sp =>
    new GatewayBackedNsfwImageClassifier(
        sp.GetRequiredService<ACCP.Infrastructure.Security.FalconsaiOnnxNsfwClassifier>(),
        sp.GetRequiredService<IHttpClientFactory>(),
        sp.GetRequiredService<IOptions<OllamaAssistantOptions>>(),
        sp.GetRequiredService<ILogger<GatewayBackedNsfwImageClassifier>>()));
builder.Services.AddSingleton<
    ACCP.Application.Chat.IIntakeSensitiveMediaGate,
    ACCP.Infrastructure.Security.OnnxIntakeSensitiveMediaGate>();

builder.Services.AddScoped<
    ACCP.Application.Chat.IIntakeAttachmentService,
    ACCP.Web.Services.Chat.IntakeAttachmentService>();

builder.Services.AddScoped<
    ACCP.Application.Chat.IStaffIntakeHistoryService,
    ACCP.Web.Services.Chat.StaffIntakeHistoryService>();

builder.Services.AddScoped<
    ACCP.Web.Services.NotificationReadState>();

var app = builder.Build();

var staffHistoryRegistered = app.Services
    .GetRequiredService<
        Microsoft.Extensions.DependencyInjection.IServiceProviderIsService>()
    .IsService(
        typeof(ACCP.Application.Chat.IStaffIntakeHistoryService));

var sensitiveMediaGate = app.Services
    .GetRequiredService<ACCP.Application.Chat.IIntakeSensitiveMediaGate>();
var startupOllamaOptions = app.Services
    .GetRequiredService<IOptions<OllamaAssistantOptions>>()
    .Value;
var ollamaSafeForEnv = app.Environment.IsDevelopment()
    ? startupOllamaOptions.HasSecureLocalEndpoint || startupOllamaOptions.HasSecureRemoteEndpoint
    : startupOllamaOptions.HasSecureRemoteEndpoint;
var activeAiProviderName = startupOllamaOptions.Enabled && ollamaSafeForEnv
    ? $"OllamaCaseIntakeAssistant (model={startupOllamaOptions.Model}, timeout={startupOllamaOptions.TimeoutSeconds}s)"
    : "UnavailableCaseIntakeAssistant (deterministic fallback only)";

app.Logger.LogInformation(
    "ACCP startup PID {ProcessId}: StaffIntakeHistoryService registered = {Registered}; LocalSensitiveMediaClassifier available = {MediaClassifierAvailable}; IntakeAI = {IntakeAiProvider}",
    Environment.ProcessId,
    staffHistoryRegistered,
    sensitiveMediaGate.IsImageScreeningAvailable,
    activeAiProviderName);

if (!app.Environment.IsDevelopment())
{
    // M-04 & M-08: Fail fast at startup outside Development if KMS, AES-256-GCM encryption,
    // audit sealing, or DataProtection key-at-rest encryption is not active.
    var keyProvider = app.Services.GetRequiredService<ISecretKeyProvider>();
    if (!keyProvider.IsProductionKeyConfigured)
    {
        throw new InvalidOperationException(
            "Production KMS key provider (ISecretKeyProvider) must be configured outside Development.");
    }

    var encryptionService = app.Services.GetRequiredService<IDataEncryptionService>();
    if (encryptionService is AesGcmDataEncryptionService aesEncryption &&
        aesEncryption.AllowLegacyPlaintextRead)
    {
        app.Logger.LogWarning(
            "ACCP Security Warning (M-04): Security:Encryption:AllowLegacyPlaintextRead is enabled outside Development. " +
            "Disable it as soon as legacy plaintext migration completes.");
    }

    var keyManagementOptions = app.Services.GetRequiredService<IOptions<KeyManagementOptions>>().Value;
    if (keyManagementOptions.XmlEncryptor is null)
    {
        throw new InvalidOperationException(
            "DataProtection key encryption at rest (XmlEncryptor) must be configured outside Development.");
    }

    using (var diVerifyScope = app.Services.CreateScope())
    {
        _ = diVerifyScope.ServiceProvider.GetRequiredService<IAuditService>();
    }

    var configuredAllowedHosts = (app.Configuration["AllowedHosts"] ?? string.Empty).Trim();
    if (string.IsNullOrWhiteSpace(configuredAllowedHosts) ||
        configuredAllowedHosts
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(host => host == "*"))
    {
        app.Logger.LogWarning(
            "ACCP Security Warning (H-06): AllowedHosts is empty or contains wildcard '*' outside Development. " +
            "Configure explicit production hostnames via AllowedHosts to prevent Host header poisoning.");
    }

    var knownProxies = app.Configuration
        .GetSection("Security:ForwardedHeaders:KnownProxies")
        .Get<string[]>();
    var knownNetworks = app.Configuration
        .GetSection("Security:ForwardedHeaders:KnownNetworks")
        .Get<string[]>();

    var hasKnownProxy = knownProxies is { Length: > 0 } &&
        knownProxies.Any(proxy => IPAddress.TryParse(proxy?.Trim(), out _));
    var hasKnownNetwork = knownNetworks is { Length: > 0 } &&
        knownNetworks.Any(cidr =>
            !string.IsNullOrWhiteSpace(cidr) &&
            System.Net.IPNetwork.TryParse(cidr.Trim(), out _));

    if (!hasKnownProxy && !hasKnownNetwork)
    {
        if (app.Configuration.GetValue<bool>("Security:ForwardedHeaders:RequireTrustedProxy"))
        {
            throw new InvalidOperationException(
                "Security:ForwardedHeaders:RequireTrustedProxy is enabled outside Development, " +
                "but both KnownProxies and KnownNetworks are empty.");
        }

        app.Logger.LogWarning(
            "ACCP Security Warning (H-06): Both Security:ForwardedHeaders:KnownProxies and KnownNetworks are empty outside Development. " +
            "Configure trusted reverse-proxy IPs or CIDRs when deployed behind a proxy/WAF so forwarded client IPs and HTTPS scheme headers are honored safely.");
    }

    if (!app.Configuration.GetValue<bool>("Security:Antivirus:ClamAv:Enabled"))
    {
        app.Logger.LogWarning(
            "ACCP Security Warning (M-05): Security:Antivirus:ClamAv:Enabled is false outside Development. " +
            "Enable ClamAV INSTREAM scanning with FailClosed=true for production evidence and attachment uploads.");
    }

    if (!app.Configuration.GetValue<bool>("Security:Auth:RequireConfirmedReporterEmail"))
    {
        app.Logger.LogWarning(
            "ACCP Security Warning (M-10): Security:Auth:RequireConfirmedReporterEmail is false outside Development. " +
            "Enable confirmed-email enforcement once production email verification is configured.");
    }

    var onnxSha256 = (app.Configuration[$"{ACCP.Infrastructure.Security.OnnxSensitiveMediaOptions.SectionName}:ExpectedSha256"]
        ?? Environment.GetEnvironmentVariable(ACCP.Infrastructure.Security.OnnxSensitiveMediaOptions.ModelSha256EnvVar)
        ?? string.Empty).Trim();
    if (sensitiveMediaGate.IsImageScreeningAvailable && string.IsNullOrWhiteSpace(onnxSha256))
    {
        app.Logger.LogWarning(
            "ACCP Security Warning (NEW-M-09): Local ONNX sensitive-media classifier is active outside Development without ExpectedSha256 pinning. " +
            "Configure AI:SensitiveMedia:ExpectedSha256 or ACCP_SENSITIVE_MEDIA_ONNX_MODEL_SHA256 to verify model integrity on load.");
    }
}

// NEW-M-07: Defaults to true for local/dev workflows; hardened Docker stacks using least-privilege
// SQL logins (wathiq_app_login without DDL privileges) set Security:Database:RunMigrationsOnStartup=false.
var runMigrationsOnStartup =
    app.Configuration.GetValue<bool?>("Security:Database:RunMigrationsOnStartup") ?? true;
if (runMigrationsOnStartup)
{
    using var migrationScope = app.Services.CreateScope();
    var migrationDb = migrationScope.ServiceProvider
        .GetRequiredService<AccpDbContext>();

    await migrationDb.Database.MigrateAsync();
}
else
{
    app.Logger.LogInformation(
        "ACCP startup: Security:Database:RunMigrationsOnStartup is false; skipping runtime EF Core MigrateAsync for least-privilege SQL execution.");
}

await IdentitySeeder.SeedRolesAsync(app.Services);

app.UseForwardedHeaders();
app.UseAccpSecurityHeaders();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler(
        "/Error",
        createScopeForErrors: true);

    app.UseHsts();
}

app.UseStatusCodePagesWithReExecute(
    "/not-found",
    createScopeForStatusCodePages: true);

// NEW-M-02: Never re-execute Blazor SSR (/not-found + NavMenu DB queries) for missing static-asset paths.
app.Use(async (context, next) =>
{
    if (IsStaticAssetExtensionPath(context.Request.Path))
    {
        var statusCodePages = context.Features.Get<Microsoft.AspNetCore.Diagnostics.IStatusCodePagesFeature>();
        if (statusCodePages is not null)
        {
            statusCodePages.Enabled = false;
        }
    }

    await next();
});

app.UseHttpsRedirection();
app.UseRouting();
app.UseOutputCache();
// تقييد الطلبات قبل المصادقة لمنع استنزاف قاعدة البيانات أثناء هجمات DDoS أو التخمين.
app.UseRateLimiter();
app.UseAuthentication();
app.UseRequiredOfficerTwoFactor();
app.UseAuthorization();
app.UseAntiforgery();

app.MapStaticAssets();

// عرض الدليل الحالي.
app.MapGet(
    "/evidence/{id:guid}/view",
    async (
        Guid id,
        ClaimsPrincipal currentUser,
        HttpContext httpContext,
        AccpDbContext dbContext,
        IWebHostEnvironment environment,
        CaseAuthorizationService authorizationService,
        IAuditService auditService,
        IDataEncryptionService encryptionService) =>
    {
        var actor =
            await authorizationService.GetCurrentActorAsync(
                httpContext.RequestAborted);

        if (actor is null)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                null,
                nameof(EvidenceEntity),
                id,
                "تم رفض محاولة فتح دليل بسبب هوية مستخدم غير صالحة.",
                false,
                "تعذر التعرف على معرّف المستخدم.");

            return Results.Unauthorized();
        }

        Guid currentUserId = actor.UserId;

        var evidence = await dbContext.EvidenceItems
            .AsNoTracking()
            .Where(item => item.Id == id)
            .Select(item => new
            {
                item.Id,
                item.CyberCaseId,
                item.OriginalFileName,
                item.StorageKey,
                item.ContentType,
                item.Sha256Hash,
                item.IsRestricted,
                item.IsDisclosedToOfficer,
                ReporterId = item.CyberCase.ReporterId
            })
            .FirstOrDefaultAsync(
                httpContext.RequestAborted);

        if (evidence is null)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                null,
                nameof(EvidenceEntity),
                id,
                "تم رفض محاولة فتح دليل غير متاح.",
                false,
                "الدليل غير موجود.");

            return Results.NotFound();
        }

        var decision = await authorizationService.CheckAsync(
            evidence.CyberCaseId,
            CasePermission.ReadDetails,
            httpContext.RequestAborted);

        bool isReporter =
            decision.Actor is not null &&
            decision.Actor.HasRole(IdentityRoles.User) &&
            evidence.ReporterId == currentUserId;

        bool officerCanViewEvidence =
            decision.Actor is not null &&
            decision.Actor.HasRole(IdentityRoles.Officer) &&
            (!evidence.IsRestricted ||
             evidence.IsDisclosedToOfficer);

        if (!decision.IsAllowed ||
            decision.Actor?.UserId != currentUserId ||
            (!isReporter && !officerCanViewEvidence))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                evidence.CyberCaseId,
                nameof(EvidenceEntity),
                evidence.Id,
                "تم رفض محاولة فتح دليل دون صلاحية.",
                false,
                "المستخدم لا يملك صلاحية عرض الدليل.");

            return Results.NotFound();
        }

        string evidenceRoot = Path.GetFullPath(
            Path.Combine(
                environment.ContentRootPath,
                "App_Data",
                "Evidence"));

        string fullFilePath = Path.GetFullPath(
            Path.Combine(
                evidenceRoot,
                evidence.StorageKey));

        string allowedRoot =
            evidenceRoot.TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;

        if (!fullFilePath.StartsWith(
            allowedRoot,
            OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                evidence.CyberCaseId,
                nameof(EvidenceEntity),
                evidence.Id,
                "تم رفض فتح دليل بسبب مسار تخزين غير صالح.",
                false,
                "فشل التحقق الأمني من مسار الدليل.");

            return Results.NotFound();
        }

        if (!File.Exists(fullFilePath))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.EvidenceViewed,
                currentUser,
                evidence.CyberCaseId,
                nameof(EvidenceEntity),
                evidence.Id,
                "تعذر فتح الدليل.",
                false,
                "ملف الدليل غير موجود في التخزين.");

            return Results.NotFound();
        }

        byte[] decryptedBytes;
        try
        {
            var storedBytes = await File.ReadAllBytesAsync(fullFilePath, httpContext.RequestAborted);
            decryptedBytes = encryptionService.DecryptBytes(
                storedBytes,
                AesGcmDataEncryptionService.EvidenceFilePurpose);
        }
        catch (CryptographicException)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                evidence.CyberCaseId,
                nameof(EvidenceEntity),
                evidence.Id,
                "فشل فك تشفير الدليل أو اكتشاف تلاعب محتمل ببيانات التخزين.",
                false,
                "AES-GCM authentication failed.");

            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }

        if (!VerifySha256ConstantTime(decryptedBytes, evidence.Sha256Hash))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                evidence.CyberCaseId,
                nameof(EvidenceEntity),
                evidence.Id,
                "فشل التحقق من بصمة SHA-256 للدليل؛ تم منع العرض لاحتمال التلاعب.",
                false,
                "SHA-256 integrity mismatch.");

            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }

        var rangeAudit = FileDownloadRangeAudit.Evaluate(
            httpContext.Request,
            decryptedBytes.LongLength);

        if (rangeAudit.ShouldWriteViewAudit)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.EvidenceViewed,
                currentUser,
                evidence.CyberCaseId,
                nameof(EvidenceEntity),
                evidence.Id,
                FileDownloadRangeAudit.FormatAuditDescription(
                    "تم فتح الدليل الحالي بعد التحقق من سلامته.",
                    rangeAudit,
                    decryptedBytes.LongLength),
                true);
        }

        ApplyEvidenceSandboxHeaders(httpContext);

        bool isPdf = string.Equals(evidence.ContentType, "application/pdf", StringComparison.OrdinalIgnoreCase);
        string? downloadName = isPdf ? SanitizeDownloadFileName(evidence.OriginalFileName, "evidence.pdf") : null;

        return Results.File(
            decryptedBytes,
            evidence.ContentType,
            fileDownloadName: downloadName,
            enableRangeProcessing: true);
    })
    .RequireAuthorization()
    .RequireRateLimiting("evidence-view");

// حفظ مرفق محادثة (تسجيل صوتي، صورة، أو PDF) مشفّراً ومنقّى في قاعدة البيانات.
app.MapPost(
    "/api/intake-attachments/{conversationId:guid}/{messageId:guid}",
    async (
        Guid conversationId,
        Guid messageId,
        HttpContext httpContext,
        Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery,
        ACCP.Application.Chat.IIntakeAttachmentService attachmentService) =>
    {
        if (!httpContext.Request.HasFormContentType)
        {
            return Results.BadRequest(new { error = "طلب رفع غير صالح." });
        }

        try
        {
            await antiforgery.ValidateRequestAsync(httpContext);
        }
        catch (Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException)
        {
            return Results.BadRequest(new { error = "تعذر التحقق من الجلسة. حدّث الصفحة وحاول مجددًا." });
        }

        var form = await httpContext.Request.ReadFormAsync(httpContext.RequestAborted);
        var file = form.Files.GetFile("file");
        if (file is null || file.Length <= 0 || file.Length > ACCP.Web.Services.Chat.IntakeAttachmentService.MaximumFileSizeBytes)
        {
            return Results.BadRequest(new { error = "الملف فارغ أو يتجاوز الحد المسموح (10 ميغابايت)." });
        }

        int? durationSeconds = null;
        if (form.TryGetValue("durationSeconds", out var rawDuration) &&
            !string.IsNullOrWhiteSpace(rawDuration))
        {
            if (!int.TryParse(rawDuration, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedDuration) ||
                parsedDuration <= 0 ||
                parsedDuration > 3600)
            {
                return Results.BadRequest(new { error = "مدة التسجيل الصوتي غير صالحة (يجب أن تكون بين ثانية واحدة و3600 ثانية)." });
            }

            durationSeconds = parsedDuration;
        }

        byte[] data;
        try
        {
            await using var stream = file.OpenReadStream();
            data = await ReadBoundedBytesAsync(
                stream,
                ACCP.Web.Services.Chat.IntakeAttachmentService.MaximumFileSizeBytes,
                httpContext.RequestAborted);
        }
        catch (InvalidOperationException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }

        try
        {
            var saved = await attachmentService.SaveAsync(
                conversationId,
                messageId,
                file.FileName,
                data,
                durationSeconds,
                httpContext.RequestAborted);

            return Results.Ok(saved);
        }
        catch (UnauthorizedAccessException)
        {
            return Results.Forbid();
        }
        catch (ACCP.Application.Chat.SensitiveMediaWithheldException)
        {
            return Results.UnprocessableEntity(new
            {
                status = ACCP.Application.Chat.IntakeSensitiveMediaConstants.NonDescriptiveUiStatus,
                error = "حفاظًا على خصوصيتك، لم يُحفظ هذا المرفق ولم يُحلّل."
            });
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    })
    .RequireAuthorization(policy => policy.RequireRole(IdentityRoles.User))
    .RequireRateLimiting("evidence-view");

// تشغيل أو عرض مرفق محادثة محفوظ في قاعدة البيانات بعد فك التشفير والتحقق من سلامته.
app.MapGet(
    "/intake-attachments/{id:guid}",
    (
        Guid id,
        ClaimsPrincipal currentUser,
        HttpContext httpContext,
        AccpDbContext dbContext,
        CaseAuthorizationService authorizationService,
        IAuditService auditService,
        IDataEncryptionService encryptionService) =>
        IntakeAttachmentDownloadHandler.HandleAsync(
            id,
            currentUser,
            httpContext,
            dbContext,
            authorizationService,
            auditService,
            encryptionService))
    .RequireAuthorization()
    .RequireRateLimiting("evidence-view");

// عرض نسخة محفوظة من الدليل.
app.MapGet(
    "/evidence-revisions/{id:guid}/view",
    async (
        Guid id,
        ClaimsPrincipal currentUser,
        HttpContext httpContext,
        AccpDbContext dbContext,
        IWebHostEnvironment environment,
        CaseAuthorizationService authorizationService,
        IAuditService auditService,
        IDataEncryptionService encryptionService) =>
    {
        var actor =
            await authorizationService.GetCurrentActorAsync(
                httpContext.RequestAborted);

        if (actor is null)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                null,
                nameof(EvidenceRevisionEntity),
                id,
                "تم رفض محاولة فتح نسخة دليل بسبب هوية مستخدم غير صالحة.",
                false,
                "تعذر التعرف على معرّف المستخدم.");

            return Results.Unauthorized();
        }

        Guid currentUserId = actor.UserId;

        var revision = await dbContext.EvidenceRevisions
            .AsNoTracking()
            .Where(item => item.Id == id)
            .Select(item => new
            {
                item.Id,
                item.EvidenceId,
                item.VersionNumber,
                item.OriginalFileName,
                item.StorageKey,
                item.ContentType,
                item.Sha256Hash,
                CyberCaseId = item.Evidence.CyberCaseId,
                ReporterId = item.Evidence.CyberCase.ReporterId,
                item.Evidence.IsRestricted,
                item.Evidence.IsDisclosedToOfficer
            })
            .FirstOrDefaultAsync(
                httpContext.RequestAborted);

        if (revision is null)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                null,
                nameof(EvidenceRevisionEntity),
                id,
                "تم رفض محاولة فتح نسخة دليل غير متاحة.",
                false,
                "نسخة الدليل غير موجودة.");

            return Results.NotFound();
        }

        var decision = await authorizationService.CheckAsync(
            revision.CyberCaseId,
            CasePermission.ReadDetails,
            httpContext.RequestAborted);

        bool reporterOwnsCase =
            decision.Actor is not null &&
            decision.Actor.HasRole(IdentityRoles.User) &&
            revision.ReporterId == currentUserId;

        int latestVersionNumber =
            await dbContext.EvidenceRevisions
                .AsNoTracking()
                .Where(item =>
                    item.EvidenceId == revision.EvidenceId)
                .Select(item => (int?)item.VersionNumber)
                .MaxAsync()
            ?? 0;

        bool reporterCanViewRevision =
            reporterOwnsCase &&
            revision.VersionNumber == latestVersionNumber;

        bool officerCanViewRevision =
            decision.Actor is not null &&
            decision.Actor.HasRole(IdentityRoles.Officer) &&
            (!revision.IsRestricted ||
             revision.IsDisclosedToOfficer);

        if (!decision.IsAllowed ||
            decision.Actor?.UserId != currentUserId ||
            (!reporterCanViewRevision &&
             !officerCanViewRevision))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                revision.CyberCaseId,
                nameof(EvidenceRevisionEntity),
                revision.Id,
                "تم رفض محاولة فتح نسخة سابقة من الدليل دون صلاحية.",
                false,
                "المستخدم لا يملك صلاحية عرض نسخة الدليل.");

            return Results.NotFound();
        }

        string evidenceRoot = Path.GetFullPath(
            Path.Combine(
                environment.ContentRootPath,
                "App_Data",
                "Evidence"));

        string fullFilePath = Path.GetFullPath(
            Path.Combine(
                evidenceRoot,
                revision.StorageKey));

        string allowedRoot =
            evidenceRoot.TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;

        if (!fullFilePath.StartsWith(
            allowedRoot,
            OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                revision.CyberCaseId,
                nameof(EvidenceRevisionEntity),
                revision.Id,
                "تم رفض فتح نسخة دليل بسبب مسار تخزين غير صالح.",
                false,
                "فشل التحقق الأمني من مسار نسخة الدليل.");

            return Results.NotFound();
        }

        if (!File.Exists(fullFilePath))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.EvidenceViewed,
                currentUser,
                revision.CyberCaseId,
                nameof(EvidenceRevisionEntity),
                revision.Id,
                "تعذر فتح نسخة الدليل.",
                false,
                "ملف نسخة الدليل غير موجود في التخزين.");

            return Results.NotFound();
        }

        byte[] decryptedBytes;
        try
        {
            var storedBytes = await File.ReadAllBytesAsync(fullFilePath, httpContext.RequestAborted);
            decryptedBytes = encryptionService.DecryptBytes(
                storedBytes,
                AesGcmDataEncryptionService.EvidenceFilePurpose);
        }
        catch (CryptographicException)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                revision.CyberCaseId,
                nameof(EvidenceRevisionEntity),
                revision.Id,
                "فشل فك تشفير نسخة الدليل أو اكتشاف تلاعب محتمل ببيانات التخزين.",
                false,
                "AES-GCM authentication failed.");

            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }

        if (!VerifySha256ConstantTime(decryptedBytes, revision.Sha256Hash))
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.AccessDenied,
                currentUser,
                revision.CyberCaseId,
                nameof(EvidenceRevisionEntity),
                revision.Id,
                "فشل التحقق من بصمة SHA-256 لنسخة الدليل؛ تم منع العرض لاحتمال التلاعب.",
                false,
                "SHA-256 integrity mismatch.");

            return Results.StatusCode(StatusCodes.Status500InternalServerError);
        }

        var rangeAudit = FileDownloadRangeAudit.Evaluate(
            httpContext.Request,
            decryptedBytes.LongLength);

        if (rangeAudit.ShouldWriteViewAudit)
        {
            await WriteEvidenceAuditAsync(
                auditService,
                dbContext,
                AuditAction.EvidenceViewed,
                currentUser,
                revision.CyberCaseId,
                nameof(EvidenceRevisionEntity),
                revision.Id,
                FileDownloadRangeAudit.FormatAuditDescription(
                    "تم فتح نسخة محفوظة من الدليل بعد التحقق من سلامتها.",
                    rangeAudit,
                    decryptedBytes.LongLength),
                true);
        }

        ApplyEvidenceSandboxHeaders(httpContext);

        bool isPdf = string.Equals(revision.ContentType, "application/pdf", StringComparison.OrdinalIgnoreCase);
        string? downloadName = isPdf ? SanitizeDownloadFileName(revision.OriginalFileName, "evidence-revision.pdf") : null;

        return Results.File(
            decryptedBytes,
            revision.ContentType,
            fileDownloadName: downloadName,
            enableRangeProcessing: true);
    })
    .RequireAuthorization()
    .RequireRateLimiting("evidence-view");

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.MapRazorPages();

app.Run();

static string GetClientIp(HttpContext context)
{
    var address = context.Connection.RemoteIpAddress;
    if (address?.IsIPv4MappedToIPv6 == true)
    {
        address = address.MapToIPv4();
    }

    return address?.ToString() ?? "unknown-client";
}

static RateLimitPartition<string> PostIpPartition(
    HttpContext context,
    string policyName,
    int permitLimit,
    int windowMinutes)
{
    if (!HttpMethods.IsPost(context.Request.Method))
    {
        return RateLimitPartition.GetNoLimiter($"{policyName}-read");
    }

    return RateLimitPartition.GetFixedWindowLimiter(
        $"{policyName}:{GetClientIp(context)}",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = permitLimit,
            Window = TimeSpan.FromMinutes(windowMinutes),
            QueueLimit = 0,
            AutoReplenishment = true
        });
}

static RateLimitPartition<string> RecoveryPartition(
    HttpContext context,
    int permitLimit) =>
    PostIpPartition(context, "recovery", permitLimit, windowMinutes: 5);

static void ApplyEvidenceSandboxHeaders(HttpContext httpContext)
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

static bool VerifySha256ConstantTime(byte[] content, string? expectedHex)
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

static bool IsStaticAssetExtensionPath(PathString path)
{
    var value = path.Value;
    if (string.IsNullOrEmpty(value))
    {
        return false;
    }

    return StaffTwoFactorFlow.IsStaticAssetRequest(path)
        || value.EndsWith(".css", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".js", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".svg", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".png", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".webp", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".ico", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".woff2", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".woff", StringComparison.OrdinalIgnoreCase)
        || value.EndsWith(".map", StringComparison.OrdinalIgnoreCase);
}

static string SanitizeDownloadFileName(string? originalName, string fallback) =>
    IntakeAttachmentDownloadHandler.SanitizeDownloadFileName(originalName, fallback);

static async Task<byte[]> ReadBoundedBytesAsync(
    Stream stream,
    long maxBytes,
    CancellationToken cancellationToken)
{
    using var ms = new MemoryStream();
    var buffer = new byte[64 * 1024];
    long total = 0;

    while (true)
    {
        var read = await stream.ReadAsync(buffer, cancellationToken);
        if (read == 0)
        {
            break;
        }

        total += read;
        if (total > maxBytes)
        {
            throw new InvalidOperationException("الملف يتجاوز الحد الأقصى المسموح (10 ميغابايت).");
        }

        ms.Write(buffer, 0, read);
    }

    if (total == 0)
    {
        throw new InvalidOperationException("الملف المرفوع فارغ.");
    }

    return ms.ToArray();
}

static async Task WriteEvidenceAuditAsync(
    IAuditService auditService,
    AccpDbContext dbContext,
    AuditAction action,
    ClaimsPrincipal currentUser,
    Guid? cyberCaseId,
    string entityType,
    Guid entityId,
    string description,
    bool isSuccessful,
    string? failureReason = null)
{
    string? userIdValue =
        currentUser.FindFirstValue(
            ClaimTypes.NameIdentifier);

    Guid? actorUserId =
        Guid.TryParse(
            userIdValue,
            out Guid parsedUserId)
            ? parsedUserId
            : null;

    string? actorEmail = null;
    var roles = new List<string>();

    if (actorUserId is { } accountId &&
        accountId != Guid.Empty)
    {
        actorEmail = await dbContext.Users
            .AsNoTracking()
            .Where(user => user.Id == accountId)
            .Select(user => user.Email)
            .FirstOrDefaultAsync();

        roles = await dbContext.UserRoles
            .Where(userRole => userRole.UserId == accountId)
            .Join(
                dbContext.Roles,
                userRole => userRole.RoleId,
                role => role.Id,
                (_, role) => role.Name)
            .Where(name => name != null)
            .Select(name => name!)
            .ToListAsync();
    }

    bool isCaseReporter = false;
    if (actorUserId is { } reporterCandidateId && reporterCandidateId != Guid.Empty)
    {
        if (cyberCaseId is { } targetCaseId && targetCaseId != Guid.Empty)
        {
            isCaseReporter = await dbContext.CyberCases
                .AsNoTracking()
                .AnyAsync(c => c.Id == targetCaseId && c.ReporterId == reporterCandidateId);
        }
        else if (entityId is { } targetEntityId && targetEntityId != Guid.Empty)
        {
            if (string.Equals(entityType, nameof(ACCP.Domain.Entities.Evidence), StringComparison.OrdinalIgnoreCase))
            {
                isCaseReporter = await dbContext.EvidenceItems
                    .AsNoTracking()
                    .AnyAsync(e => e.Id == targetEntityId && e.CyberCase.ReporterId == reporterCandidateId);
            }
            else if (string.Equals(entityType, nameof(ACCP.Domain.Entities.EvidenceRevision), StringComparison.OrdinalIgnoreCase))
            {
                isCaseReporter = await dbContext.EvidenceRevisions
                    .AsNoTracking()
                    .AnyAsync(r => r.Id == targetEntityId && r.Evidence.CyberCase.ReporterId == reporterCandidateId);
            }
        }
    }

    string actorRole =
        isCaseReporter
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

    bool isPureStaff =
        !isCaseReporter &&
        actorRole is IdentityRoles.Admin or IdentityRoles.Officer or "SUPERVISOR";

    string? auditedActorEmail = isPureStaff ? actorEmail : null;
    Guid? auditedActorUserId = isPureStaff ? actorUserId : null;

    await auditService.WriteAsync(
        new AuditLogRequest
        {
            Action = action,
            ActorUserId = auditedActorUserId,
            ActorEmail = auditedActorEmail,
            ActorRole = actorRole,
            CyberCaseId = cyberCaseId,
            EntityType = entityType,
            EntityId = entityId,
            Description = description,
            IsSuccessful = isSuccessful,
            FailureReason = failureReason
        });
}

public static class AccpIdentitySecurityPolicy
{
    public const int MinimumPasswordLength = 12;

    public static void ConfigureIdentityOptions(
        IdentityOptions options,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(configuration);

        options.User.RequireUniqueEmail = true;

        options.Password.RequiredLength = MinimumPasswordLength;
        options.Password.RequireDigit = true;
        options.Password.RequireLowercase = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireNonAlphanumeric = true;

        options.Lockout.MaxFailedAccessAttempts = 5;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);

        options.SignIn.RequireConfirmedEmail =
            configuration.GetValue<bool>("Security:Auth:RequireConfirmedReporterEmail");
    }

    public static void ConfigureHelperIdentityCookie(
        Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions options,
        string baseName,
        bool isDevelopment,
        TimeSpan expireTimeSpan)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseName);

        options.Cookie.Name = isDevelopment ? baseName : "__Host-" + baseName;
        options.Cookie.Path = "/";
        options.Cookie.Domain = null;
        options.Cookie.HttpOnly = true;
        options.Cookie.IsEssential = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = isDevelopment
            ? CookieSecurePolicy.SameAsRequest
            : CookieSecurePolicy.Always;
        options.ExpireTimeSpan = expireTimeSpan;
        options.SlidingExpiration = false;
    }

    public static void ConfigureAntiforgeryOptions(
        Microsoft.AspNetCore.Antiforgery.AntiforgeryOptions options,
        bool isDevelopment)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Cookie.Name = isDevelopment
            ? "ACCP.Antiforgery"
            : "__Host-ACCP.Antiforgery";
        options.Cookie.Path = "/";
        options.Cookie.Domain = null;
        options.Cookie.HttpOnly = true;
        options.Cookie.IsEssential = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = isDevelopment
            ? CookieSecurePolicy.SameAsRequest
            : CookieSecurePolicy.Always;
    }
}
