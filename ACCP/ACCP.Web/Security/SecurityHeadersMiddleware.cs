using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace ACCP.Web.Security;

/// <summary>
/// Global Zero-Trust HTTP security headers middleware.
/// Applies strict defense-in-depth headers to every response while respecting
/// even stricter endpoint-specific policies (such as evidence sandboxing or recovery pages).
/// </summary>
public static class SecurityHeadersMiddleware
{
    private const string DefaultCsp =
        "default-src 'self'; " +
        "script-src 'self'; " +
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; " +
        "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; " +
        "img-src 'self' data: blob:; " +
        "media-src 'self' blob: data:; " +
        "connect-src 'self' ws: wss:; " +
        "object-src 'none'; " +
        "base-uri 'self'; " +
        "form-action 'self'; " +
        "frame-ancestors 'none'";

    public static IApplicationBuilder UseAccpSecurityHeaders(this IApplicationBuilder app)
    {
        return app.Use(async (context, next) =>
        {
            context.Response.OnStarting(() =>
            {
                var headers = context.Response.Headers;

                headers.Remove("Server");
                headers.Remove("X-Powered-By");

                if (!headers.ContainsKey("X-Content-Type-Options"))
                {
                    headers["X-Content-Type-Options"] = "nosniff";
                }

                if (!headers.ContainsKey("X-Frame-Options"))
                {
                    headers["X-Frame-Options"] = "DENY";
                }

                if (!headers.ContainsKey("Referrer-Policy"))
                {
                    headers["Referrer-Policy"] = "no-referrer";
                }

                if (!headers.ContainsKey("Permissions-Policy"))
                {
                    headers["Permissions-Policy"] =
                        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(self), payment=(), usb=()";
                }

                if (!headers.ContainsKey("Cross-Origin-Opener-Policy"))
                {
                    headers["Cross-Origin-Opener-Policy"] = "same-origin";
                }

                if (!headers.ContainsKey("Cross-Origin-Resource-Policy"))
                {
                    headers["Cross-Origin-Resource-Policy"] = "same-origin";
                }

                var existingCsp = headers["Content-Security-Policy"].ToString();
                var effectiveCsp = ResolveEffectiveCsp(existingCsp);
                if (!string.Equals(existingCsp, effectiveCsp, StringComparison.Ordinal))
                {
                    headers["Content-Security-Policy"] = effectiveCsp;
                }

                return Task.CompletedTask;
            });

            await next(context);
        });
    }

    /// <summary>
    /// Preserves stricter endpoint-specific policies (such as evidence sandbox "default-src 'none'")
    /// while upgrading missing headers or ASP.NET Antiforgery's minimal "frame-ancestors 'self'"
    /// default to the full Zero-Trust Content-Security-Policy.
    /// </summary>
    public static string ResolveEffectiveCsp(string? existingHeader)
    {
        if (!string.IsNullOrWhiteSpace(existingHeader) &&
            existingHeader.Contains("default-src", StringComparison.OrdinalIgnoreCase))
        {
            return existingHeader;
        }

        return DefaultCsp;
    }
}
