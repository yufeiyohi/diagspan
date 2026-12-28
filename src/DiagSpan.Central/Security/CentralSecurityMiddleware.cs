using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using DiagSpan.Central.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace DiagSpan.Central.Security;

public static class CentralClaimTypes
{
    public const string Provider = "diagspan:provider";
    public const string UserKey = "diagspan:user_key";
    public const string CsrfToken = "diagspan:csrf";
    public const string ScopeSnapshotHandle = "diagspan:scope_handle";
}

public static class CentralAuthSession
{
    public const string CookieName = "__Host-DiagSpan.Central";

    public static (ClaimsPrincipal Principal, string CsrfToken) CreatePrincipal(AuthenticatedUser user)
    {
        var csrfToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

        var claims = new List<Claim>
        {
            new(CentralClaimTypes.Provider, user.Provider),
            new(CentralClaimTypes.UserKey, user.UserKey),
            new(ClaimTypes.Name, user.Username),
            new(ClaimTypes.Role, user.Role),
            new(CentralClaimTypes.CsrfToken, csrfToken),
        };

        if (!string.IsNullOrWhiteSpace(user.ScopeSnapshotHandle))
        {
            claims.Add(new Claim(CentralClaimTypes.ScopeSnapshotHandle, user.ScopeSnapshotHandle.Trim()));
        }

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        return (new ClaimsPrincipal(identity), csrfToken);
    }

    public static bool TryGetAuthenticatedUser(
        ClaimsPrincipal? principal,
        out AuthenticatedUser? user,
        out string? csrfToken)
    {
        user = null;
        csrfToken = null;

        if (principal?.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        var provider = principal.FindFirstValue(CentralClaimTypes.Provider);
        var userKey = principal.FindFirstValue(CentralClaimTypes.UserKey);
        var username = principal.FindFirstValue(ClaimTypes.Name);
        var role = principal.FindFirstValue(ClaimTypes.Role);
        var csrf = principal.FindFirstValue(CentralClaimTypes.CsrfToken);

        if (string.IsNullOrWhiteSpace(provider)
            || string.IsNullOrWhiteSpace(userKey)
            || string.IsNullOrWhiteSpace(username)
            || !CentralRoles.IsValid(role)
            || string.IsNullOrWhiteSpace(csrf))
        {
            return false;
        }

        var scopeHandle = principal.FindFirstValue(CentralClaimTypes.ScopeSnapshotHandle);

        user = new AuthenticatedUser(provider, userKey, username, role!)
        {
            ScopeSnapshotHandle = string.IsNullOrWhiteSpace(scopeHandle) ? null : scopeHandle.Trim(),
        };
        csrfToken = csrf;
        return true;
    }

    public static bool ValidateCsrfToken(string? expectedToken, string? providedToken)
    {
        if (string.IsNullOrWhiteSpace(expectedToken) || string.IsNullOrWhiteSpace(providedToken))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(expectedToken);
        var providedBytes = Encoding.UTF8.GetBytes(providedToken.Trim());
        if (expectedBytes.Length != providedBytes.Length)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);
    }
}

public sealed class ApiNoStoreCacheMiddleware
{
    private readonly RequestDelegate _next;

    public ApiNoStoreCacheMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";
            context.Response.OnStarting(static state =>
            {
                var response = (HttpResponse)state;
                response.Headers.CacheControl = "no-store";
                response.Headers.Pragma = "no-cache";
                return Task.CompletedTask;
            }, context.Response);
        }

        await _next(context);
    }
}

public sealed class ApiSecurityGuardMiddleware
{
    private static readonly HashSet<string> UnsafeMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        HttpMethods.Post,
        HttpMethods.Put,
        HttpMethods.Patch,
        HttpMethods.Delete,
    };

    private readonly RequestDelegate _next;

    public ApiSecurityGuardMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path;
        if (!path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)
            || !UnsafeMethods.Contains(context.Request.Method))
        {
            await _next(context);
            return;
        }

        if (!HasValidDiagSpanHeader(context.Request.Headers))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new ErrorResponse("Missing or invalid required header."));
            return;
        }

        if (!IsApplicationJson(context.Request.ContentType))
        {
            context.Response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
            await context.Response.WriteAsJsonAsync(new ErrorResponse("Content-Type must be application/json."));
            return;
        }

        var isLoginEndpoint = path.Equals("/api/login", StringComparison.OrdinalIgnoreCase);
        if (!isLoginEndpoint)
        {
            if (!CentralAuthSession.TryGetAuthenticatedUser(context.User, out _, out var expectedCsrf))
            {
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await context.Response.WriteAsJsonAsync(new ErrorResponse("Authentication required."));
                return;
            }

            if (!context.Request.Headers.TryGetValue("X-CSRF-Token", out var providedValues)
                || providedValues.Count != 1
                || !CentralAuthSession.ValidateCsrfToken(expectedCsrf, providedValues[0]))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new ErrorResponse("Invalid CSRF token."));
                return;
            }
        }

        await _next(context);
    }

    private static bool HasValidDiagSpanHeader(IHeaderDictionary headers) =>
        headers.TryGetValue("X-DiagSpan", out var values)
        && values.Count == 1
        && string.Equals(values[0], "1", StringComparison.Ordinal);

    private static bool IsApplicationJson(string? contentType) =>
        !string.IsNullOrWhiteSpace(contentType)
        && MediaTypeHeaderValue.TryParse(contentType, out var parsed)
        && string.Equals(parsed.MediaType, "application/json", StringComparison.OrdinalIgnoreCase);
}
