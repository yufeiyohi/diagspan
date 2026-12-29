using System.Net.Http.Headers;
using System.Security.Claims;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using Microsoft.AspNetCore.Http.Features;

namespace DiagSpan.Central.Mcp;

/// <summary>
/// Hardens the stateless Streamable HTTP /mcp endpoint:
/// - Rejects /mcp/* subpaths (404), query strings (400), Origin headers (403), legacy SSE GET (404 disabled / 405 enabled)
/// - Enforces HTTPS (after UseForwardedHeaders), bounded 64 KiB body (413), no-store + nosniff, and no cookies
/// - Authenticates strictly via Authorization: Bearer against McpBearerAuthenticator (never cookie sessions)
/// </summary>
public sealed class CentralMcpGateMiddleware
{
    public const string McpContextItemKey = "DiagSpan.Central.McpRequestContext";
    public const int MaxRequestBodyBytes = 64 * 1024;

    private readonly RequestDelegate _next;

    public CentralMcpGateMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(
        HttpContext context,
        IMcpStore mcpStore,
        McpBearerAuthenticator authenticator)
    {
        var path = context.Request.Path;
        if (!path.StartsWithSegments("/mcp", StringComparison.OrdinalIgnoreCase, out var remaining))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        ApplySecurityHeaders(context.Response);

        // Reserve and reject any /mcp/* subpath (including legacy /mcp/sse).
        if (remaining.HasValue && remaining.Value.Length > 0)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        // Reject query strings on /mcp to prevent token-in-URL or parameter smuggling.
        if (context.Request.QueryString.HasValue)
        {
            await WriteJsonErrorAsync(context, StatusCodes.Status400BadRequest, "Query parameters are not allowed on /mcp.")
                .ConfigureAwait(false);
            return;
        }

        // Reject browser cross-origin / Origin-bearing requests.
        if (context.Request.Headers.ContainsKey("Origin"))
        {
            await WriteJsonErrorAsync(context, StatusCodes.Status403Forbidden, "Browser Origin header is not permitted on /mcp.")
                .ConfigureAwait(false);
            return;
        }

        var method = context.Request.Method;
        if (HttpMethods.IsGet(method))
        {
            // Keep M1 reservation behavior (404) when global MCP is disabled; 405 when enabled (legacy SSE disabled).
            var settings = await mcpStore.GetSettingsAsync(context.RequestAborted).ConfigureAwait(false);
            if (!settings.Enabled)
            {
                context.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }

            context.Response.Headers.Allow = HttpMethods.Post;
            await WriteJsonErrorAsync(context, StatusCodes.Status405MethodNotAllowed, "Legacy SSE GET is disabled; use POST /mcp.")
                .ConfigureAwait(false);
            return;
        }

        if (!HttpMethods.IsPost(method))
        {
            context.Response.Headers.Allow = HttpMethods.Post;
            await WriteJsonErrorAsync(context, StatusCodes.Status405MethodNotAllowed, "Only POST is supported on /mcp.")
                .ConfigureAwait(false);
            return;
        }

        // Enforce global MCP enablement before accepting RPC traffic.
        var postSettings = await mcpStore.GetSettingsAsync(context.RequestAborted).ConfigureAwait(false);
        if (!postSettings.Enabled)
        {
            await WriteJsonErrorAsync(context, StatusCodes.Status403Forbidden, "MCP is disabled.")
                .ConfigureAwait(false);
            return;
        }

        // Enforce HTTPS only (respects trusted reverse proxy via UseForwardedHeaders).
        if (!context.Request.IsHttps)
        {
            await WriteJsonErrorAsync(context, StatusCodes.Status403Forbidden, "HTTPS is required for /mcp.")
                .ConfigureAwait(false);
            return;
        }

        // Enforce bounded request body (<= 64 KiB) for both Content-Length and chunked bodies.
        if (context.Request.ContentLength is > MaxRequestBodyBytes)
        {
            await WriteJsonErrorAsync(context, StatusCodes.Status413PayloadTooLarge, "MCP request payload exceeds maximum allowed size.")
                .ConfigureAwait(false);
            return;
        }

        var maxBodyFeature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (maxBodyFeature is { IsReadOnly: false })
        {
            maxBodyFeature.MaxRequestBodySize = MaxRequestBodyBytes;
        }

        // Extract Authorization: Bearer token ONLY (never cookie auth).
        var bearerSecret = TryExtractBearerSecret(context.Request.Headers.Authorization);
        if (bearerSecret is null)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            await WriteJsonErrorAsync(context, StatusCodes.Status401Unauthorized, "Bearer authentication is required.")
                .ConfigureAwait(false);
            return;
        }

        // Buffer body up to MaxRequestBodyBytes + 1 to enforce exact cap even on chunked transfers.
        var (bodyTooLarge, bufferedStream) = await TryReadBoundedBodyAsync(context.Request.Body, context.RequestAborted)
            .ConfigureAwait(false);
        if (bodyTooLarge)
        {
            await WriteJsonErrorAsync(context, StatusCodes.Status413PayloadTooLarge, "MCP request payload exceeds maximum allowed size.")
                .ConfigureAwait(false);
            return;
        }

        var authResult = await authenticator.AuthenticateAsync(bearerSecret, context.RequestAborted).ConfigureAwait(false);
        if (authResult.Status != McpAuthStatus.Succeeded || authResult.Context is null)
        {
            await bufferedStream!.DisposeAsync().ConfigureAwait(false);
            switch (authResult.Status)
            {
                case McpAuthStatus.GlobalDisabled:
                    await WriteJsonErrorAsync(context, StatusCodes.Status403Forbidden, "MCP is disabled.").ConfigureAwait(false);
                    return;
                case McpAuthStatus.Forbidden:
                    await WriteJsonErrorAsync(context, StatusCodes.Status403Forbidden, "MCP access is disabled for this user.").ConfigureAwait(false);
                    return;
                case McpAuthStatus.RateLimited:
                    await WriteJsonErrorAsync(context, StatusCodes.Status429TooManyRequests, "MCP token rate limit exceeded.").ConfigureAwait(false);
                    return;
                default:
                    context.Response.Headers.WWWAuthenticate = "Bearer";
                    await WriteJsonErrorAsync(context, StatusCodes.Status401Unauthorized, "Invalid or expired MCP token.").ConfigureAwait(false);
                    return;
            }
        }

        var originalBody = context.Request.Body;
        try
        {
            context.Request.Body = bufferedStream!;
            context.Items[McpContextItemKey] = authResult.Context;
            // Ensure no cookie principal or identity can ever be observed by downstream MCP handlers.
            context.User = new ClaimsPrincipal(new ClaimsIdentity());

            await _next(context).ConfigureAwait(false);
        }
        finally
        {
            context.Request.Body = originalBody;
            await bufferedStream!.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static void ApplySecurityHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.Pragma = "no-cache";
        response.Headers.XContentTypeOptions = "nosniff";
        response.OnStarting(static state =>
        {
            var resp = (HttpResponse)state;
            resp.Headers.CacheControl = "no-store";
            resp.Headers.Pragma = "no-cache";
            resp.Headers.XContentTypeOptions = "nosniff";
            resp.Headers.Remove("Set-Cookie");
            return Task.CompletedTask;
        }, response);
    }

    private static string? TryExtractBearerSecret(string? authHeaderValue)
    {
        if (string.IsNullOrWhiteSpace(authHeaderValue))
        {
            return null;
        }

        if (!AuthenticationHeaderValue.TryParse(authHeaderValue.Trim(), out var parsed))
        {
            return null;
        }

        if (!string.Equals(parsed.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var param = parsed.Parameter?.Trim();
        return string.IsNullOrWhiteSpace(param) || param.Length > 256 ? null : param;
    }

    private static async Task<(bool TooLarge, MemoryStream? Stream)> TryReadBoundedBodyAsync(
        Stream source,
        CancellationToken ct)
    {
        var ms = new MemoryStream();
        var buffer = new byte[8192];
        var total = 0;

        while (true)
        {
            var read = await source.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > MaxRequestBodyBytes)
            {
                await ms.DisposeAsync().ConfigureAwait(false);
                return (true, null);
            }

            ms.Write(buffer, 0, read);
        }

        ms.Position = 0;
        return (false, ms);
    }

    private static Task WriteJsonErrorAsync(HttpContext context, int statusCode, string message)
    {
        context.Response.StatusCode = statusCode;
        return context.Response.WriteAsJsonAsync(new ErrorResponse(message), context.RequestAborted);
    }
}
