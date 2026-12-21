using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace DiagSpan.Mcp;

internal sealed class McpSecurityGate
{
    private const string McpPath = "/mcp";
    private const string BearerPrefix = "Bearer ";

    private readonly byte[] _expectedTokenSha256;
    private readonly long _maxRequestBodyBytes;
    private readonly TimeSpan _requestTimeout;
    private readonly TimeProvider _timeProvider;
    private readonly RateLimiter _rateLimiter;
    private readonly SemaphoreSlim _concurrencyGate;
    private string? _expectedHost;

    public McpSecurityGate(
        byte[] expectedTokenSha256,
        long maxRequestBodyBytes,
        TimeSpan requestTimeout,
        TimeProvider timeProvider,
        RateLimiter rateLimiter,
        SemaphoreSlim concurrencyGate)
    {
        _expectedTokenSha256 = expectedTokenSha256 ?? throw new ArgumentNullException(nameof(expectedTokenSha256));
        _maxRequestBodyBytes = maxRequestBodyBytes;
        _requestTimeout = requestTimeout;
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _rateLimiter = rateLimiter ?? throw new ArgumentNullException(nameof(rateLimiter));
        _concurrencyGate = concurrencyGate ?? throw new ArgumentNullException(nameof(concurrencyGate));
    }

    public void SetBoundPort(int port)
    {
        Volatile.Write(ref _expectedHost, $"127.0.0.1:{port}");
    }

    public async Task InvokeAsync(HttpContext context, RequestDelegate next)
    {
        ApplySecurityHeaders(context.Response);

        // 1. Defense-in-depth loopback client IP verification.
        var remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp is null || !IPAddress.IsLoopback(remoteIp))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        // 2. Host header must be uniquely and strictly "127.0.0.1:<actualPort>".
        var expectedHost = Volatile.Read(ref _expectedHost);
        if (expectedHost is null)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        var hostHeaders = context.Request.Headers.Host;
        if (hostHeaders.Count != 1
            || !string.Equals(hostHeaders[0], expectedHost, StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        // 3. Reject any request carrying an Origin header (browser CSRF / DNS rebinding defense).
        if (context.Request.Headers.ContainsKey("Origin"))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        // 4. Reject any query string (including bare '?').
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (context.Request.QueryString.HasValue
            || (rawTarget is not null && rawTarget.Contains('?')))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        // 5. Enforce exact /mcp path only (no legacy /sse, /message, trailing slash, etc.).
        if (!string.Equals(context.Request.Path.Value, McpPath, StringComparison.Ordinal)
            || (rawTarget is not null && !string.Equals(rawTarget, McpPath, StringComparison.Ordinal)))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        // 6. Enforce POST only (disables GET SSE streams, DELETE sessions, OPTIONS CORS preflight, etc.).
        if (!HttpMethods.IsPost(context.Request.Method))
        {
            context.Response.Headers.Allow = HttpMethods.Post;
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return;
        }

        // 7. Bounded rate limit before authentication & SDK work.
        using var rateLease = _rateLimiter.AttemptAcquire(1);
        if (!rateLease.IsAcquired)
        {
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            return;
        }

        // 8. Unique Authorization: Bearer <token> checked in constant time BEFORE MCP SDK runs.
        if (!IsAuthorized(context.Request.Headers.Authorization))
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        // 9. Bounded request size (fast check on Content-Length + Kestrel enforcement for chunked).
        if (context.Request.ContentLength is long contentLength && contentLength > _maxRequestBodyBytes)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return;
        }

        var bodySizeFeature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (bodySizeFeature is { IsReadOnly: false })
        {
            bodySizeFeature.MaxRequestBodySize = _maxRequestBodyBytes;
        }

        // 10. Bounded concurrency.
        if (!_concurrencyGate.Wait(0))
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        var originalAborted = context.RequestAborted;
        using var timeoutCts = new CancellationTokenSource(_requestTimeout, _timeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(originalAborted, timeoutCts.Token);

        try
        {
            context.RequestAborted = linkedCts.Token;
            await next(context).ConfigureAwait(false);
        }
        catch (BadHttpRequestException ex)
        {
            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                ApplySecurityHeaders(context.Response);
                context.Response.StatusCode = ex.StatusCode is >= 400 and <= 499
                    ? ex.StatusCode
                    : StatusCodes.Status400BadRequest;
            }
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !originalAborted.IsCancellationRequested)
        {
            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                ApplySecurityHeaders(context.Response);
                context.Response.StatusCode = StatusCodes.Status504GatewayTimeout;
            }
        }
        catch (OperationCanceledException) when (originalAborted.IsCancellationRequested)
        {
            // Client disconnected; do not leak details.
        }
        catch
        {
            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                ApplySecurityHeaders(context.Response);
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            }
        }
        finally
        {
            context.RequestAborted = originalAborted;
            _concurrencyGate.Release();
        }
    }

    private bool IsAuthorized(Microsoft.Extensions.Primitives.StringValues authorizationHeaders)
    {
        // Must have exactly one Authorization header (reject missing or duplicate headers).
        if (authorizationHeaders.Count != 1)
        {
            return false;
        }

        var headerValue = authorizationHeaders[0];
        if (string.IsNullOrEmpty(headerValue)
            || headerValue.Length <= BearerPrefix.Length
            || headerValue.Length > 256
            || !headerValue.StartsWith(BearerPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        var candidateToken = headerValue.AsSpan(BearerPrefix.Length);
        if (candidateToken.Contains(' ') || candidateToken.Contains('\t') || candidateToken.Contains(','))
        {
            return false;
        }

        var byteCount = Encoding.UTF8.GetByteCount(candidateToken);
        Span<byte> candidateBytes = byteCount <= 256 ? stackalloc byte[byteCount] : new byte[byteCount];
        Encoding.UTF8.GetBytes(candidateToken, candidateBytes);

        Span<byte> candidateHash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(candidateBytes, candidateHash);

        var matched = CryptographicOperations.FixedTimeEquals(candidateHash, _expectedTokenSha256);
        CryptographicOperations.ZeroMemory(candidateBytes);
        CryptographicOperations.ZeroMemory(candidateHash);
        return matched;
    }

    private static void ApplySecurityHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.XContentTypeOptions = "nosniff";
    }
}
