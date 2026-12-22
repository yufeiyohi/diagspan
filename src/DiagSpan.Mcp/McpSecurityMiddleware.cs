using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;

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
    private readonly McpNetworkPolicy _networkPolicy;
    private readonly McpRequestLog? _requestLog;
    private int _boundPort;

    public McpSecurityGate(
        byte[] expectedTokenSha256,
        long maxRequestBodyBytes,
        TimeSpan requestTimeout,
        TimeProvider timeProvider,
        RateLimiter rateLimiter,
        SemaphoreSlim concurrencyGate,
        McpNetworkPolicy? networkPolicy = null,
        McpRequestLog? requestLog = null)
    {
        _expectedTokenSha256 = expectedTokenSha256 ?? throw new ArgumentNullException(nameof(expectedTokenSha256));
        _maxRequestBodyBytes = maxRequestBodyBytes;
        _requestTimeout = requestTimeout;
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _rateLimiter = rateLimiter ?? throw new ArgumentNullException(nameof(rateLimiter));
        _concurrencyGate = concurrencyGate ?? throw new ArgumentNullException(nameof(concurrencyGate));
        _networkPolicy = networkPolicy ?? McpNetworkPolicy.ValidateAndCreate(new McpHostOptions(), _timeProvider);
        _requestLog = requestLog;
    }

    public void SetBoundPort(int port)
    {
        Volatile.Write(ref _boundPort, port);
    }

    public async Task InvokeAsync(HttpContext context, RequestDelegate next)
    {
        ApplySecurityHeaders(context.Response);

        var httpOperation = McpRequestOperations.NormalizeHttpMethod(context.Request.Method);
        var remoteIp = context.Connection.RemoteIpAddress;
        var selfTestHeaders = context.Request.Headers[McpSelfTest.SelfTestHeaderName];
        var isSelfTest = _networkPolicy.IsSelfTestRequest(remoteIp, selfTestHeaders);

        // 1. Defense-in-depth connection remote IP verification (never trusts forwarded headers).
        if (!_networkPolicy.IsRemoteAddressAllowed(remoteIp, selfTestHeaders))
        {
            Reject(context, StatusCodes.Status403Forbidden, httpOperation, McpRequestReasons.RemoteIpDenied, isSelfTest);
            return;
        }

        // 2. Host header must strictly match configured IP:actualPort (or localhost:actualPort on loopback).
        var boundPort = Volatile.Read(ref _boundPort);
        if (boundPort <= 0)
        {
            Reject(context, StatusCodes.Status503ServiceUnavailable, httpOperation, McpRequestReasons.NotReady, isSelfTest);
            return;
        }

        var hostHeaders = context.Request.Headers.Host;
        if (hostHeaders.Count != 1 || !_networkPolicy.IsHostHeaderAllowed(hostHeaders[0], boundPort))
        {
            Reject(context, StatusCodes.Status403Forbidden, httpOperation, McpRequestReasons.HostRejected, isSelfTest);
            return;
        }

        // 3. Reject any request carrying an Origin header (browser CSRF / DNS rebinding defense).
        if (context.Request.Headers.ContainsKey("Origin"))
        {
            Reject(context, StatusCodes.Status403Forbidden, httpOperation, McpRequestReasons.OriginRejected, isSelfTest);
            return;
        }

        // 4. Reject any query string (including bare '?').
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (context.Request.QueryString.HasValue
            || (rawTarget is not null && rawTarget.Contains('?')))
        {
            Reject(context, StatusCodes.Status400BadRequest, httpOperation, McpRequestReasons.QueryNotAllowed, isSelfTest);
            return;
        }

        // 5. Enforce exact /mcp path only (no legacy /sse, /message, trailing slash, etc.).
        if (!string.Equals(context.Request.Path.Value, McpPath, StringComparison.Ordinal)
            || (rawTarget is not null && !string.Equals(rawTarget, McpPath, StringComparison.Ordinal)))
        {
            Reject(context, StatusCodes.Status404NotFound, httpOperation, McpRequestReasons.PathNotFound, isSelfTest);
            return;
        }

        // 6. Enforce POST only (disables GET SSE streams, DELETE sessions, OPTIONS CORS preflight, etc.).
        if (!HttpMethods.IsPost(context.Request.Method))
        {
            context.Response.Headers.Allow = HttpMethods.Post;
            Reject(context, StatusCodes.Status405MethodNotAllowed, httpOperation, McpRequestReasons.MethodNotAllowed, isSelfTest);
            return;
        }

        // 7. Bounded rate limit before authentication & SDK work.
        using var rateLease = _rateLimiter.AttemptAcquire(1);
        if (!rateLease.IsAcquired)
        {
            Reject(context, StatusCodes.Status429TooManyRequests, httpOperation, McpRequestReasons.RateLimited, isSelfTest);
            return;
        }

        // 8. Unique Authorization: Bearer <token> checked in constant time BEFORE MCP SDK runs.
        var authStatus = EvaluateAuthorization(context.Request.Headers.Authorization);
        if (authStatus != AuthResult.Authorized)
        {
            context.Response.Headers.WWWAuthenticate = "Bearer";
            var authReason = authStatus == AuthResult.Missing
                ? McpRequestReasons.MissingToken
                : McpRequestReasons.InvalidToken;
            Reject(context, StatusCodes.Status401Unauthorized, httpOperation, authReason, isSelfTest);
            return;
        }

        // 9. Bounded request size (fast check on Content-Length + Kestrel enforcement for chunked).
        if (context.Request.ContentLength is long contentLength && contentLength > _maxRequestBodyBytes)
        {
            Reject(context, StatusCodes.Status413PayloadTooLarge, httpOperation, McpRequestReasons.PayloadTooLarge, isSelfTest);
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
            Reject(context, StatusCodes.Status503ServiceUnavailable, httpOperation, McpRequestReasons.ConcurrencyLimited, isSelfTest);
            return;
        }

        var originalAborted = context.RequestAborted;
        var originalBody = context.Request.Body;
        using var timeoutCts = new CancellationTokenSource(_requestTimeout, _timeProvider);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(originalAborted, timeoutCts.Token);
        var observation = McpRequestObservationContext.BeginScope();
        int? overrideStatusCode = null;
        string? overrideReason = null;
        byte[]? selfTestBuffer = null;
        MemoryStream? replayBodyStream = null;

        try
        {
            context.RequestAborted = linkedCts.Token;

            if (_networkPolicy.RequiresSelfTestBodyRestriction(remoteIp))
            {
                var (allowed, buffer, replayStream) = await TryBufferAndValidateLanSelfTestBodyAsync(
                    context.Request,
                    linkedCts.Token).ConfigureAwait(false);
                selfTestBuffer = buffer;
                replayBodyStream = replayStream;

                if (!allowed || replayBodyStream is null)
                {
                    overrideStatusCode = StatusCodes.Status403Forbidden;
                    overrideReason = McpRequestReasons.RemoteIpDenied;
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return;
                }

                context.Request.Body = replayBodyStream;
            }

            await next(context).ConfigureAwait(false);
        }
        catch (BadHttpRequestException ex)
        {
            var statusCode = ex.StatusCode is >= 400 and <= 499
                ? ex.StatusCode
                : StatusCodes.Status400BadRequest;
            overrideStatusCode = statusCode;
            overrideReason = McpRequestReasons.FromStatusCode(statusCode);

            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                ApplySecurityHeaders(context.Response);
                context.Response.StatusCode = statusCode;
            }
        }
        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !originalAborted.IsCancellationRequested)
        {
            overrideStatusCode = StatusCodes.Status504GatewayTimeout;
            overrideReason = McpRequestReasons.Timeout;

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
            overrideStatusCode = 499;
            overrideReason = McpRequestReasons.ClientAborted;
        }
        catch
        {
            overrideStatusCode = StatusCodes.Status500InternalServerError;
            overrideReason = McpRequestReasons.InternalError;

            if (!context.Response.HasStarted)
            {
                context.Response.Clear();
                ApplySecurityHeaders(context.Response);
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            }
        }
        finally
        {
            McpRequestObservationContext.EndScope();
            context.Request.Body = originalBody;
            context.RequestAborted = originalAborted;
            replayBodyStream?.Dispose();
            if (selfTestBuffer is not null)
            {
                CryptographicOperations.ZeroMemory(selfTestBuffer);
            }

            _concurrencyGate.Release();

            var finalStatus = overrideStatusCode ?? context.Response.StatusCode;
            var finalOperation = observation.Operation ?? httpOperation;
            var finalReason = overrideReason ?? McpRequestReasons.FromStatusCode(finalStatus, observation.IsToolError);
            RecordLog(finalOperation, finalStatus, finalReason, isSelfTest);
        }
    }

    private async Task<(bool Allowed, byte[]? Buffer, MemoryStream? ReplayStream)> TryBufferAndValidateLanSelfTestBodyAsync(
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        if (request.Headers.ContainsKey("Transfer-Encoding"))
        {
            return (false, null, null);
        }

        var maxAllowedBytes = (int)Math.Min(_maxRequestBodyBytes, McpSelfTest.MaxAllowedSelfTestBodyBytes);
        if (request.ContentLength is not long declaredLength
            || declaredLength <= 0
            || declaredLength > maxAllowedBytes)
        {
            return (false, null, null);
        }

        var buffer = new byte[maxAllowedBytes + 1];
        var totalRead = 0;

        while (totalRead < buffer.Length)
        {
            var read = await request.Body.ReadAsync(
                buffer.AsMemory(totalRead, buffer.Length - totalRead),
                cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            totalRead += read;
        }

        if (totalRead != declaredLength || !McpSelfTest.IsAllowedSelfTestBody(buffer.AsSpan(0, totalRead)))
        {
            return (false, buffer, null);
        }

        var replayStream = new MemoryStream(buffer, 0, totalRead, writable: false);
        return (true, buffer, replayStream);
    }

    private void Reject(HttpContext context, int statusCode, string operation, string reason, bool isSelfTest)
    {
        context.Response.StatusCode = statusCode;
        RecordLog(operation, statusCode, reason, isSelfTest);
    }

    private void RecordLog(string operation, int statusCode, string reason, bool isSelfTest)
    {
        _requestLog?.Record(_timeProvider.GetUtcNow(), operation, statusCode, reason, isSelfTest);
    }

    private AuthResult EvaluateAuthorization(StringValues authorizationHeaders)
    {
        if (authorizationHeaders.Count == 0)
        {
            return AuthResult.Missing;
        }

        // Must have exactly one Authorization header (reject duplicate headers as invalid).
        if (authorizationHeaders.Count != 1)
        {
            return AuthResult.Invalid;
        }

        var headerValue = authorizationHeaders[0];
        if (string.IsNullOrWhiteSpace(headerValue))
        {
            return AuthResult.Missing;
        }

        if (headerValue.Length <= BearerPrefix.Length
            || headerValue.Length > 256
            || !headerValue.StartsWith(BearerPrefix, StringComparison.Ordinal))
        {
            return AuthResult.Invalid;
        }

        var candidateToken = headerValue.AsSpan(BearerPrefix.Length);
        if (candidateToken.Contains(' ') || candidateToken.Contains('\t') || candidateToken.Contains(','))
        {
            return AuthResult.Invalid;
        }

        var byteCount = Encoding.UTF8.GetByteCount(candidateToken);
        Span<byte> candidateBytes = byteCount <= 256 ? stackalloc byte[byteCount] : new byte[byteCount];
        Encoding.UTF8.GetBytes(candidateToken, candidateBytes);

        Span<byte> candidateHash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(candidateBytes, candidateHash);

        var matched = CryptographicOperations.FixedTimeEquals(candidateHash, _expectedTokenSha256);
        CryptographicOperations.ZeroMemory(candidateBytes);
        CryptographicOperations.ZeroMemory(candidateHash);
        return matched ? AuthResult.Authorized : AuthResult.Invalid;
    }

    private static void ApplySecurityHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.XContentTypeOptions = "nosniff";
    }

    private enum AuthResult
    {
        Missing = 0,
        Invalid = 1,
        Authorized = 2,
    }
}
