using System.Net;
using System.Net.Http.Headers;
using System.Net.ServerSentEvents;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;

namespace DiagSpan.Mcp;

public sealed record McpSelfTestResult(
    bool Success,
    string Stage,
    int StatusCode,
    string Reason);

public static class McpSelfTest
{
    internal const string SelfTestHeaderName = "X-DiagSpan-Self-Test";
    internal const string SelfTestHeaderValue = "1";

    private const string StageValidate = "validate";
    private const string StageUnauthenticatedProbe = "unauthenticated_probe";
    private const string StageInitialize = "initialize";
    private const string StageInitialized = "initialized";
    private const string StageToolsList = "tools_list";
    private const string StageCompleted = "completed";

    private const string ReasonOk = "ok";
    private const string ReasonInvalidEndpoint = "invalid_endpoint";
    private const string ReasonInvalidToken = "invalid_token";
    private const string ReasonCancelled = "cancelled";
    private const string ReasonTimeout = "timeout";
    private const string ReasonTlsError = "tls_error";
    private const string ReasonConnectionFailed = "connection_failed";
    private const string ReasonRedirectNotAllowed = "redirect_not_allowed";
    private const string ReasonExpectedUnauthorized = "expected_unauthorized";
    private const string ReasonUnauthorized = "unauthorized";
    private const string ReasonUnexpectedStatus = "unexpected_status";
    private const string ReasonUnsupportedContentType = "unsupported_content_type";
    private const string ReasonResponseTooLarge = "response_too_large";
    private const string ReasonInvalidJson = "invalid_json";
    private const string ReasonInvalidSse = "invalid_sse";
    private const string ReasonJsonRpcError = "jsonrpc_error";
    private const string ReasonInvalidInitializeResult = "invalid_initialize_result";
    private const string ReasonUnexpectedTools = "unexpected_tools";
    private const string ReasonProtocolError = "protocol_error";

    private const int MaxTokenLength = 256;
    private const int MaxResponseBytes = 256 * 1024;
    private static readonly TimeSpan DefaultTotalTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);

    private static readonly JsonDocumentOptions StrictJsonOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 32,
    };

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private const string UnauthenticatedProbeBody =
        """{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"DiagSpan.McpSelfTest","version":"0.2.0"}}}""";

    internal const string InitializeRequestBody =
        """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"DiagSpan.McpSelfTest","version":"0.2.0"}}}""";

    internal const string InitializedNotificationBody =
        """{"jsonrpc":"2.0","method":"notifications/initialized"}""";

    internal const string ToolsListRequestBody =
        """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""";

    private static readonly byte[] InitializeRequestUtf8 = Encoding.UTF8.GetBytes(InitializeRequestBody);
    private static readonly byte[] InitializedNotificationUtf8 = Encoding.UTF8.GetBytes(InitializedNotificationBody);
    private static readonly byte[] ToolsListRequestUtf8 = Encoding.UTF8.GetBytes(ToolsListRequestBody);

    internal static int MaxAllowedSelfTestBodyBytes { get; } =
        Math.Max(InitializeRequestUtf8.Length, Math.Max(InitializedNotificationUtf8.Length, ToolsListRequestUtf8.Length));

    internal static bool IsAllowedSelfTestBody(ReadOnlySpan<byte> rawBody)
        => rawBody.SequenceEqual(InitializeRequestUtf8)
            || rawBody.SequenceEqual(InitializedNotificationUtf8)
            || rawBody.SequenceEqual(ToolsListRequestUtf8);

    public static async Task<McpSelfTestResult> RunAsync(
        string endpoint,
        string token,
        CancellationToken cancellationToken = default,
        bool allowLanHttp = false)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Fail(StageValidate, 0, ReasonCancelled);
        }

        if (!McpEndpointValidator.TryValidateAndCanonicalize(endpoint, out var endpointUri, out _, allowLanHttp) || endpointUri is null)
        {
            return Fail(StageValidate, 0, ReasonInvalidEndpoint);
        }

        if (!IsValidBearerToken(token))
        {
            return Fail(StageValidate, 0, ReasonInvalidToken);
        }

        using var timeoutCts = new CancellationTokenSource(DefaultTotalTimeout);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            Proxy = null,
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = ConnectTimeout,
            PooledConnectionLifetime = TimeSpan.Zero,
        };

        using var client = new HttpClient(handler, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };

        var session = new SelfTestSession(client, endpointUri, token, cancellationToken, timeoutCts, linkedCts.Token);

        // Stage 1: Unauthenticated POST must be rejected with 401 Unauthorized.
        if (await session.VerifyUnauthenticatedRejectedAsync().ConfigureAwait(false) is { } probeFailure)
        {
            return probeFailure;
        }

        // Stage 2: Authorized initialize.
        var (initDoc, initStatus, initFailure) = await session.SendRpcAsync(
            StageInitialize,
            InitializeRequestBody,
            expectedId: 1).ConfigureAwait(false);

        if (initFailure is not null)
        {
            return initFailure;
        }

        using (var doc = initDoc!)
        {
            if (!ValidateInitializeResult(doc.RootElement))
            {
                return Fail(StageInitialize, initStatus, ReasonInvalidInitializeResult);
            }
        }

        // Stage 3: Authorized notifications/initialized.
        if (await session.SendInitializedNotificationAsync().ConfigureAwait(false) is { } initializedFailure)
        {
            return initializedFailure;
        }

        // Stage 4: Authorized tools/list (strictly 2 built-in tools, never calls tools/call).
        var (toolsDoc, toolsStatus, toolsFailure) = await session.SendRpcAsync(
            StageToolsList,
            ToolsListRequestBody,
            expectedId: 2).ConfigureAwait(false);

        if (toolsFailure is not null)
        {
            return toolsFailure;
        }

        using (var doc = toolsDoc!)
        {
            if (!ValidateBuiltInToolsList(doc.RootElement))
            {
                return Fail(StageToolsList, toolsStatus, ReasonUnexpectedTools);
            }

            return new McpSelfTestResult(
                Success: true,
                Stage: StageCompleted,
                StatusCode: toolsStatus,
                Reason: ReasonOk);
        }
    }

    private sealed class SelfTestSession(
        HttpClient client,
        Uri endpointUri,
        string token,
        CancellationToken callerToken,
        CancellationTokenSource timeoutCts,
        CancellationToken linkedToken)
    {
        public async Task<McpSelfTestResult?> VerifyUnauthenticatedRejectedAsync()
        {
            var (response, failure) = await SendPostAsync(
                StageUnauthenticatedProbe,
                authorized: false,
                UnauthenticatedProbeBody).ConfigureAwait(false);

            if (failure is not null)
            {
                return failure;
            }

            using var resp = response!;
            var statusCode = (int)resp.StatusCode;
            if (IsRedirect(statusCode))
            {
                return Fail(StageUnauthenticatedProbe, statusCode, ReasonRedirectNotAllowed);
            }

            return resp.StatusCode == HttpStatusCode.Unauthorized
                ? null
                : Fail(StageUnauthenticatedProbe, statusCode, ReasonExpectedUnauthorized);
        }

        public async Task<(JsonDocument? Document, int StatusCode, McpSelfTestResult? Failure)> SendRpcAsync(
            string stage,
            string jsonBody,
            int expectedId)
        {
            var (response, sendFailure) = await SendPostAsync(stage, authorized: true, jsonBody).ConfigureAwait(false);
            if (sendFailure is not null)
            {
                return (null, 0, sendFailure);
            }

            using var resp = response!;
            var statusCode = (int)resp.StatusCode;
            if (CheckAuthorizedStatus(resp.StatusCode, stage, allowAcceptedOrNoContent: false) is { } statusFailure)
            {
                return (null, statusCode, statusFailure);
            }

            if (!TryClassifyContentType(resp, out var isSse))
            {
                return (null, statusCode, Fail(stage, statusCode, ReasonUnsupportedContentType));
            }

            var (bodyBytes, readFailure) = await ReadBoundedBodyAsync(resp.Content, stage, statusCode).ConfigureAwait(false);
            if (readFailure is not null)
            {
                return (null, statusCode, readFailure);
            }

            var (doc, parseFailure) = ParseRpcResponse(bodyBytes, isSse, stage, statusCode, expectedId);
            return (doc, statusCode, parseFailure);
        }

        public async Task<McpSelfTestResult?> SendInitializedNotificationAsync()
        {
            var (response, sendFailure) = await SendPostAsync(
                StageInitialized,
                authorized: true,
                InitializedNotificationBody).ConfigureAwait(false);

            if (sendFailure is not null)
            {
                return sendFailure;
            }

            using var resp = response!;
            var statusCode = (int)resp.StatusCode;
            if (CheckAuthorizedStatus(resp.StatusCode, StageInitialized, allowAcceptedOrNoContent: true) is { } statusFailure)
            {
                return statusFailure;
            }

            var (bodyBytes, readFailure) = await ReadBoundedBodyAsync(resp.Content, StageInitialized, statusCode).ConfigureAwait(false);
            if (readFailure is not null || bodyBytes.Length == 0)
            {
                return readFailure;
            }

            if (!TryClassifyContentType(resp, out var isSse))
            {
                return Fail(StageInitialized, statusCode, ReasonUnsupportedContentType);
            }

            return ValidateOptionalNotificationBody(bodyBytes, isSse, statusCode);
        }

        private async Task<(HttpResponseMessage? Response, McpSelfTestResult? Failure)> SendPostAsync(
            string stage,
            bool authorized,
            string jsonBody)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpointUri)
            {
                Version = HttpVersion.Version11,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                Content = new StringContent(jsonBody, Encoding.UTF8, "application/json"),
            };

            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
            request.Headers.TryAddWithoutValidation(SelfTestHeaderName, SelfTestHeaderValue);

            if (authorized)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }

            try
            {
                var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, linkedToken).ConfigureAwait(false);
                return (response, null);
            }
            catch (Exception ex)
            {
                return (null, MapTransportException(ex, stage));
            }
        }

        private async Task<(byte[] Bytes, McpSelfTestResult? Failure)> ReadBoundedBodyAsync(
            HttpContent content,
            string stage,
            int statusCode)
        {
            if (content.Headers.ContentLength is long declaredLength && declaredLength > MaxResponseBytes)
            {
                return (Array.Empty<byte>(), Fail(stage, statusCode, ReasonResponseTooLarge));
            }

            try
            {
                await using var stream = await content.ReadAsStreamAsync(linkedToken).ConfigureAwait(false);
                using var ms = new MemoryStream();
                var buffer = new byte[4096];

                while (true)
                {
                    var read = await stream.ReadAsync(buffer, linkedToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    if (ms.Length + read > MaxResponseBytes)
                    {
                        return (Array.Empty<byte>(), Fail(stage, statusCode, ReasonResponseTooLarge));
                    }

                    ms.Write(buffer, 0, read);
                }

                return (ms.ToArray(), null);
            }
            catch (OperationCanceledException)
            {
                return (Array.Empty<byte>(), Fail(stage, 0, callerToken.IsCancellationRequested ? ReasonCancelled : ReasonTimeout));
            }
            catch (Exception)
            {
                return (Array.Empty<byte>(), Fail(stage, statusCode, ReasonProtocolError));
            }
        }

        private McpSelfTestResult MapTransportException(Exception ex, string stage) => ex switch
        {
            OperationCanceledException when callerToken.IsCancellationRequested => Fail(stage, 0, ReasonCancelled),
            OperationCanceledException when timeoutCts.IsCancellationRequested => Fail(stage, 0, ReasonTimeout),
            OperationCanceledException => Fail(stage, 0, ReasonTimeout),
            HttpRequestException httpEx when IsTlsException(httpEx) => Fail(stage, 0, ReasonTlsError),
            HttpRequestException httpEx when IsConnectionException(httpEx) => Fail(stage, 0, ReasonConnectionFailed),
            AuthenticationException => Fail(stage, 0, ReasonTlsError),
            _ => Fail(stage, 0, ReasonProtocolError),
        };
    }

    private static McpSelfTestResult? CheckAuthorizedStatus(
        HttpStatusCode status,
        string stage,
        bool allowAcceptedOrNoContent)
    {
        var code = (int)status;
        if (IsRedirect(code))
        {
            return Fail(stage, code, ReasonRedirectNotAllowed);
        }

        if (status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
        {
            return Fail(stage, code, ReasonUnauthorized);
        }

        var expectedOk = status == HttpStatusCode.OK
            || (allowAcceptedOrNoContent && status is HttpStatusCode.Accepted or HttpStatusCode.NoContent);

        return expectedOk ? null : Fail(stage, code, ReasonUnexpectedStatus);
    }

    private static bool TryClassifyContentType(HttpResponseMessage response, out bool isSse)
    {
        var mediaType = response.Content.Headers.ContentType?.MediaType;
        if (string.Equals(mediaType, "application/json", StringComparison.OrdinalIgnoreCase))
        {
            isSse = false;
            return true;
        }

        if (string.Equals(mediaType, "text/event-stream", StringComparison.OrdinalIgnoreCase))
        {
            isSse = true;
            return true;
        }

        isSse = false;
        return false;
    }

    private static (JsonDocument? Document, McpSelfTestResult? Failure) ParseRpcResponse(
        byte[] bodyBytes,
        bool isSse,
        string stage,
        int statusCode,
        int expectedId)
    {
        var invalidReason = isSse ? ReasonInvalidSse : ReasonInvalidJson;
        if (!TryExtractPayloads(bodyBytes, isSse, out var payloads) || payloads.Count == 0)
        {
            return (null, Fail(stage, statusCode, invalidReason));
        }

        JsonDocument? matched = null;
        try
        {
            foreach (var payload in payloads)
            {
                if (!TryParseStrictJson(payload, out var doc))
                {
                    return (null, Fail(stage, statusCode, invalidReason));
                }

                var root = doc!.RootElement;
                if (root.ValueKind != JsonValueKind.Object || !HasJsonRpcVersion2(root))
                {
                    doc.Dispose();
                    return (null, Fail(stage, statusCode, invalidReason));
                }

                // In SSE streams, ignore server-to-client notifications (messages without "id").
                if (isSse && !root.TryGetProperty("id", out _))
                {
                    doc.Dispose();
                    continue;
                }

                var validationError = ValidateJsonRpcEnvelope(root, expectedId, invalidReason);
                if (validationError is not null || matched is not null)
                {
                    doc.Dispose();
                    return (null, Fail(stage, statusCode, validationError ?? invalidReason));
                }

                matched = doc;
            }

            if (matched is null)
            {
                return (null, Fail(stage, statusCode, invalidReason));
            }

            var result = matched;
            matched = null;
            return (result, null);
        }
        finally
        {
            matched?.Dispose();
        }
    }

    private static McpSelfTestResult? ValidateOptionalNotificationBody(byte[] bodyBytes, bool isSse, int statusCode)
    {
        var invalidReason = isSse ? ReasonInvalidSse : ReasonInvalidJson;
        if (!TryExtractPayloads(bodyBytes, isSse, out var payloads))
        {
            return Fail(StageInitialized, statusCode, invalidReason);
        }

        foreach (var payload in payloads)
        {
            if (!TryParseStrictJson(payload, out var parsed))
            {
                return Fail(StageInitialized, statusCode, invalidReason);
            }

            using var doc = parsed!;
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return Fail(StageInitialized, statusCode, invalidReason);
            }

            if (HasJsonRpcError(doc.RootElement))
            {
                return Fail(StageInitialized, statusCode, ReasonJsonRpcError);
            }
        }

        return null;
    }

    private static bool TryExtractPayloads(byte[] bodyBytes, bool isSse, out List<string> payloads)
    {
        payloads = new List<string>();
        if (bodyBytes.Length == 0)
        {
            return false;
        }

        try
        {
            var decoded = StrictUtf8.GetString(bodyBytes);
            if (!isSse)
            {
                payloads.Add(decoded);
                return true;
            }

            using var ms = new MemoryStream(bodyBytes, writable: false);
            var parser = SseParser.Create(ms, static (_, data) => StrictUtf8.GetString(data));
            foreach (var item in parser.Enumerate())
            {
                if (string.IsNullOrEmpty(item.EventType)
                    || string.Equals(item.EventType, SseParser.EventTypeDefault, StringComparison.Ordinal))
                {
                    payloads.Add(item.Data);
                }
            }

            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool TryParseStrictJson(string text, out JsonDocument? document)
    {
        document = null;
        try
        {
            document = JsonDocument.Parse(text, StrictJsonOptions);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static string? ValidateJsonRpcEnvelope(JsonElement root, int expectedId, string invalidFormatReason)
    {
        if (!root.TryGetProperty("id", out var idProp)
            || idProp.ValueKind != JsonValueKind.Number
            || !idProp.TryGetInt32(out var actualId)
            || actualId != expectedId)
        {
            return invalidFormatReason;
        }

        if (HasJsonRpcError(root))
        {
            return ReasonJsonRpcError;
        }

        if (!root.TryGetProperty("result", out var resultProp) || resultProp.ValueKind != JsonValueKind.Object)
        {
            return invalidFormatReason;
        }

        return null;
    }

    private static bool HasJsonRpcVersion2(JsonElement root)
        => root.TryGetProperty("jsonrpc", out var versionProp)
            && versionProp.ValueKind == JsonValueKind.String
            && string.Equals(versionProp.GetString(), "2.0", StringComparison.Ordinal);

    private static bool HasJsonRpcError(JsonElement root)
        => root.TryGetProperty("error", out var errorProp) && errorProp.ValueKind != JsonValueKind.Null;

    private static bool ValidateInitializeResult(JsonElement root)
        => root.TryGetProperty("result", out var result)
            && result.ValueKind == JsonValueKind.Object
            && result.TryGetProperty("protocolVersion", out var protocolVersion)
            && protocolVersion.ValueKind == JsonValueKind.String
            && !string.IsNullOrWhiteSpace(protocolVersion.GetString())
            && result.TryGetProperty("capabilities", out var capabilities)
            && capabilities.ValueKind == JsonValueKind.Object
            && result.TryGetProperty("serverInfo", out var serverInfo)
            && serverInfo.ValueKind == JsonValueKind.Object
            && serverInfo.TryGetProperty("name", out var nameProp)
            && nameProp.ValueKind == JsonValueKind.String
            && !string.IsNullOrWhiteSpace(nameProp.GetString());

    private static readonly HashSet<string> ExpectedBuiltInTools = new(StringComparer.Ordinal)
    {
        "list_devices",
        "get_overview",
        "get_network_diagnostics",
        "get_system_diagnostics",
        "get_events",
        "refresh_snapshot",
        "get_refresh_status",
        "run_connectivity_test",
        "get_request_logs",
        "get_request_detail",
    };

    private static bool ValidateBuiltInToolsList(JsonElement root)
    {
        if (!root.TryGetProperty("result", out var result)
            || result.ValueKind != JsonValueKind.Object
            || !result.TryGetProperty("tools", out var tools)
            || tools.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var count = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var tool in tools.EnumerateArray())
        {
            count++;
            if (count > ExpectedBuiltInTools.Count
                || tool.ValueKind != JsonValueKind.Object
                || !tool.TryGetProperty("name", out var nameProp)
                || nameProp.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var name = nameProp.GetString();
            if (name is null || !ExpectedBuiltInTools.Contains(name) || !seen.Add(name))
            {
                return false;
            }
        }

        return count == ExpectedBuiltInTools.Count && seen.Count == ExpectedBuiltInTools.Count;
    }

    private static bool IsValidBearerToken(string? token)
    {
        if (string.IsNullOrEmpty(token) || token.Length > MaxTokenLength)
        {
            return false;
        }

        foreach (var ch in token)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch == ',' || ch > 0x7E)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsRedirect(int statusCode) => statusCode is >= 300 and <= 399;

    private static bool IsTlsException(HttpRequestException ex)
        => ex.HttpRequestError == HttpRequestError.SecureConnectionError || HasInnerException<AuthenticationException>(ex);

    private static bool IsConnectionException(HttpRequestException ex)
        => ex.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError
            || HasInnerException<SocketException>(ex);

    private static bool HasInnerException<TException>(Exception ex) where TException : Exception
    {
        for (var current = ex.InnerException; current is not null; current = current.InnerException)
        {
            if (current is TException)
            {
                return true;
            }
        }

        return false;
    }

    private static McpSelfTestResult Fail(string stage, int statusCode, string reason)
        => new(Success: false, Stage: stage, StatusCode: statusCode, Reason: reason);
}
