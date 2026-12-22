using Microsoft.AspNetCore.Http;

namespace DiagSpan.Mcp;

public sealed record McpRequestEntry(
    DateTimeOffset Time,
    string Operation,
    int StatusCode,
    string Reason)
{
    public bool IsSelfTest { get; init; }
}

public static class McpRequestOperations
{
    public const string Initialize = "initialize";
    public const string NotificationsInitialized = "notifications/initialized";
    public const string Ping = "ping";
    public const string ToolsList = "tools/list";
    public const string ToolsCall = "tools/call";
    public const string Other = "other";
    public const string HttpGet = "http_get";
    public const string HttpPost = "http_post";
    public const string HttpDelete = "http_delete";
    public const string HttpOptions = "http_options";
    public const string HttpOther = "http_other";
    public const string Unknown = "unknown";

    internal static string NormalizeMcpMethod(string? method) => method switch
    {
        Initialize => Initialize,
        NotificationsInitialized => NotificationsInitialized,
        Ping => Ping,
        ToolsList => ToolsList,
        ToolsCall => ToolsCall,
        _ => Other,
    };

    internal static string NormalizeHttpMethod(string? method)
    {
        if (string.IsNullOrEmpty(method))
        {
            return HttpOther;
        }

        if (HttpMethods.IsPost(method))
        {
            return HttpPost;
        }

        if (HttpMethods.IsGet(method))
        {
            return HttpGet;
        }

        if (HttpMethods.IsDelete(method))
        {
            return HttpDelete;
        }

        if (HttpMethods.IsOptions(method))
        {
            return HttpOptions;
        }

        return HttpOther;
    }

    internal static string NormalizeWhitelisted(string? operation) => operation switch
    {
        Initialize => Initialize,
        NotificationsInitialized => NotificationsInitialized,
        Ping => Ping,
        ToolsList => ToolsList,
        ToolsCall => ToolsCall,
        Other => Other,
        HttpGet => HttpGet,
        HttpPost => HttpPost,
        HttpDelete => HttpDelete,
        HttpOptions => HttpOptions,
        HttpOther => HttpOther,
        _ => Unknown,
    };
}

public static class McpRequestReasons
{
    public const string Ok = "ok";
    public const string ToolError = "tool_error";
    public const string RemoteIpDenied = "remote_ip_denied";
    public const string NotReady = "not_ready";
    public const string HostRejected = "host_rejected";
    public const string OriginRejected = "origin_rejected";
    public const string QueryNotAllowed = "query_not_allowed";
    public const string PathNotFound = "path_not_found";
    public const string MethodNotAllowed = "method_not_allowed";
    public const string RateLimited = "rate_limited";
    public const string MissingToken = "missing_token";
    public const string InvalidToken = "invalid_token";
    public const string PayloadTooLarge = "payload_too_large";
    public const string ConcurrencyLimited = "concurrency_limited";
    public const string NotAcceptable = "not_acceptable";
    public const string UnsupportedMediaType = "unsupported_media_type";
    public const string BadRequest = "bad_request";
    public const string RequestTimeout = "request_timeout";
    public const string Timeout = "timeout";
    public const string ClientAborted = "client_aborted";
    public const string InternalError = "internal_error";
    public const string ClientError = "client_error";
    public const string ServerError = "server_error";
    public const string Unspecified = "unspecified";

    internal static string NormalizeWhitelisted(string? reason) => reason switch
    {
        Ok => Ok,
        ToolError => ToolError,
        RemoteIpDenied => RemoteIpDenied,
        NotReady => NotReady,
        HostRejected => HostRejected,
        OriginRejected => OriginRejected,
        QueryNotAllowed => QueryNotAllowed,
        PathNotFound => PathNotFound,
        MethodNotAllowed => MethodNotAllowed,
        RateLimited => RateLimited,
        MissingToken => MissingToken,
        InvalidToken => InvalidToken,
        PayloadTooLarge => PayloadTooLarge,
        ConcurrencyLimited => ConcurrencyLimited,
        NotAcceptable => NotAcceptable,
        UnsupportedMediaType => UnsupportedMediaType,
        BadRequest => BadRequest,
        RequestTimeout => RequestTimeout,
        Timeout => Timeout,
        ClientAborted => ClientAborted,
        InternalError => InternalError,
        ClientError => ClientError,
        ServerError => ServerError,
        _ => Unspecified,
    };

    internal static string FromStatusCode(int statusCode, bool isToolError = false) => statusCode switch
    {
        >= 200 and < 300 => isToolError ? ToolError : Ok,
        StatusCodes.Status400BadRequest => BadRequest,
        StatusCodes.Status401Unauthorized => InvalidToken,
        StatusCodes.Status403Forbidden => RemoteIpDenied,
        StatusCodes.Status404NotFound => PathNotFound,
        StatusCodes.Status405MethodNotAllowed => MethodNotAllowed,
        StatusCodes.Status406NotAcceptable => NotAcceptable,
        StatusCodes.Status408RequestTimeout => RequestTimeout,
        StatusCodes.Status413PayloadTooLarge => PayloadTooLarge,
        StatusCodes.Status415UnsupportedMediaType => UnsupportedMediaType,
        StatusCodes.Status429TooManyRequests => RateLimited,
        499 => ClientAborted,
        StatusCodes.Status500InternalServerError => InternalError,
        StatusCodes.Status503ServiceUnavailable => ConcurrencyLimited,
        StatusCodes.Status504GatewayTimeout => Timeout,
        >= 400 and < 500 => ClientError,
        >= 500 => ServerError,
        _ => Unspecified,
    };
}

public sealed class McpRequestLog
{
    public const int DefaultCapacity = 100;

    private readonly object _sync = new();
    private readonly Queue<McpRequestEntry> _entries;

    public McpRequestLog()
        : this(DefaultCapacity)
    {
    }

    public McpRequestLog(int capacity)
    {
        if (capacity <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity), "Capacity must be positive.");
        }

        Capacity = capacity;
        _entries = new Queue<McpRequestEntry>(Math.Min(capacity, DefaultCapacity));
    }

    public int Capacity { get; }

    public IReadOnlyList<McpRequestEntry> Snapshot()
    {
        lock (_sync)
        {
            return _entries.ToArray();
        }
    }

    internal void Record(
        DateTimeOffset time,
        string operation,
        int statusCode,
        string reason,
        bool isSelfTest = false)
    {
        var entry = new McpRequestEntry(
            time,
            McpRequestOperations.NormalizeWhitelisted(operation),
            statusCode,
            McpRequestReasons.NormalizeWhitelisted(reason))
        {
            IsSelfTest = isSelfTest,
        };

        lock (_sync)
        {
            while (_entries.Count >= Capacity)
            {
                _entries.Dequeue();
            }

            _entries.Enqueue(entry);
        }
    }
}

internal sealed class McpRequestObservation
{
    private string? _operation;
    private int _isToolError;

    public string? Operation => Volatile.Read(ref _operation);

    public bool IsToolError => Volatile.Read(ref _isToolError) != 0;

    public void RecordMcpMethod(string? method)
    {
        var normalized = McpRequestOperations.NormalizeMcpMethod(method);
        Volatile.Write(ref _operation, normalized);
    }

    public void MarkToolError()
    {
        Volatile.Write(ref _isToolError, 1);
    }
}

internal static class McpRequestObservationContext
{
    private static readonly AsyncLocal<McpRequestObservation?> Current = new();

    public static McpRequestObservation BeginScope()
    {
        var observation = new McpRequestObservation();
        Current.Value = observation;
        return observation;
    }

    public static void RecordMcpMethod(string? method)
    {
        Current.Value?.RecordMcpMethod(method);
    }

    public static void MarkToolError()
    {
        Current.Value?.MarkToolError();
    }

    public static void EndScope()
    {
        Current.Value = null;
    }
}
