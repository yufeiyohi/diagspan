namespace DiagSpan.Core.Audit;

public sealed record RequestTrace
{
    public string RequestId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string Direction { get; init; } = string.Empty;
    public string? SessionId { get; init; }
    public string? DeviceId { get; init; }
    public string? PeerIpv4 { get; init; }
    public string Method { get; init; } = string.Empty;
    public string[] Fields { get; init; } = [];
    public Dictionary<string, string>? Parameters { get; init; }
    public bool CacheHit { get; init; }
    public int? ReturnedFieldCount { get; init; }
    public int? InspectedCount { get; init; }
    public bool Truncated { get; init; }
    public long? Bytes { get; init; }
    public long? DurationMs { get; init; }
    public string Result { get; init; } = string.Empty;
    public string? ErrorCode { get; init; }
    public string Initiator { get; init; } = string.Empty;
    public string AuthIdentity { get; init; } = string.Empty;
}
