namespace DiagSpan.Core.Transport;

public sealed record ProbeResult(
    string Target,
    string Method,
    bool Success,
    long? LatencyMs,
    string? ErrorCode,
    DateTimeOffset CheckedAtUtc);

public interface IEndpointChecks
{
    Task<ProbeResult[]> CheckAsync(
        string[] targets,
        string[] methods,
        CancellationToken cancellationToken);
}
