using System.Net;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Transport;

namespace DiagSpan.Central.Devices;

public interface IDeviceServerAccessor
{
    bool IsRunning { get; }
    IPEndPoint? BoundEndPoint { get; }
    string? ServerFingerprintDisplay { get; }
    SessionManager? SessionManager { get; }
    Task<bool> ApprovePendingRequestAsync(string requestId, CancellationToken ct);
    Task<bool> RejectPendingRequestAsync(string requestId, CancellationToken ct);
    Task<RevocationResult> RevokeAndDeleteDeviceAsync(string clientKeyId, CancellationToken ct);
    Task<bool> RefreshForMcpAsync(string sessionId, long generation, string requestId, CancellationToken ct);
    Task<ProbeResult[]?> CheckForMcpAsync(string sessionId, long generation, string requestId, string[] targets, string[] methods, CancellationToken ct);
}
