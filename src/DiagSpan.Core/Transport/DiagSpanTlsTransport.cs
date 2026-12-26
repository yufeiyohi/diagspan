using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;

namespace DiagSpan.Core.Transport;

public sealed record DiagSpanServerOptions
{
    public required IPAddress BindAddress { get; init; }
    public int Port { get; init; }
    public required X509Certificate2 ServerCertificate { get; init; }
    public ITrustedDeviceStore? TrustedDeviceStore { get; init; }
    public SslProtocols EnabledTlsProtocols { get; init; } = SslProtocols.Tls12 | SslProtocols.Tls13;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromMinutes(3);
    public TimeSpan IoTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public ApprovalOptions ApprovalOptions { get; init; } = new();
    public SessionOptions SessionOptions { get; init; } = new();
    public RequestJournal? Journal { get; init; }
    public TimeSpan DetailsAssemblyTimeout { get; init; } = TimeSpan.FromSeconds(15);
}

public sealed record DiagSpanClientOptions
{
    public required string TargetHost { get; init; }
    public required int Port { get; init; }
    public required X509Certificate2 ClientCertificate { get; init; }
    public required string ClientVersion { get; init; }
    public required IServerFingerprintPinStore PinStore { get; init; }
    public Func<ServerFingerprintChallenge, bool>? ConfirmServerFingerprint { get; init; }
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public TimeSpan FirstTimeConfirmationTimeout { get; init; } = TimeSpan.FromMinutes(3);
    public TimeSpan ApprovalWaitTimeout { get; init; } = TimeSpan.FromSeconds(65);
    public TimeSpan IoTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public RequestJournal? Journal { get; init; }
    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromSeconds(10);
}

public sealed class DiagSpanTlsServer : IAsyncDisposable
{
    private readonly object _lifecycleSync = new();
    private readonly ConcurrentDictionary<string, ActiveSessionConnection> _connections = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, PendingApprovalWaiter> _pendingWaiters = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, Task> _connectionTasks = new();
    private readonly TimeProvider _timeProvider;
    private readonly bool _ownsTrustedStore;

    private TcpListener? _listener;
    private CancellationTokenSource? _serverCts;
    private Task? _acceptLoopTask;
    private Task? _cleanupLoopTask;
    private bool _isRunning;
    private IPEndPoint? _boundEndPoint;

    public DiagSpanTlsServer(
        DiagSpanServerOptions options,
        TimeProvider? timeProvider = null,
        BoundedAuditLog? auditLog = null)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
        _timeProvider = timeProvider ?? TimeProvider.System;
        AuditLog = auditLog ?? new BoundedAuditLog(timeProvider: _timeProvider);

        if (options.TrustedDeviceStore is not null)
        {
            TrustedDeviceStore = options.TrustedDeviceStore;
            _ownsTrustedStore = false;
        }
        else
        {
            TrustedDeviceStore = SqliteTrustedDeviceStore.CreateInMemory();
            _ownsTrustedStore = true;
        }

        SessionManager = new SessionManager(
            TrustedDeviceStore,
            options.SessionOptions,
            options.ApprovalOptions,
            _timeProvider,
            AuditLog);

        ServerFingerprintHex = SpkiFingerprint.ComputeHex(options.ServerCertificate);
        ServerFingerprintDisplay = SpkiFingerprint.FormatForDisplay(ServerFingerprintHex);
    }

    public event Action? SessionsChanged;
    public event Action? PendingApprovalsChanged;
    public event Action<SafeErrorCategory, string>? SafeErrorOccurred;

    public DiagSpanServerOptions Options { get; }
    public ITrustedDeviceStore TrustedDeviceStore { get; }
    public BoundedAuditLog AuditLog { get; }
    public SessionManager SessionManager { get; }
    public string ServerFingerprintHex { get; }
    public string ServerFingerprintDisplay { get; }
    public bool IsRunning => Volatile.Read(ref _isRunning);
    public IPEndPoint? BoundEndPoint => _boundEndPoint;

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!Options.ServerCertificate.HasPrivateKey)
        {
            throw new InvalidOperationException("Server certificate must contain a private key.");
        }

        lock (_lifecycleSync)
        {
            if (_isRunning)
            {
                return Task.CompletedTask;
            }

            SessionManager.ResetForStart();
            var listener = new TcpListener(Options.BindAddress, Options.Port);
            listener.Start();

            _listener = listener;
            _boundEndPoint = (IPEndPoint)listener.LocalEndpoint;
            _serverCts = new CancellationTokenSource();
            _isRunning = true;
            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(listener, _serverCts.Token));
            _cleanupLoopTask = Task.Run(() => CleanupLoopAsync(_serverCts.Token));
        }

        AuditLog.Record("server", AuditEventCategory.ServerStarted, succeeded: true);
        NotifySessionsChanged();
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        TcpListener? listener;
        CancellationTokenSource? cts;
        Task? acceptTask;
        Task? cleanupTask;

        lock (_lifecycleSync)
        {
            if (!_isRunning)
            {
                return;
            }

            _isRunning = false;
            listener = _listener;
            cts = _serverCts;
            acceptTask = _acceptLoopTask;
            cleanupTask = _cleanupLoopTask;
            _listener = null;
            _serverCts = null;
            _acceptLoopTask = null;
            _cleanupLoopTask = null;
        }

        SessionManager.StopAll();

        foreach (var (reqId, waiter) in _pendingWaiters.ToArray())
        {
            if (_pendingWaiters.TryRemove(reqId, out _))
            {
                waiter.SetDecision(PendingDecision.Cancelled);
            }
        }

        try
        {
            listener?.Stop();
        }
        catch
        {
        }

        var activeConnections = _connections.Values.ToArray();
        _connections.Clear();

        foreach (var conn in activeConnections)
        {
            await conn.SendEndNoticeBestEffortAsync(SessionEndReason.ServerStopped).ConfigureAwait(false);
            conn.Close();
        }

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
            cts.Dispose();
        }

        if (acceptTask is not null)
        {
            try
            {
                await acceptTask.WaitAsync(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        if (cleanupTask is not null)
        {
            try
            {
                await cleanupTask.WaitAsync(TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        var runningTasks = _connectionTasks.Values.ToArray();
        if (runningTasks.Length > 0)
        {
            try
            {
                await Task.WhenAll(runningTasks).WaitAsync(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        AuditLog.Record("server", AuditEventCategory.ServerStopped, succeeded: true);
        NotifyPendingApprovalsChanged();
        NotifySessionsChanged();
    }

    public async Task<bool> ApprovePendingRequestAsync(string requestId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(requestId) || !_pendingWaiters.TryGetValue(requestId, out var waiter))
        {
            return false;
        }

        waiter.SetDecision(PendingDecision.Approved);
        try
        {
            return await waiter.CompletionTask.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> RejectPendingRequestAsync(string requestId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return false;
        }

        if (_pendingWaiters.TryGetValue(requestId, out var waiter))
        {
            waiter.SetDecision(PendingDecision.Rejected);
            try
            {
                await waiter.CompletionTask.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
            }

            return true;
        }

        var rejected = SessionManager.RejectPending(requestId);
        if (rejected)
        {
            NotifyPendingApprovalsChanged();
        }

        return rejected;
    }

    public async Task<bool> RequestOverviewRefreshAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId)
            || !_connections.TryGetValue(sessionId, out var conn)
            || !conn.IsReadyForRefresh)
        {
            return false;
        }

        var sequence = SessionManager.BeginRefresh(sessionId);
        if (sequence <= 0)
        {
            return false;
        }

        var requestId = RequestJournal.NewId();
        var started = Stopwatch.StartNew();
        var waiter = conn.RegisterRefreshWaiter(sequence, requestId, "manual_refresh");
        var grantedScopes = SessionManager.GetSession(sessionId)?.LatestOverview?.Details?.Scopes ?? DiagnosticScopes.None;
        var fields = TransportAuditHelper.GetFieldsForScopes(grantedScopes);
        var refreshParams = new Dictionary<string, string>(StringComparer.Ordinal) { ["mode"] = "manual" };

        try
        {
            var envelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.RefreshOverviewRequest,
                new RefreshOverviewRequestPayload(sequence, requestId));

            await conn.WriteEnvelopeAsync(envelope, Options.IoTimeout, cancellationToken).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(Options.SessionOptions.RequestTimeout);
            var accepted = await waiter.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            started.Stop();

            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = requestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh.overview",
                    Fields = fields,
                    Parameters = refreshParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = accepted ? "Success" : "Failed",
                    ErrorCode = accepted ? null : "REFRESH_FAILED",
                    Initiator = "manual_refresh",
                    AuthIdentity = "server_operator",
                });

            return accepted;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            conn.CancelRefreshWaiter(sequence);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = requestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh.overview",
                    Fields = fields,
                    Parameters = refreshParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Timeout",
                    ErrorCode = "TIMEOUT",
                    Initiator = "manual_refresh",
                    AuthIdentity = "server_operator",
                });
            return false;
        }
        catch
        {
            conn.CancelRefreshWaiter(sequence);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = requestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh.overview",
                    Fields = fields,
                    Parameters = refreshParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Failed",
                    ErrorCode = "REFRESH_FAILED",
                    Initiator = "manual_refresh",
                    AuthIdentity = "server_operator",
                });
            return false;
        }
    }

    public async Task<bool> RefreshForMcpAsync(
        string sessionId,
        long generation,
        string requestId,
        CancellationToken ct = default)
    {
        var reqId = TransportAuditHelper.NormalizeRequestId(requestId);
        var started = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(sessionId) || generation < 0)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    Method = "refresh_snapshot",
                    Fields = ["overview"],
                    Result = "Denied",
                    ErrorCode = "DEVICE_NOT_FOUND",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }

        var snapshot = SessionManager.GetSession(sessionId);
        if (snapshot is null
            || snapshot.State != SessionState.Connected
            || !_connections.TryGetValue(sessionId, out var conn)
            || !conn.IsReadyForRefresh)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    Method = "refresh_snapshot",
                    Fields = ["overview"],
                    Result = "Denied",
                    ErrorCode = "DEVICE_NOT_FOUND",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }

        // Verify authorization generation BEFORE sending so a grant can never bind to a reconnected session.
        if (snapshot.ConnectionGeneration != generation || conn.ConnectionGeneration != generation)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh_snapshot",
                    Fields = ["overview"],
                    Result = "Denied",
                    ErrorCode = "SNAPSHOT_EXPIRED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }

        var grantedScopes = snapshot.LatestOverview?.Details?.Scopes ?? DiagnosticScopes.None;
        if (!grantedScopes.HasFlag(DiagnosticScopes.Refresh))
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh_snapshot",
                    Fields = ["overview"],
                    Result = "Denied",
                    ErrorCode = "REFRESH_NOT_AUTHORIZED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }

        var sequence = SessionManager.BeginRefresh(sessionId);
        if (sequence <= 0)
        {
            return false;
        }

        // Re-verify generation and active connection identity immediately before sending to close TOCTOU window.
        var verifiedSnapshot = SessionManager.GetSession(sessionId);
        if (verifiedSnapshot is null
            || verifiedSnapshot.State != SessionState.Connected
            || verifiedSnapshot.ConnectionGeneration != generation
            || !_connections.TryGetValue(sessionId, out var currentConn)
            || !ReferenceEquals(currentConn, conn)
            || currentConn.ConnectionGeneration != generation
            || !currentConn.IsReadyForRefresh)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh_snapshot",
                    Fields = ["overview"],
                    Result = "Denied",
                    ErrorCode = "SNAPSHOT_EXPIRED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }

        var fields = TransportAuditHelper.GetFieldsForScopes(grantedScopes);
        var mcpRefreshParams = new Dictionary<string, string>(StringComparer.Ordinal) { ["mode"] = "mcp" };
        var waiter = conn.RegisterRefreshWaiter(sequence, reqId, "mcp");

        try
        {
            var envelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.McpRefreshRequest,
                new McpRefreshRequestPayload(sequence, reqId));

            await conn.WriteEnvelopeAsync(envelope, Options.IoTimeout, ct).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(Options.SessionOptions.RequestTimeout);
            var accepted = await waiter.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            started.Stop();

            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh_snapshot",
                    Fields = fields,
                    Parameters = mcpRefreshParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = accepted ? "Success" : "Denied",
                    ErrorCode = accepted ? null : "REFRESH_NOT_AUTHORIZED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });

            return accepted;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            conn.CancelRefreshWaiter(sequence);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh_snapshot",
                    Fields = fields,
                    Parameters = mcpRefreshParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Timeout",
                    ErrorCode = "TIMEOUT",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }
        catch
        {
            conn.CancelRefreshWaiter(sequence);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "refresh_snapshot",
                    Fields = fields,
                    Parameters = mcpRefreshParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Failed",
                    ErrorCode = "REFRESH_FAILED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return false;
        }
    }

    public async Task<ProbeResult[]?> CheckForMcpAsync(
        string sessionId,
        long generation,
        string requestId,
        string[] targets,
        string[] methods,
        CancellationToken ct = default)
    {
        var reqId = TransportAuditHelper.NormalizeRequestId(requestId);
        var started = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(sessionId) || generation < 0)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Result = "Denied",
                    ErrorCode = "DEVICE_NOT_FOUND",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }

        var snapshot = SessionManager.GetSession(sessionId);
        if (snapshot is null
            || snapshot.State != SessionState.Connected
            || !_connections.TryGetValue(sessionId, out var conn)
            || !conn.IsReadyForRefresh)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Result = "Denied",
                    ErrorCode = "DEVICE_NOT_FOUND",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }

        // Verify authorization generation BEFORE sending so a grant can never bind to a reconnected session.
        if (snapshot.ConnectionGeneration != generation || conn.ConnectionGeneration != generation)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Result = "Denied",
                    ErrorCode = "PROBE_NOT_AUTHORIZED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }

        var details = snapshot.LatestOverview?.Details;
        string validationError = string.Empty;
        if (details is null
            || !details.Scopes.HasFlag(DiagnosticScopes.Connectivity)
            || !DetailsChunkCodec.TryValidateProbeRequest(
                targets,
                methods,
                details.ProbeAliases,
                out var validTargets,
                out var validMethods,
                out validationError))
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Parameters = new Dictionary<string, string>(StringComparer.Ordinal)
                    {
                        ["targetCount"] = (targets?.Length ?? 0).ToString(),
                        ["methodCount"] = (methods?.Length ?? 0).ToString(),
                    },
                    Result = "Denied",
                    ErrorCode = string.IsNullOrEmpty(validationError) ? "PROBE_NOT_AUTHORIZED" : validationError,
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }

        // Re-verify generation and active connection identity immediately before sending.
        var verifiedSnapshot = SessionManager.GetSession(sessionId);
        if (verifiedSnapshot is null
            || verifiedSnapshot.State != SessionState.Connected
            || verifiedSnapshot.ConnectionGeneration != generation
            || !_connections.TryGetValue(sessionId, out var currentConn)
            || !ReferenceEquals(currentConn, conn)
            || currentConn.ConnectionGeneration != generation
            || !currentConn.IsReadyForRefresh)
        {
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Result = "Denied",
                    ErrorCode = "PROBE_NOT_AUTHORIZED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }

        var safeParams = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["targets"] = string.Join(",", validTargets),
            ["methods"] = string.Join(",", validMethods),
        };

        var waiter = conn.RegisterProbeWaiter(reqId);

        try
        {
            var envelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.EndpointCheckRequest,
                new EndpointCheckRequestPayload(reqId, validTargets, validMethods));

            await conn.WriteEnvelopeAsync(envelope, Options.IoTimeout, ct).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(Options.SessionOptions.RequestTimeout);
            var response = await waiter.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            started.Stop();

            if (response is null || !response.Accepted || response.Results is null)
            {
                var err = TransportAuditHelper.SanitizeErrorCode(response?.ErrorCode) ?? "PROBE_NOT_AUTHORIZED";
                TransportAuditHelper.TryRecord(
                    Options.Journal,
                    new RequestTrace
                    {
                        RequestId = reqId,
                        TimestampUtc = _timeProvider.GetUtcNow(),
                        Direction = "host_to_client",
                        SessionId = conn.AuditSessionId,
                        DeviceId = conn.AuditDeviceId,
                        PeerIpv4 = conn.RemotePeerIpv4,
                        Method = "run_connectivity_test",
                        Fields = ["connectivityResults"],
                        Parameters = safeParams,
                        DurationMs = started.ElapsedMilliseconds,
                        Result = string.Equals(err, "TIMEOUT", StringComparison.Ordinal) ? "Timeout" : "Denied",
                        ErrorCode = err,
                        Initiator = "mcp",
                        AuthIdentity = "mcp_host",
                    });
                return null;
            }

            var sanitizedResults = SanitizeProbeResults(response.Results, validTargets, validMethods);
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Parameters = safeParams,
                    ReturnedFieldCount = sanitizedResults.Length,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Success",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });

            return sanitizedResults;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            conn.CancelProbeWaiter(reqId);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Parameters = safeParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Timeout",
                    ErrorCode = "TIMEOUT",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }
        catch
        {
            conn.CancelProbeWaiter(reqId);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = reqId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "host_to_client",
                    SessionId = conn.AuditSessionId,
                    DeviceId = conn.AuditDeviceId,
                    PeerIpv4 = conn.RemotePeerIpv4,
                    Method = "run_connectivity_test",
                    Fields = ["connectivityResults"],
                    Parameters = safeParams,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Failed",
                    ErrorCode = "PROBE_FAILED",
                    Initiator = "mcp",
                    AuthIdentity = "mcp_host",
                });
            return null;
        }
    }

    /// <summary>
    /// Normal server-side disconnect of an active session while preserving persistent device trust.
    /// </summary>
    public async Task<bool> DisconnectSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        var ended = SessionManager.EndSession(sessionId, SessionEndReason.ServerDisconnected);
        if (_connections.TryRemove(sessionId, out var conn))
        {
            await conn.SendEndNoticeBestEffortAsync(SessionEndReason.ServerDisconnected, cancellationToken)
                .ConfigureAwait(false);
            conn.Close();
        }

        if (ended)
        {
            NotifySessionsChanged();
        }

        return ended;
    }

    /// <summary>
    /// Atomically revokes and deletes a trusted device from SQLite, disconnects all active connections
    /// for that device, invalidates all resume tokens, and requires manual approval on next connect.
    /// </summary>
    public async Task<RevocationResult> RevokeAndDeleteDeviceAsync(string clientKeyId, CancellationToken cancellationToken = default)
    {
        var result = SessionManager.RevokeAndDeleteDevice(clientKeyId);
        var normalizedKey = clientKeyId?.Trim().ToLowerInvariant() ?? string.Empty;

        foreach (var reqId in result.CancelledRequestIds)
        {
            if (_pendingWaiters.TryRemove(reqId, out var waiter))
            {
                waiter.SetDecision(PendingDecision.Cancelled);
            }
        }

        var toClose = new List<ActiveSessionConnection>();
        foreach (var sessionId in result.EndedSessionIds)
        {
            if (_connections.TryRemove(sessionId, out var conn))
            {
                toClose.Add(conn);
            }
        }

        foreach (var (sid, conn) in _connections.ToArray())
        {
            if (string.Equals(conn.ClientKeyId, normalizedKey, StringComparison.Ordinal)
                && _connections.TryRemove(KeyValuePair.Create(sid, conn)))
            {
                toClose.Add(conn);
            }
        }

        foreach (var conn in toClose)
        {
            await conn.SendEndNoticeBestEffortAsync(SessionEndReason.ServerRevoked, cancellationToken)
                .ConfigureAwait(false);
            conn.Close();
        }

        NotifyPendingApprovalsChanged();
        NotifySessionsChanged();
        return result;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        if (_ownsTrustedStore)
        {
            TrustedDeviceStore.Dispose();
        }
    }

    private async Task CleanupLoopAsync(CancellationToken serverCt)
    {
        var intervalMs = Math.Clamp((long)(Options.SessionOptions.SessionLifetime.TotalMilliseconds / 4), 100, 1000);
        var interval = TimeSpan.FromMilliseconds(intervalMs);

        while (!serverCt.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(interval, serverCt).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            try
            {
                var cleanup = SessionManager.CleanupExpired();
                var sessionsClosed = cleanup.ExpiredSessionIds.Count > 0;
                var pendingCleared = cleanup.TimedOutRequestIds.Count > 0;

                // Unconditionally reconcile ALL registered connections against current SessionManager state,
                // even if an earlier UI/caller read (e.g. GetOnlineCount/GetSession) already consumed ExpiredSessionIds.
                foreach (var (sessionId, conn) in _connections.ToArray())
                {
                    var snap = SessionManager.GetSession(sessionId);
                    var shouldTerminate = snap is null
                        || snap.State == SessionState.Ended
                        || !SessionManager.IsTrusted(conn.ClientKeyId);

                    if (shouldTerminate && _connections.TryRemove(KeyValuePair.Create(sessionId, conn)))
                    {
                        var reason = snap?.EndReason is SessionEndReason r && r != SessionEndReason.None
                            ? r
                            : SessionEndReason.SessionExpired;
                        await conn.SendEndNoticeBestEffortAsync(reason, serverCt).ConfigureAwait(false);
                        conn.Close();
                        sessionsClosed = true;
                    }
                }

                // Snapshot waiters FIRST, then read active pending IDs so a newly arriving request
                // added between the two reads can never be falsely evicted as timed out.
                var pendingWaiterSnapshot = _pendingWaiters.ToArray();
                var activePendingIds = SessionManager.GetPendingApprovals()
                    .Select(p => p.RequestId)
                    .ToHashSet(StringComparer.Ordinal);

                foreach (var (reqId, waiter) in pendingWaiterSnapshot)
                {
                    if (!activePendingIds.Contains(reqId) && _pendingWaiters.TryRemove(KeyValuePair.Create(reqId, waiter)))
                    {
                        waiter.SetDecision(PendingDecision.TimedOut);
                        pendingCleared = true;
                    }
                }

                if (sessionsClosed)
                {
                    NotifySessionsChanged();
                }

                if (pendingCleared)
                {
                    NotifyPendingApprovalsChanged();
                }
            }
            catch
            {
            }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken serverCt)
    {
        while (!serverCt.IsCancellationRequested)
        {
            TcpClient tcpClient;
            try
            {
                tcpClient = await listener.AcceptTcpClientAsync(serverCt).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (serverCt.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                continue;
            }

            var connTaskId = Guid.NewGuid();
            var task = Task.Run(async () =>
            {
                try
                {
                    await HandleClientAsync(tcpClient, serverCt).ConfigureAwait(false);
                }
                finally
                {
                    _connectionTasks.TryRemove(connTaskId, out _);
                }
            });
            _connectionTasks[connTaskId] = task;
        }
    }

    private async Task HandleClientAsync(TcpClient tcpClient, CancellationToken serverCt)
    {
        string? authenticatedSessionId = null;
        string? authenticatedClientKeyId = null;
        ActiveSessionConnection? activeConn = null;
        var explicitEnd = false;

        try
        {
            using (tcpClient)
            {
                var remoteAddress = (tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "unknown";
                await using var sslStream = new SslStream(
                    tcpClient.GetStream(),
                    leaveInnerStreamOpen: false,
                    userCertificateValidationCallback: ValidateClientCertificate);

                using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt))
                {
                    handshakeCts.CancelAfter(Options.HandshakeTimeout);
                    try
                    {
                        await sslStream.AuthenticateAsServerAsync(
                            new SslServerAuthenticationOptions
                            {
                                ServerCertificate = Options.ServerCertificate,
                                ClientCertificateRequired = true,
                                AllowTlsResume = false,
                                EnabledSslProtocols = Options.EnabledTlsProtocols,
                                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                            },
                            handshakeCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        AuditLog.Record("tls-handshake", AuditEventCategory.ProtocolError, succeeded: false, SafeErrorCategory.TlsHandshakeFailed);
                        SafeErrorOccurred?.Invoke(SafeErrorCategory.TlsHandshakeFailed, "Mutual TLS handshake failed.");
                        return;
                    }
                }

                if (!sslStream.IsMutuallyAuthenticated || sslStream.RemoteCertificate is null)
                {
                    AuditLog.Record("mtls-missing-client-cert", AuditEventCategory.AuthenticationFailed, succeeded: false, SafeErrorCategory.InvalidClientCertificate);
                    return;
                }

                using var clientCert = X509CertificateLoader.LoadCertificate(
                    sslStream.RemoteCertificate.Export(X509ContentType.Cert));

                if (!PeerCertificateValidator.ValidateCertificate(
                    clientCert,
                    SelfSignedIdentityFactory.ClientAuthOid,
                    _timeProvider.GetUtcNow()))
                {
                    AuditLog.Record("mtls-invalid-client-cert", AuditEventCategory.AuthenticationFailed, succeeded: false, SafeErrorCategory.InvalidClientCertificate);
                    return;
                }

                // Derive client identity exclusively from the TLS-verified SPKI SHA-256.
                authenticatedClientKeyId = SpkiFingerprint.ComputeHex(clientCert);

                // First message MUST be ConnectRequest or ResumeRequest.
                var firstEnvelope = await BoundedMessageFramer
                    .ReadEnvelopeAsync(sslStream, Options.IoTimeout, serverCt)
                    .ConfigureAwait(false);

                if (firstEnvelope is null)
                {
                    return;
                }

                if (firstEnvelope.Type == ProtocolMessageType.ConnectRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<ConnectRequestPayload>(firstEnvelope);

                    if (SessionManager.IsTrusted(authenticatedClientKeyId))
                    {
                        var prepared = SessionManager.TryPrepareTrustedConnect(
                            authenticatedClientKeyId,
                            remoteAddress,
                            req.ClientVersion,
                            out var prepFailure);

                        if (prepared is null)
                        {
                            var deny = BoundedMessageFramer.CreateEnvelope(
                                ProtocolMessageType.ConnectResponse,
                                new ConnectResponsePayload(
                                    false,
                                    null,
                                    null,
                                    null,
                                    prepFailure?.ErrorCategory ?? SafeErrorCategory.AuthenticationRejected,
                                    prepFailure?.SafeMessage ?? SessionManager.GenericAuthFailureMessage));
                            await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, deny, Options.IoTimeout, serverCt)
                                .ConfigureAwait(false);
                            return;
                        }

                        // Send ConnectResponse and confirm client liveness on the encrypted TLS stream
                        // BEFORE occupying an active session slot in SessionManager.
                        try
                        {
                            var responseEnvelope = BoundedMessageFramer.CreateEnvelope(
                                ProtocolMessageType.ConnectResponse,
                                new ConnectResponsePayload(
                                    true,
                                    prepared.SessionId,
                                    prepared.ResumeToken,
                                    prepared.SessionExpiresAtUtc,
                                    SafeErrorCategory.None,
                                    string.Empty));

                            await BoundedMessageFramer
                                .WriteEnvelopeAsync(sslStream, responseEnvelope, Options.IoTimeout, serverCt)
                                .ConfigureAwait(false);

                            var confirmEnvelope = await BoundedMessageFramer
                                .ReadEnvelopeAsync(sslStream, Options.IoTimeout, serverCt)
                                .ConfigureAwait(false);

                            if (confirmEnvelope is null || confirmEnvelope.Type != ProtocolMessageType.ConnectConfirm)
                            {
                                return;
                            }

                            var confirmPayload = BoundedMessageFramer.DeserializePayload<ConnectConfirmPayload>(confirmEnvelope);
                            if (!string.Equals(confirmPayload.SessionId, prepared.SessionId, StringComparison.Ordinal))
                            {
                                return;
                            }
                        }
                        catch
                        {
                            return;
                        }

                        var committed = SessionManager.CommitPreparedTrustedConnect(prepared);
                        if (!committed.Succeeded || string.IsNullOrEmpty(committed.SessionId))
                        {
                            await SendErrorBestEffortAsync(
                                sslStream,
                                committed.ErrorCategory,
                                committed.SafeMessage).ConfigureAwait(false);
                            return;
                        }

                        authenticatedSessionId = committed.SessionId;
                        var initialGen = SessionManager.GetSession(authenticatedSessionId)?.ConnectionGeneration ?? 0;
                        activeConn = new ActiveSessionConnection(
                            authenticatedSessionId,
                            authenticatedClientKeyId,
                            initialGen,
                            remoteAddress,
                            tcpClient,
                            sslStream,
                            _timeProvider,
                            Options.DetailsAssemblyTimeout);
                        if (!await RegisterVerifyAndSendConnectReadyAsync(
                            activeConn,
                            authenticatedSessionId,
                            authenticatedClientKeyId,
                            serverCt).ConfigureAwait(false))
                        {
                            explicitEnd = true;
                            NotifySessionsChanged();
                            return;
                        }

                        TransportAuditHelper.RecordLifecycle(
                            Options.Journal,
                            _timeProvider.GetUtcNow(),
                            "client_to_host",
                            activeConn.AuditSessionId,
                            activeConn.AuditDeviceId,
                            activeConn.RemotePeerIpv4,
                            "session.connect",
                            "Success",
                            "mtls_client");
                    }
                    else
                    {
                        var approvalOutcome = await HandleUntrustedApprovalAsync(
                            tcpClient,
                            sslStream,
                            authenticatedClientKeyId,
                            remoteAddress,
                            req.ClientVersion,
                            serverCt).ConfigureAwait(false);

                        if (approvalOutcome is null)
                        {
                            return;
                        }

                        authenticatedSessionId = approvalOutcome.SessionId;
                        activeConn = approvalOutcome.Connection;
                        TransportAuditHelper.RecordLifecycle(
                            Options.Journal,
                            _timeProvider.GetUtcNow(),
                            "client_to_host",
                            activeConn.AuditSessionId,
                            activeConn.AuditDeviceId,
                            activeConn.RemotePeerIpv4,
                            "session.connect",
                            "Success",
                            "mtls_client");
                    }
                }
                else if (firstEnvelope.Type == ProtocolMessageType.ResumeRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<ResumeRequestPayload>(firstEnvelope);
                    var auth = SessionManager.TryResume(
                        authenticatedClientKeyId,
                        req.SessionId,
                        req.ResumeToken,
                        remoteAddress);

                    if (!auth.Succeeded || string.IsNullOrEmpty(auth.SessionId))
                    {
                        var deny = BoundedMessageFramer.CreateEnvelope(
                            ProtocolMessageType.ResumeResponse,
                            new ResumeResponsePayload(
                                false, null, null, null, auth.ErrorCategory, auth.SafeMessage));
                        await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, deny, Options.IoTimeout, serverCt)
                            .ConfigureAwait(false);
                        return;
                    }

                    authenticatedSessionId = auth.SessionId;
                    var resumedGen = SessionManager.GetSession(authenticatedSessionId)?.ConnectionGeneration ?? 0;
                    activeConn = new ActiveSessionConnection(
                        authenticatedSessionId,
                        authenticatedClientKeyId,
                        resumedGen,
                        remoteAddress,
                        tcpClient,
                        sslStream,
                        _timeProvider,
                        Options.DetailsAssemblyTimeout);
                    if (!await RegisterAndSendResumeResponseAsync(
                        activeConn,
                        authenticatedSessionId,
                        authenticatedClientKeyId,
                        BoundedMessageFramer.CreateEnvelope(
                            ProtocolMessageType.ResumeResponse,
                            new ResumeResponsePayload(
                                true,
                                auth.SessionId,
                                auth.ResumeToken,
                                auth.SessionExpiresAtUtc,
                                SafeErrorCategory.None,
                                string.Empty)),
                        serverCt).ConfigureAwait(false))
                    {
                        explicitEnd = true;
                        return;
                    }

                    TransportAuditHelper.RecordLifecycle(
                        Options.Journal,
                        _timeProvider.GetUtcNow(),
                        "client_to_host",
                        activeConn.AuditSessionId,
                        activeConn.AuditDeviceId,
                        activeConn.RemotePeerIpv4,
                        "session.resume",
                        "Success",
                        "mtls_client");
                }
                else
                {
                    AuditLog.Record("unauthenticated-message", AuditEventCategory.ProtocolError, succeeded: false, SafeErrorCategory.ProtocolViolation);
                    await SendErrorBestEffortAsync(sslStream, SafeErrorCategory.ProtocolViolation, "Authentication required before other messages.").ConfigureAwait(false);
                    return;
                }

                NotifySessionsChanged();

                while (!serverCt.IsCancellationRequested && !activeConn.IsClosed)
                {
                    ProtocolEnvelope? envelope;
                    try
                    {
                        envelope = await BoundedMessageFramer.ReadEnvelopeAsync(
                            sslStream,
                            firstByteTimeout: Timeout.InfiniteTimeSpan,
                            frameTimeout: Options.IoTimeout,
                            cancellationToken: activeConn.CancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (IOException)
                    {
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }

                    if (envelope is null)
                    {
                        break;
                    }

                    if (envelope.Type == ProtocolMessageType.DetailsChunk)
                    {
                        var chunk = BoundedMessageFramer.DeserializePayload<DetailsChunkPayload>(envelope);
                        try
                        {
                            activeConn.DetailsAssembler.AcceptChunk(chunk);
                        }
                        catch (ProtocolException ex)
                        {
                            AuditLog.Record(authenticatedSessionId, AuditEventCategory.ProtocolError, succeeded: false, ex.ErrorCategory);
                            SafeErrorOccurred?.Invoke(ex.ErrorCategory, ex.Message);
                            await SendErrorBestEffortAsync(sslStream, ex.ErrorCategory, ex.Message).ConfigureAwait(false);

                            TransportAuditHelper.TryRecord(
                                Options.Journal,
                                new RequestTrace
                                {
                                    RequestId = RequestJournal.NewId(),
                                    TimestampUtc = _timeProvider.GetUtcNow(),
                                    Direction = "client_to_host",
                                    SessionId = activeConn.AuditSessionId,
                                    DeviceId = activeConn.AuditDeviceId,
                                    PeerIpv4 = activeConn.RemotePeerIpv4,
                                    Method = "collect.details",
                                    Fields = ["details"],
                                    Result = ex.ErrorCategory == SafeErrorCategory.Timeout ? "Timeout" : "Failed",
                                    ErrorCode = TransportAuditHelper.MapErrorCategory(ex.ErrorCategory),
                                    Initiator = "client_report",
                                    AuthIdentity = "mtls_client",
                                });

                            if (ex.ErrorCategory == SafeErrorCategory.Timeout)
                            {
                                activeConn.DetailsAssembler.DiscardPending();
                                continue;
                            }

                            explicitEnd = true;
                            SessionManager.EndSession(authenticatedSessionId, SessionEndReason.ProtocolViolation);
                            break;
                        }
                    }
                    else if (envelope.Type == ProtocolMessageType.OverviewSnapshot)
                    {
                        var payload = BoundedMessageFramer.DeserializePayload<OverviewSnapshotPayload>(envelope);
                        var meta = activeConn.TryTakeRefreshMetadata(payload.RefreshSequence);
                        var resolvedRequestId = meta is not null
                            ? meta.RequestId
                            : RequestJournal.NewId();
                        var initiator = meta?.Initiator ?? (payload.RefreshSequence == 0 ? "initial_report" : "client_report");
                        var method = payload.RefreshSequence == 0
                            ? "collect.initial"
                            : string.Equals(initiator, "mcp", StringComparison.Ordinal)
                                ? "refresh_snapshot"
                                : "refresh.overview";

                        DiagnosticDetails? sanitizedDetails = null;
                        var detailsBytes = 0;
                        bool accepted;
                        string? errorCode = null;

                        if (payload.HasDetails)
                        {
                            if (activeConn.DetailsAssembler.TryTakeCompleted(
                                payload.RefreshSequence,
                                out var rawDetails,
                                out detailsBytes,
                                out var failCategory)
                                && rawDetails is not null)
                            {
                                sanitizedDetails = SanitizeReceivedDetails(rawDetails);
                                var overviewWithDetails = payload.Overview with { Details = sanitizedDetails };
                                accepted = SessionManager.TryUpdateOverview(
                                    authenticatedSessionId,
                                    payload.RefreshSequence,
                                    overviewWithDetails);
                            }
                            else
                            {
                                accepted = false;
                                errorCode = TransportAuditHelper.MapErrorCategory(failCategory);
                                AuditLog.Record(authenticatedSessionId, AuditEventCategory.ProtocolError, succeeded: false, failCategory);
                                await SendErrorBestEffortAsync(
                                    sslStream,
                                    failCategory,
                                    failCategory == SafeErrorCategory.Timeout
                                        ? "Details assembly timed out."
                                        : "Missing or invalid details transfer.").ConfigureAwait(false);
                            }
                        }
                        else
                        {
                            activeConn.DetailsAssembler.DiscardPending();
                            var overviewWithoutDetails = payload.Overview with { Details = null };
                            accepted = SessionManager.TryUpdateOverview(
                                authenticatedSessionId,
                                payload.RefreshSequence,
                                overviewWithoutDetails);
                        }

                        var ack = BoundedMessageFramer.CreateEnvelope(
                            ProtocolMessageType.OverviewAck,
                            new OverviewAckPayload(payload.RefreshSequence, accepted));
                        await activeConn.WriteEnvelopeAsync(ack, Options.IoTimeout, activeConn.CancellationToken)
                            .ConfigureAwait(false);

                        var reportFields = TransportAuditHelper.GetFieldsForOverview(payload.Overview, sanitizedDetails);
                        TransportAuditHelper.TryRecord(
                            Options.Journal,
                            new RequestTrace
                            {
                                RequestId = resolvedRequestId,
                                TimestampUtc = _timeProvider.GetUtcNow(),
                                Direction = "client_to_host",
                                SessionId = activeConn.AuditSessionId,
                                DeviceId = activeConn.AuditDeviceId,
                                PeerIpv4 = activeConn.RemotePeerIpv4,
                                Method = method,
                                Fields = reportFields,
                                ReturnedFieldCount = reportFields.Length,
                                InspectedCount = TransportAuditHelper.CountInspectedEvents(payload.Overview, sanitizedDetails),
                                Truncated = TransportAuditHelper.IsTruncated(payload.Overview, sanitizedDetails),
                                Bytes = detailsBytes > 0 ? detailsBytes : null,
                                DurationMs = meta is not null
                                    ? Math.Max(0, (long)(_timeProvider.GetUtcNow() - meta.StartedAtUtc).TotalMilliseconds)
                                    : null,
                                Result = accepted ? "Success" : (errorCode == "TIMEOUT" ? "Timeout" : "Failed"),
                                ErrorCode = accepted ? null : (errorCode ?? "SNAPSHOT_REJECTED"),
                                Initiator = initiator,
                                AuthIdentity = "mtls_client",
                            });

                        activeConn.CompleteRefreshWaiter(payload.RefreshSequence, accepted);

                        NotifySessionsChanged();
                    }
                    else if (envelope.Type == ProtocolMessageType.McpRefreshResponse)
                    {
                        var resp = BoundedMessageFramer.DeserializePayload<McpRefreshResponsePayload>(envelope);
                        if (activeConn.TryTakeMatchedRefreshWaiter(
                            resp.RefreshSequence,
                            resp.RequestId,
                            out var matchedMeta,
                            out var waiter)
                            && matchedMeta is not null
                            && waiter is not null)
                        {
                            // McpRefreshResponse is strictly a failure/denial path; success is only
                            // established when a new OverviewSnapshot is accepted by TryUpdateOverview.
                            var result = resp.Accepted ? "Failed" : "Denied";
                            var errorCode = resp.Accepted
                                ? "PROTOCOL_VIOLATION"
                                : (TransportAuditHelper.SanitizeErrorCode(resp.ErrorCode) ?? "REFRESH_NOT_AUTHORIZED");

                            TransportAuditHelper.TryRecord(
                                Options.Journal,
                                new RequestTrace
                                {
                                    RequestId = matchedMeta.RequestId,
                                    TimestampUtc = _timeProvider.GetUtcNow(),
                                    Direction = "client_to_host",
                                    SessionId = activeConn.AuditSessionId,
                                    DeviceId = activeConn.AuditDeviceId,
                                    PeerIpv4 = activeConn.RemotePeerIpv4,
                                    Method = "refresh_snapshot",
                                    Fields = ["overview"],
                                    DurationMs = Math.Max(0, (long)(_timeProvider.GetUtcNow() - matchedMeta.StartedAtUtc).TotalMilliseconds),
                                    Result = result,
                                    ErrorCode = errorCode,
                                    Initiator = "mcp",
                                    AuthIdentity = "mtls_client",
                                });

                            waiter.TrySetResult(false);
                        }
                    }
                    else if (envelope.Type == ProtocolMessageType.EndpointCheckResponse)
                    {
                        var resp = BoundedMessageFramer.DeserializePayload<EndpointCheckResponsePayload>(envelope);
                        if (activeConn.TryTakeProbeWaiter(resp.RequestId, out var matchedRequestId, out var waiter)
                            && waiter is not null)
                        {
                            TransportAuditHelper.TryRecord(
                                Options.Journal,
                                new RequestTrace
                                {
                                    RequestId = matchedRequestId,
                                    TimestampUtc = _timeProvider.GetUtcNow(),
                                    Direction = "client_to_host",
                                    SessionId = activeConn.AuditSessionId,
                                    DeviceId = activeConn.AuditDeviceId,
                                    PeerIpv4 = activeConn.RemotePeerIpv4,
                                    Method = "run_connectivity_test",
                                    Fields = ["connectivityResults"],
                                    ReturnedFieldCount = resp.Results?.Length,
                                    Result = resp.Accepted ? "Success" : (string.Equals(resp.ErrorCode, "TIMEOUT", StringComparison.Ordinal) ? "Timeout" : "Denied"),
                                    ErrorCode = resp.Accepted ? null : (TransportAuditHelper.SanitizeErrorCode(resp.ErrorCode) ?? "PROBE_NOT_AUTHORIZED"),
                                    Initiator = "mcp",
                                    AuthIdentity = "mtls_client",
                                });

                            waiter.TrySetResult(resp);
                        }
                    }
                    else if (envelope.Type == ProtocolMessageType.EndSessionNotice)
                    {
                        explicitEnd = true;
                        SessionManager.EndSession(authenticatedSessionId, SessionEndReason.ClientDisconnected);
                        TransportAuditHelper.RecordLifecycle(
                            Options.Journal,
                            _timeProvider.GetUtcNow(),
                            "client_to_host",
                            activeConn.AuditSessionId,
                            activeConn.AuditDeviceId,
                            activeConn.RemotePeerIpv4,
                            "session.end",
                            "Success",
                            "mtls_client");
                        break;
                    }
                    else
                    {
                        AuditLog.Record(authenticatedSessionId, AuditEventCategory.ProtocolError, succeeded: false, SafeErrorCategory.ProtocolViolation);
                        await SendErrorBestEffortAsync(sslStream, SafeErrorCategory.ProtocolViolation, "Unsupported client message.").ConfigureAwait(false);
                        explicitEnd = true;
                        SessionManager.EndSession(authenticatedSessionId, SessionEndReason.ProtocolViolation);
                        break;
                    }
                }
            }
        }
        catch (ProtocolException ex)
        {
            AuditLog.Record(authenticatedSessionId ?? "protocol", AuditEventCategory.ProtocolError, succeeded: false, ex.ErrorCategory);
            SafeErrorOccurred?.Invoke(ex.ErrorCategory, ex.Message);
        }
        catch
        {
            // Isolate per-connection failures so other sessions remain unaffected.
        }
        finally
        {
            if (activeConn is not null && authenticatedSessionId is not null)
            {
                activeConn.DetailsAssembler.DiscardPending();
                activeConn.FailAllPendingWaiters();
                if (_connections.TryRemove(KeyValuePair.Create(authenticatedSessionId, activeConn)))
                {
                    if (!explicitEnd && !serverCt.IsCancellationRequested)
                    {
                        var snapshot = SessionManager.GetSession(authenticatedSessionId);
                        if (snapshot is not null && snapshot.State == SessionState.Connected)
                        {
                            SessionManager.MarkTemporarilyOffline(authenticatedSessionId);
                        }

                        TransportAuditHelper.RecordLifecycle(
                            Options.Journal,
                            _timeProvider.GetUtcNow(),
                            "client_to_host",
                            activeConn.AuditSessionId,
                            activeConn.AuditDeviceId,
                            activeConn.RemotePeerIpv4,
                            "session.disconnect",
                            "Success",
                            "mtls_client");
                    }

                    NotifySessionsChanged();
                }

                activeConn.Dispose();
            }
        }
    }

    /// <summary>
    /// Registers the newly committed connection, re-checks for concurrent device revocation/deletion,
    /// and delivers the final <c>ConnectReady(sessionId)</c> receipt via the serialized write lock.
    /// Immediately cleans up the session and connection registry if verification or delivery fails.
    /// </summary>
    private async Task<bool> RegisterVerifyAndSendConnectReadyAsync(
        ActiveSessionConnection activeConn,
        string sessionId,
        string clientKeyId,
        CancellationToken serverCt)
    {
        _connections[sessionId] = activeConn;

        var verifiedSnap = SessionManager.GetSession(sessionId);
        if (verifiedSnap is null
            || verifiedSnap.State != SessionState.Connected
            || !SessionManager.IsTrusted(clientKeyId))
        {
            SessionManager.EndSession(sessionId, SessionEndReason.ServerRevoked);
            _connections.TryRemove(KeyValuePair.Create(sessionId, activeConn));
            await activeConn.SendEndNoticeBestEffortAsync(SessionEndReason.ServerRevoked, serverCt).ConfigureAwait(false);
            return false;
        }

        try
        {
            using var readyCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt, activeConn.CancellationToken);
            var readyEnvelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ConnectReady,
                new ConnectReadyPayload(sessionId));
            await activeConn.WriteEnvelopeAsync(readyEnvelope, Options.IoTimeout, readyCts.Token)
                .ConfigureAwait(false);
            activeConn.MarkReadyForRefresh();
            return true;
        }
        catch
        {
            SessionManager.EndSession(sessionId, SessionEndReason.ClientDisconnected);
            _connections.TryRemove(KeyValuePair.Create(sessionId, activeConn));
            return false;
        }
    }

    /// <summary>
    /// Registers the resumed connection BEFORE sending ResumeResponse, re-checks for concurrent device
    /// revocation/deletion to close any TOCTOU window, and immediately ends the session if sending fails
    /// so no ghost online session can remain.
    /// </summary>
    private async Task<bool> RegisterAndSendResumeResponseAsync(
        ActiveSessionConnection activeConn,
        string sessionId,
        string clientKeyId,
        ProtocolEnvelope responseEnvelope,
        CancellationToken serverCt)
    {
        _connections[sessionId] = activeConn;

        // Re-verify session and trust AFTER registration so a concurrent RevokeAndDeleteDeviceAsync cannot race past us.
        var snapshot = SessionManager.GetSession(sessionId);
        if (snapshot is null
            || snapshot.State != SessionState.Connected
            || !SessionManager.IsTrusted(clientKeyId))
        {
            SessionManager.EndSession(sessionId, SessionEndReason.ServerRevoked);
            await activeConn.SendEndNoticeBestEffortAsync(SessionEndReason.ServerRevoked, serverCt).ConfigureAwait(false);
            return false;
        }

        try
        {
            await activeConn.WriteEnvelopeAsync(responseEnvelope, Options.IoTimeout, serverCt).ConfigureAwait(false);
            activeConn.MarkReadyForRefresh();
            return true;
        }
        catch
        {
            SessionManager.EndSession(sessionId, SessionEndReason.ClientDisconnected);
            return false;
        }
    }

    private async Task<ApprovedConnectionOutcome?> HandleUntrustedApprovalAsync(
        TcpClient tcpClient,
        SslStream sslStream,
        string clientKeyId,
        string remoteAddress,
        string clientVersion,
        CancellationToken serverCt)
    {
        if (!SessionManager.TryCreatePendingApproval(
            clientKeyId,
            remoteAddress,
            clientVersion,
            out var pending,
            out var errorCategory) || pending is null)
        {
            var deny = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ConnectResponse,
                new ConnectResponsePayload(
                    Approved: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: errorCategory,
                    SafeMessage: errorCategory == SafeErrorCategory.RateLimited
                        ? SessionManager.RateLimitedMessage
                        : SessionManager.GenericAuthFailureMessage));

            await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, deny, Options.IoTimeout, serverCt)
                .ConfigureAwait(false);
            return null;
        }

        var waiter = new PendingApprovalWaiter(pending.RequestId, clientKeyId);
        _pendingWaiters[pending.RequestId] = waiter;

        try
        {
            var pendingEnvelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ConnectPending,
                new ConnectPendingPayload(pending.RequestId, pending.ExpiresAtUtc));

            await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, pendingEnvelope, Options.IoTimeout, serverCt)
                .ConfigureAwait(false);

            NotifyPendingApprovalsChanged();

            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
            var remaining = pending.ExpiresAtUtc - _timeProvider.GetUtcNow();
            if (remaining <= TimeSpan.Zero)
            {
                remaining = TimeSpan.FromMilliseconds(1);
            }

            waitCts.CancelAfter(remaining);

            // Monitor client stream concurrently for cancel/disconnect while waiting for approval decision.
            var clientMonitorTask = MonitorClientCancelDuringApprovalAsync(sslStream, waitCts.Token);
            var decisionTask = waiter.DecisionTask;
            var timeoutTask = Task.Delay(Timeout.InfiniteTimeSpan, waitCts.Token);

            var winner = await Task.WhenAny(decisionTask, clientMonitorTask, timeoutTask).ConfigureAwait(false);

            if (winner == decisionTask)
            {
                var decision = await decisionTask.ConfigureAwait(false);
                if (decision == PendingDecision.Approved)
                {
                    await waitCts.CancelAsync().ConfigureAwait(false);
                    var clientAlreadyDisconnected = await clientMonitorTask.ConfigureAwait(false);

                    // If the client cancelled or dropped right as Approve was clicked, NEVER persist trust!
                    if (clientAlreadyDisconnected)
                    {
                        SessionManager.CancelPending(pending.RequestId, timedOut: false);
                        waiter.SetCompleted(false);
                        return null;
                    }

                    // Prepare tentative session WITHOUT writing to SQLite yet.
                    var prepared = SessionManager.TryPreparePendingApproval(pending.RequestId, out var prepFailure);
                    if (prepared is null)
                    {
                        if (prepFailure is not null)
                        {
                            await SendConnectRejectionBestEffortAsync(
                                sslStream,
                                prepFailure.ErrorCategory,
                                prepFailure.SafeMessage).ConfigureAwait(false);
                        }

                        waiter.SetCompleted(false);
                        return null;
                    }

                    // Send ConnectResponse and require client liveness confirmation (ConnectConfirm)
                    // over THIS encrypted TLS stream BEFORE persisting trust to SQLite!
                    try
                    {
                        var responseEnvelope = BoundedMessageFramer.CreateEnvelope(
                            ProtocolMessageType.ConnectResponse,
                            new ConnectResponsePayload(
                                true,
                                prepared.SessionId,
                                prepared.ResumeToken,
                                prepared.SessionExpiresAtUtc,
                                SafeErrorCategory.None,
                                string.Empty));

                        await BoundedMessageFramer
                            .WriteEnvelopeAsync(sslStream, responseEnvelope, Options.IoTimeout, serverCt)
                            .ConfigureAwait(false);

                        var confirmEnvelope = await BoundedMessageFramer
                            .ReadEnvelopeAsync(sslStream, Options.IoTimeout, serverCt)
                            .ConfigureAwait(false);

                        if (confirmEnvelope is null || confirmEnvelope.Type != ProtocolMessageType.ConnectConfirm)
                        {
                            waiter.SetCompleted(false);
                            return null;
                        }

                        var confirmPayload = BoundedMessageFramer.DeserializePayload<ConnectConfirmPayload>(confirmEnvelope);
                        if (!string.Equals(confirmPayload.SessionId, prepared.SessionId, StringComparison.Ordinal))
                        {
                            waiter.SetCompleted(false);
                            return null;
                        }
                    }
                    catch
                    {
                        // Failed to deliver ConnectResponse or receive encrypted ConnectConfirm -> NEVER persist trust!
                        waiter.SetCompleted(false);
                        return null;
                    }

                    // Client liveness confirmed on the encrypted stream -> atomically commit trust to SQLite and register connection.
                    var committed = SessionManager.CommitPreparedApproval(prepared);
                    if (!committed.Succeeded || string.IsNullOrEmpty(committed.SessionId))
                    {
                        await SendErrorBestEffortAsync(
                            sslStream,
                            committed.ErrorCategory,
                            committed.SafeMessage).ConfigureAwait(false);
                        waiter.SetCompleted(false);
                        return null;
                    }

                    var approvedGen = SessionManager.GetSession(committed.SessionId)?.ConnectionGeneration ?? 0;
                    var activeConn = new ActiveSessionConnection(
                        committed.SessionId,
                        clientKeyId,
                        approvedGen,
                        remoteAddress,
                        tcpClient,
                        sslStream,
                        _timeProvider,
                        Options.DetailsAssemblyTimeout);
                    if (!await RegisterVerifyAndSendConnectReadyAsync(
                        activeConn,
                        committed.SessionId,
                        clientKeyId,
                        serverCt).ConfigureAwait(false))
                    {
                        activeConn.Dispose();
                        NotifySessionsChanged();
                        waiter.SetCompleted(false);
                        return null;
                    }

                    waiter.SetCompleted(true);
                    return new ApprovedConnectionOutcome(committed.SessionId, activeConn);
                }

                if (decision == PendingDecision.Rejected)
                {
                    SessionManager.RejectPending(pending.RequestId);
                    await SendConnectRejectionBestEffortAsync(
                        sslStream,
                        SafeErrorCategory.ApprovalRejected,
                        "Connection request was rejected by the server operator.").ConfigureAwait(false);
                    waiter.SetCompleted(false);
                    return null;
                }

                if (decision == PendingDecision.TimedOut)
                {
                    SessionManager.CancelPending(pending.RequestId, timedOut: true);
                    await SendConnectRejectionBestEffortAsync(
                        sslStream,
                        SafeErrorCategory.ApprovalTimedOut,
                        "Connection approval timed out.").ConfigureAwait(false);
                    waiter.SetCompleted(false);
                    return null;
                }

                SessionManager.CancelPending(pending.RequestId, timedOut: false);
                await SendConnectRejectionBestEffortAsync(
                    sslStream,
                    SafeErrorCategory.ApprovalCancelled,
                    "Connection request was cancelled.").ConfigureAwait(false);
                waiter.SetCompleted(false);
                return null;
            }

            if (winner == clientMonitorTask)
            {
                SessionManager.CancelPending(pending.RequestId, timedOut: false);
                waiter.SetCompleted(false);
                return null;
            }

            // Timeout or server stop
            var timedOut = !serverCt.IsCancellationRequested;
            SessionManager.CancelPending(pending.RequestId, timedOut: timedOut);
            if (timedOut)
            {
                await SendConnectRejectionBestEffortAsync(
                    sslStream,
                    SafeErrorCategory.ApprovalTimedOut,
                    "Connection approval timed out.").ConfigureAwait(false);
            }

            waiter.SetCompleted(false);
            return null;
        }
        finally
        {
            _pendingWaiters.TryRemove(KeyValuePair.Create(pending.RequestId, waiter));
            // Unconditional idempotent cleanup so no residual pending request can ever linger on any exit path.
            SessionManager.CancelPending(pending.RequestId, timedOut: false);
            waiter.SetCompleted(false);
            NotifyPendingApprovalsChanged();
        }
    }

    /// <summary>
    /// Returns true if the client disconnected, cancelled, or sent an unexpected frame before server cancellation;
    /// returns false ONLY when monitoring stopped cleanly due to waitCts cancellation.
    /// </summary>
    private async Task<bool> MonitorClientCancelDuringApprovalAsync(SslStream sslStream, CancellationToken waitCt)
    {
        try
        {
            _ = await BoundedMessageFramer.ReadEnvelopeAsync(
                sslStream,
                firstByteTimeout: Timeout.InfiniteTimeSpan,
                frameTimeout: Options.IoTimeout,
                cancellationToken: waitCt).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (waitCt.IsCancellationRequested)
        {
            return false;
        }
        catch
        {
            return true;
        }
    }

    private async Task SendConnectRejectionBestEffortAsync(
        SslStream sslStream,
        SafeErrorCategory errorCategory,
        string safeMessage)
    {
        try
        {
            var resp = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ConnectResponse,
                new ConnectResponsePayload(
                    Approved: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: errorCategory,
                    SafeMessage: safeMessage));
            await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, resp, TimeSpan.FromSeconds(2), CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private bool ValidateClientCertificate(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors)
    {
        if (certificate is null)
        {
            return false;
        }

        try
        {
            using var cert2 = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
            return PeerCertificateValidator.ValidateCertificate(
                cert2,
                SelfSignedIdentityFactory.ClientAuthOid,
                _timeProvider.GetUtcNow());
        }
        catch
        {
            return false;
        }
    }

    private async Task SendErrorBestEffortAsync(SslStream stream, SafeErrorCategory category, string safeMessage)
    {
        try
        {
            var err = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.ErrorNotice,
                new ErrorNoticePayload(category, safeMessage));
            await BoundedMessageFramer.WriteEnvelopeAsync(stream, err, TimeSpan.FromSeconds(2), CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private void NotifySessionsChanged() => SessionsChanged?.Invoke();
    private void NotifyPendingApprovalsChanged() => PendingApprovalsChanged?.Invoke();

    private enum PendingDecision
    {
        Approved = 1,
        Rejected = 2,
        Cancelled = 3,
        TimedOut = 4,
    }

    private sealed record ApprovedConnectionOutcome(string SessionId, ActiveSessionConnection Connection);

    private sealed class PendingApprovalWaiter
    {
        private readonly TaskCompletionSource<PendingDecision> _decisionTcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _completionTcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public PendingApprovalWaiter(string requestId, string clientKeyId)
        {
            RequestId = requestId;
            ClientKeyId = clientKeyId;
        }

        public string RequestId { get; }
        public string ClientKeyId { get; }
        public Task<PendingDecision> DecisionTask => _decisionTcs.Task;
        public Task<bool> CompletionTask => _completionTcs.Task;

        public void SetDecision(PendingDecision decision) => _decisionTcs.TrySetResult(decision);
        public void SetCompleted(bool succeeded) => _completionTcs.TrySetResult(succeeded);
    }

    private static DiagnosticDetails? SanitizeReceivedDetails(DiagnosticDetails raw)
    {
        var projected = DetailPolicy.Project(raw, raw.Scopes);
        if (projected is null)
        {
            return null;
        }

        string[]? safeAliases = null;
        if (projected.Scopes.HasFlag(DiagnosticScopes.Connectivity))
        {
            var normalizedAliases = DetailsChunkCodec.NormalizeApprovedAliases(projected.ProbeAliases);
            safeAliases = normalizedAliases.Length > 0 ? normalizedAliases : null;
        }

        return projected with
        {
            ProbeAliases = safeAliases,
        };
    }

    private static ProbeResult[] SanitizeProbeResults(
        ProbeResult[] rawResults,
        string[] allowedTargets,
        string[] allowedMethods)
    {
        var targetSet = new HashSet<string>(allowedTargets, StringComparer.OrdinalIgnoreCase);
        var methodSet = new HashSet<string>(allowedMethods, StringComparer.OrdinalIgnoreCase);
        var maxCount = Math.Min(9, allowedTargets.Length * allowedMethods.Length);
        var results = new List<ProbeResult>(maxCount);

        foreach (var item in rawResults)
        {
            if (item is null || results.Count >= maxCount)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(item.Target) || !targetSet.Contains(item.Target.Trim()))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(item.Method) || !methodSet.Contains(item.Method.Trim()))
            {
                continue;
            }

            var canonicalTarget = allowedTargets.First(t => string.Equals(t, item.Target.Trim(), StringComparison.OrdinalIgnoreCase));
            var canonicalMethod = item.Method.Trim().ToUpperInvariant();
            var safeLatency = item.LatencyMs is >= 0 ? item.LatencyMs : null;
            var safeError = item.Success ? null : TransportAuditHelper.SanitizeErrorCode(item.ErrorCode);

            results.Add(new ProbeResult(
                canonicalTarget,
                canonicalMethod,
                item.Success,
                safeLatency,
                safeError,
                item.CheckedAtUtc));
        }

        return results.ToArray();
    }

    private sealed class ActiveSessionConnection : IDisposable
    {
        private readonly TcpClient _tcpClient;
        private readonly SslStream _sslStream;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly CancellationTokenSource _connCts = new();
        private readonly ConcurrentDictionary<long, TaskCompletionSource<bool>> _refreshWaiters = new();
        private readonly ConcurrentDictionary<long, RefreshRequestMetadata> _refreshMetadata = new();
        private readonly ConcurrentDictionary<string, TaskCompletionSource<EndpointCheckResponsePayload?>> _probeWaiters = new(StringComparer.Ordinal);
        private readonly TimeProvider _timeProvider;
        private int _closed;
        private volatile bool _readyForRefresh;

        public ActiveSessionConnection(
            string sessionId,
            string clientKeyId,
            long connectionGeneration,
            string remoteAddress,
            TcpClient tcpClient,
            SslStream sslStream,
            TimeProvider timeProvider,
            TimeSpan detailsAssemblyTimeout)
        {
            SessionId = sessionId;
            ClientKeyId = clientKeyId;
            ConnectionGeneration = connectionGeneration;
            AuditSessionId = TransportAuditHelper.NewAuditSessionId();
            AuditDeviceId = TransportAuditHelper.NewAuditDeviceId();
            RemotePeerIpv4 = TransportAuditHelper.TryNormalizeIpv4(remoteAddress);
            _tcpClient = tcpClient;
            _sslStream = sslStream;
            _timeProvider = timeProvider;
            DetailsAssembler = new DetailsChunkAssembler(sessionId, timeProvider, detailsAssemblyTimeout);
        }

        public string SessionId { get; }
        public string ClientKeyId { get; }
        public long ConnectionGeneration { get; }
        public string AuditSessionId { get; }
        public string AuditDeviceId { get; }
        public string? RemotePeerIpv4 { get; }
        public DetailsChunkAssembler DetailsAssembler { get; }
        public bool IsClosed => Volatile.Read(ref _closed) != 0;
        public bool IsReadyForRefresh => _readyForRefresh && !IsClosed;
        public CancellationToken CancellationToken => _connCts.Token;

        public void MarkReadyForRefresh() => _readyForRefresh = true;

        public TaskCompletionSource<bool> RegisterRefreshWaiter(long sequence, string? requestId = null, string? initiator = null)
        {
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _refreshWaiters[sequence] = tcs;
            if (!string.IsNullOrWhiteSpace(requestId))
            {
                _refreshMetadata[sequence] = new RefreshRequestMetadata(
                    requestId,
                    initiator ?? "manual_refresh",
                    ConnectionGeneration,
                    _timeProvider.GetUtcNow());
            }

            return tcs;
        }

        public RefreshRequestMetadata? TryTakeRefreshMetadata(long sequence)
        {
            return _refreshMetadata.TryRemove(sequence, out var meta)
                && meta.ConnectionGeneration == ConnectionGeneration
                ? meta
                : null;
        }

        public bool TryTakeMatchedRefreshWaiter(
            long sequence,
            string? payloadRequestId,
            out RefreshRequestMetadata? matchedMeta,
            out TaskCompletionSource<bool>? waiter)
        {
            matchedMeta = null;
            waiter = null;

            if (string.IsNullOrWhiteSpace(payloadRequestId))
            {
                return false;
            }

            var trimmedRequestId = payloadRequestId.Trim();
            if (!_refreshMetadata.TryGetValue(sequence, out var meta)
                || meta.ConnectionGeneration != ConnectionGeneration
                || !string.Equals(meta.RequestId, trimmedRequestId, StringComparison.Ordinal))
            {
                return false;
            }

            if (!_refreshWaiters.TryRemove(sequence, out var foundWaiter))
            {
                return false;
            }

            _refreshMetadata.TryRemove(KeyValuePair.Create(sequence, meta));
            matchedMeta = meta;
            waiter = foundWaiter;
            return true;
        }

        public void CompleteRefreshWaiter(long sequence, bool accepted)
        {
            _refreshMetadata.TryRemove(sequence, out _);
            if (_refreshWaiters.TryRemove(sequence, out var tcs))
            {
                tcs.TrySetResult(accepted);
            }
        }

        public void CancelRefreshWaiter(long sequence)
        {
            _refreshMetadata.TryRemove(sequence, out _);
            if (_refreshWaiters.TryRemove(sequence, out var tcs))
            {
                tcs.TrySetResult(false);
            }
        }

        public TaskCompletionSource<EndpointCheckResponsePayload?> RegisterProbeWaiter(string requestId)
        {
            var tcs = new TaskCompletionSource<EndpointCheckResponsePayload?>(TaskCreationOptions.RunContinuationsAsynchronously);
            _probeWaiters[requestId] = tcs;
            return tcs;
        }

        public bool TryTakeProbeWaiter(
            string? payloadRequestId,
            out string matchedRequestId,
            out TaskCompletionSource<EndpointCheckResponsePayload?>? waiter)
        {
            matchedRequestId = string.Empty;
            waiter = null;

            if (string.IsNullOrWhiteSpace(payloadRequestId))
            {
                return false;
            }

            var trimmedRequestId = payloadRequestId.Trim();
            if (!_probeWaiters.TryRemove(trimmedRequestId, out var foundWaiter))
            {
                return false;
            }

            matchedRequestId = trimmedRequestId;
            waiter = foundWaiter;
            return true;
        }

        public void CancelProbeWaiter(string requestId)
        {
            if (!string.IsNullOrWhiteSpace(requestId) && _probeWaiters.TryRemove(requestId, out var tcs))
            {
                tcs.TrySetResult(null);
            }
        }

        public void FailAllPendingWaiters()
        {
            _refreshMetadata.Clear();
            foreach (var key in _refreshWaiters.Keys.ToArray())
            {
                if (_refreshWaiters.TryRemove(key, out var tcs))
                {
                    tcs.TrySetResult(false);
                }
            }

            foreach (var key in _probeWaiters.Keys.ToArray())
            {
                if (_probeWaiters.TryRemove(key, out var tcs))
                {
                    tcs.TrySetResult(null);
                }
            }
        }

        public async Task WriteEnvelopeAsync(ProtocolEnvelope envelope, TimeSpan timeout, CancellationToken ct)
        {
            await _writeLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await BoundedMessageFramer.WriteEnvelopeAsync(_sslStream, envelope, timeout, ct).ConfigureAwait(false);
            }
            finally
            {
                _writeLock.Release();
            }
        }

        public async Task SendEndNoticeBestEffortAsync(SessionEndReason reason, CancellationToken ct = default)
        {
            try
            {
                var notice = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.EndSessionNotice,
                    new EndSessionPayload(reason));
                using var shortCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                shortCts.CancelAfter(TimeSpan.FromSeconds(1));
                await WriteEnvelopeAsync(notice, TimeSpan.FromSeconds(1), shortCts.Token).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0)
            {
                return;
            }

            DetailsAssembler.DiscardPending();
            FailAllPendingWaiters();
            try
            {
                _connCts.Cancel();
            }
            catch
            {
            }

            try
            {
                _sslStream.Dispose();
            }
            catch
            {
            }

            try
            {
                _tcpClient.Close();
            }
            catch
            {
            }
        }

        public void Dispose()
        {
            Close();
            _writeLock.Dispose();
            _connCts.Dispose();
        }
    }

    private sealed record RefreshRequestMetadata(string RequestId, string Initiator, long ConnectionGeneration, DateTimeOffset StartedAtUtc);
}

public sealed class DiagSpanTlsClient : IAsyncDisposable
{
    private static readonly TimeSpan GracefulDisconnectBudget = TimeSpan.FromSeconds(2);

    private readonly SemaphoreSlim _operationLock = new(1, 1);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly object _sessionSync = new();
    private readonly Queue<(SessionState State, string TaskKey)> _stateNotifications = new();
    private readonly ConcurrentDictionary<long, TaskCompletionSource<bool>> _ackWaiters = new();
    private readonly TimeProvider _timeProvider;

    private TcpClient? _tcpClient;
    private SslStream? _sslStream;
    private CancellationTokenSource? _sessionCts;
    private CancellationTokenSource? _collectionCts;
    private CancellationToken _activeSessionToken;
    private bool _activeTransportExited;
    private bool _isDisconnecting;
    private bool _isDispatchingStateNotifications;
    private CancellationTokenSource? _connectAttemptCts;
    private Task? _receiveLoopTask;
    private SessionState _state = SessionState.Disconnected;
    private string _currentTaskKey = "Status.Disconnected";
    private string? _sessionId;
    private string? _resumeToken;
    private DateTimeOffset? _sessionExpiresAtUtc;
    private DiagnosticScopes _grantedScopes;
    private string[] _approvedProbeAliases = Array.Empty<string>();
    private string? _auditSessionId;
    private string? _auditDeviceId;
    private string? _peerIpv4;
    private volatile bool _allowReconnect;

    public DiagSpanTlsClient(
        DiagSpanClientOptions options,
        ISystemOverviewCollector overviewCollector,
        TimeProvider? timeProvider = null)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
        OverviewCollector = overviewCollector ?? throw new ArgumentNullException(nameof(overviewCollector));
        _timeProvider = timeProvider ?? TimeProvider.System;
        ClientKeyId = SpkiFingerprint.ComputeHex(options.ClientCertificate);
        ClientFingerprintDisplay = SpkiFingerprint.FormatForDisplay(ClientKeyId);
    }

    public event Action<SessionState, string>? StateChanged;

    public DiagSpanClientOptions Options { get; }
    public ISystemOverviewCollector OverviewCollector { get; }
    public string ClientKeyId { get; }
    public string ClientFingerprintDisplay { get; }
    public SessionState State => _state;
    public string? ActiveSessionId => _sessionId;
    public string CurrentTaskKey => _currentTaskKey;
    public bool CanAttemptResume => _allowReconnect
        && !string.IsNullOrEmpty(_sessionId)
        && !string.IsNullOrEmpty(_resumeToken)
        && (_sessionExpiresAtUtc is null || _timeProvider.GetUtcNow() < _sessionExpiresAtUtc.Value);

    public async Task<SessionAuthResult> ConnectAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _connectAttemptCts = attemptCts;
        var awaitingApproval = false;

        try
        {
            await CloseActiveTransportAsync().ConfigureAwait(false);
            ClearSessionSecrets();
            UpdateState(SessionState.Authenticating, "Status.VerifyingServer");

            var (tcpClient, sslStream, tlsFailure) = await OpenVerifiedTlsStreamAsync(attemptCts.Token)
                .ConfigureAwait(false);

            if (tlsFailure is not null || tcpClient is null || sslStream is null)
            {
                UpdateState(SessionState.Disconnected, "Status.Disconnected");
                return tlsFailure ?? new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.TlsHandshakeFailed,
                    SafeMessage: "Server identity verification failed.");
            }

            try
            {
                var connectReq = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.ConnectRequest,
                    new ConnectRequestPayload(Options.ClientVersion));

                await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, connectReq, Options.IoTimeout, attemptCts.Token)
                    .ConfigureAwait(false);

                var respEnvelope = await BoundedMessageFramer.ReadEnvelopeAsync(sslStream, Options.IoTimeout, attemptCts.Token)
                    .ConfigureAwait(false);

                if (respEnvelope is not null && respEnvelope.Type == ProtocolMessageType.ConnectPending)
                {
                    _ = BoundedMessageFramer.DeserializePayload<ConnectPendingPayload>(respEnvelope);
                    awaitingApproval = true;
                    UpdateState(SessionState.AwaitingApproval, "Status.AwaitingApproval");

                    respEnvelope = await BoundedMessageFramer.ReadEnvelopeAsync(
                        sslStream,
                        firstByteTimeout: Options.ApprovalWaitTimeout,
                        frameTimeout: Options.IoTimeout,
                        cancellationToken: attemptCts.Token).ConfigureAwait(false);
                }

                if (respEnvelope is null || respEnvelope.Type != ProtocolMessageType.ConnectResponse)
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: awaitingApproval ? SafeErrorCategory.ApprovalCancelled : SafeErrorCategory.ProtocolViolation,
                        SafeMessage: SessionManager.GenericAuthFailureMessage);
                }

                var connectResp = BoundedMessageFramer.DeserializePayload<ConnectResponsePayload>(respEnvelope);
                awaitingApproval = false;
                if (!connectResp.Approved || string.IsNullOrEmpty(connectResp.SessionId) || string.IsNullOrEmpty(connectResp.ResumeToken))
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: connectResp.ErrorCategory == SafeErrorCategory.None
                            ? SafeErrorCategory.AuthenticationRejected
                            : connectResp.ErrorCategory,
                        SafeMessage: string.IsNullOrWhiteSpace(connectResp.SafeMessage)
                            ? SessionManager.GenericAuthFailureMessage
                            : connectResp.SafeMessage);
                }

                // Confirm encrypted liveness back to server and await final ConnectReady(sessionId)
                // after server commit, session registration, and verification before collecting overview.
                var confirmEnvelope = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.ConnectConfirm,
                    new ConnectConfirmPayload(connectResp.SessionId));
                await BoundedMessageFramer
                    .WriteEnvelopeAsync(sslStream, confirmEnvelope, Options.IoTimeout, attemptCts.Token)
                    .ConfigureAwait(false);

                var readyEnvelope = await BoundedMessageFramer
                    .ReadEnvelopeAsync(sslStream, Options.IoTimeout, attemptCts.Token)
                    .ConfigureAwait(false);

                if (readyEnvelope is null)
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ProtocolViolation,
                        SafeMessage: SessionManager.GenericAuthFailureMessage);
                }

                if (readyEnvelope.Type == ProtocolMessageType.ErrorNotice)
                {
                    var err = BoundedMessageFramer.DeserializePayload<ErrorNoticePayload>(readyEnvelope);
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: err.ErrorCategory == SafeErrorCategory.None
                            ? SafeErrorCategory.ProtocolViolation
                            : err.ErrorCategory,
                        SafeMessage: string.IsNullOrWhiteSpace(err.SafeMessage)
                            ? SessionManager.GenericAuthFailureMessage
                            : err.SafeMessage);
                }

                if (readyEnvelope.Type == ProtocolMessageType.EndSessionNotice)
                {
                    _ = BoundedMessageFramer.DeserializePayload<EndSessionPayload>(readyEnvelope);
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.SessionEnded,
                        SafeMessage: SessionManager.GenericAuthFailureMessage);
                }

                if (readyEnvelope.Type != ProtocolMessageType.ConnectReady)
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ProtocolViolation,
                        SafeMessage: SessionManager.GenericAuthFailureMessage);
                }

                var readyPayload = BoundedMessageFramer.DeserializePayload<ConnectReadyPayload>(readyEnvelope);
                if (!string.Equals(readyPayload.SessionId, connectResp.SessionId, StringComparison.Ordinal))
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ProtocolViolation,
                        SafeMessage: SessionManager.GenericAuthFailureMessage);
                }

                var sessionCts = new CancellationTokenSource();
                var sessionToken = sessionCts.Token;
                var collectionCts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
                var collectionToken = collectionCts.Token;
                var initialAckGate = new InitialAckGate(attemptCts.Token, sessionToken);
                var auditSessionId = TransportAuditHelper.NewAuditSessionId();
                var auditDeviceId = TransportAuditHelper.NewAuditDeviceId();
                var peerIpv4 = TransportAuditHelper.TryNormalizeIpv4((tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString());

                lock (_sessionSync)
                {
                    _tcpClient = tcpClient;
                    _sslStream = sslStream;
                    _sessionId = connectResp.SessionId;
                    _resumeToken = connectResp.ResumeToken;
                    _sessionExpiresAtUtc = connectResp.SessionExpiresAtUtc;
                    _grantedScopes = DiagnosticScopes.None;
                    _approvedProbeAliases = Array.Empty<string>();
                    _auditSessionId = auditSessionId;
                    _auditDeviceId = auditDeviceId;
                    _peerIpv4 = peerIpv4;
                    _allowReconnect = false;
                    _sessionCts = sessionCts;
                    _collectionCts = collectionCts;
                    _activeSessionToken = sessionToken;
                    _activeTransportExited = false;
                    _isDisconnecting = false;
                }

                UpdateState(SessionState.Connected, "Status.SharingOverview");

                _receiveLoopTask = Task.Run(() => ReceiveLoopAsync(sslStream, sessionToken, collectionToken, initialAckGate));

                using var initialUploadCts = CancellationTokenSource.CreateLinkedTokenSource(attemptCts.Token, collectionToken);
                var initialRequestId = RequestJournal.NewId();
                var initialAccepted = await CollectAndSendOverviewAsync(
                    0,
                    initialRequestId,
                    "initial_report",
                    initialUploadCts.Token,
                    sessionToken).ConfigureAwait(false);

                // Linearize final connect commit against CancelPendingConnect inside _sessionSync
                // by atomically claiming _connectAttemptCts; once committed, post-success EOF no
                // longer depends on attemptCts.
                bool cancelled;
                bool committed;
                string? returnedSessionId = null;
                DateTimeOffset? returnedExpiry = null;

                lock (_sessionSync)
                {
                    var claimedAttempt = ReferenceEquals(
                        Interlocked.CompareExchange(ref _connectAttemptCts, null, attemptCts),
                        attemptCts);
                    cancelled = !claimedAttempt
                        || attemptCts.IsCancellationRequested
                        || collectionToken.IsCancellationRequested
                        || _isDisconnecting;
                    committed = !cancelled && initialAccepted;
                    if (committed)
                    {
                        initialAckGate.MarkCommitted();
                        returnedSessionId = _sessionId;
                        returnedExpiry = _sessionExpiresAtUtc;
                    }
                    else
                    {
                        initialAckGate.MarkEnded();
                    }
                }

                if (cancelled)
                {
                    await CleanupFailedConnectAttemptAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ApprovalCancelled,
                        SafeMessage: "Connection cancelled.");
                }

                if (!committed)
                {
                    await CleanupFailedConnectAttemptAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ProtocolViolation,
                        SafeMessage: "Initial overview upload failed.");
                }

                // _allowReconnect is opened synchronously by ReceiveLoopAsync upon receiving the matching
                // accepted seq=0 OverviewAck (before notifying the awaiter). Never re-open it here so a
                // subsequent EndSessionNotice or disconnect cannot be resurrected.
                TransportAuditHelper.RecordLifecycle(
                    Options.Journal,
                    _timeProvider.GetUtcNow(),
                    "client_to_host",
                    auditSessionId,
                    auditDeviceId,
                    peerIpv4,
                    "session.connect",
                    "Success",
                    "mtls_client");

                return new SessionAuthResult(
                    Succeeded: true,
                    SessionId: returnedSessionId ?? connectResp.SessionId,
                    ResumeToken: null,
                    SessionExpiresAtUtc: returnedExpiry ?? connectResp.SessionExpiresAtUtc,
                    ErrorCategory: SafeErrorCategory.None,
                    SafeMessage: string.Empty);
            }
            catch (OperationCanceledException)
            {
                await CleanupFailedConnectAttemptAsync(tcpClient, sslStream).ConfigureAwait(false);
                UpdateState(SessionState.Disconnected, "Status.Disconnected");
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.ApprovalCancelled,
                    SafeMessage: "Connection cancelled.");
            }
            catch (ProtocolException ex)
            {
                await CleanupFailedConnectAttemptAsync(tcpClient, sslStream).ConfigureAwait(false);
                UpdateState(SessionState.Disconnected, "Status.Disconnected");
                var category = awaitingApproval && ex.ErrorCategory == SafeErrorCategory.Timeout
                    ? SafeErrorCategory.ApprovalTimedOut
                    : ex.ErrorCategory;
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: category,
                    SafeMessage: category == SafeErrorCategory.ApprovalTimedOut
                        ? "Connection approval timed out."
                        : ex.Message);
            }
            catch
            {
                await CleanupFailedConnectAttemptAsync(tcpClient, sslStream).ConfigureAwait(false);
                UpdateState(SessionState.Disconnected, "Status.Disconnected");
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.Unknown,
                    SafeMessage: SessionManager.GenericAuthFailureMessage);
            }
        }
        finally
        {
            Interlocked.CompareExchange(ref _connectAttemptCts, null, attemptCts);
            _operationLock.Release();
        }
    }

    public async Task<SessionAuthResult> TryResumeAsync(CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!CanAttemptResume || _sessionId is null || _resumeToken is null)
            {
                ClearSessionSecrets();
                UpdateState(SessionState.Ended, "Status.Disconnected");
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.SessionEnded,
                    SafeMessage: SessionManager.GenericResumeFailureMessage);
            }

            await CloseActiveTransportAsync().ConfigureAwait(false);
            UpdateState(SessionState.Authenticating, "Status.Reconnecting");

            var (tcpClient, sslStream, tlsFailure) = await OpenVerifiedTlsStreamAsync(cancellationToken)
                .ConfigureAwait(false);

            if (tlsFailure is not null || tcpClient is null || sslStream is null)
            {
                if (tlsFailure?.ErrorCategory == SafeErrorCategory.ServerFingerprintMismatch)
                {
                    _allowReconnect = false;
                    ClearSessionSecrets();
                    UpdateState(SessionState.Ended, "Status.Disconnected");
                    return tlsFailure;
                }

                UpdateState(SessionState.TemporarilyOffline, "Status.TemporarilyOffline");
                return tlsFailure ?? new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.TlsHandshakeFailed,
                    SafeMessage: "Server identity verification failed.");
            }

            try
            {
                var req = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.ResumeRequest,
                    new ResumeRequestPayload(_sessionId, _resumeToken));

                await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, req, Options.IoTimeout, cancellationToken)
                    .ConfigureAwait(false);

                var respEnvelope = await BoundedMessageFramer.ReadEnvelopeAsync(sslStream, Options.IoTimeout, cancellationToken)
                    .ConfigureAwait(false);

                if (respEnvelope is null || respEnvelope.Type != ProtocolMessageType.ResumeResponse)
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    ClearSessionSecrets();
                    UpdateState(SessionState.Ended, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.AuthenticationRejected,
                        SafeMessage: SessionManager.GenericResumeFailureMessage);
                }

                var resp = BoundedMessageFramer.DeserializePayload<ResumeResponsePayload>(respEnvelope);
                if (!resp.Succeeded || string.IsNullOrEmpty(resp.RotatedResumeToken))
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    ClearSessionSecrets();
                    UpdateState(SessionState.Ended, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: resp.ErrorCategory,
                        SafeMessage: string.IsNullOrWhiteSpace(resp.SafeMessage)
                            ? SessionManager.GenericResumeFailureMessage
                            : resp.SafeMessage);
                }

                var sessionCts = new CancellationTokenSource();
                var sessionToken = sessionCts.Token;
                var collectionCts = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
                var collectionToken = collectionCts.Token;
                var resumedAuditSessionId = TransportAuditHelper.NewAuditSessionId();
                var resumedPeerIpv4 = TransportAuditHelper.TryNormalizeIpv4((tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString());
                string? resumedAuditDeviceId;

                lock (_sessionSync)
                {
                    _tcpClient = tcpClient;
                    _sslStream = sslStream;
                    _resumeToken = resp.RotatedResumeToken;
                    _sessionExpiresAtUtc = resp.SessionExpiresAtUtc;
                    // Old session-scoped MCP grants are invalidated on disconnect/reconnect.
                    _grantedScopes = DiagnosticScopes.None;
                    _approvedProbeAliases = Array.Empty<string>();
                    _auditSessionId = resumedAuditSessionId;
                    _auditDeviceId ??= TransportAuditHelper.NewAuditDeviceId();
                    resumedAuditDeviceId = _auditDeviceId;
                    _peerIpv4 = resumedPeerIpv4;
                    _sessionCts = sessionCts;
                    _collectionCts = collectionCts;
                    _activeSessionToken = sessionToken;
                    _activeTransportExited = false;
                    _isDisconnecting = false;
                }

                UpdateState(SessionState.Connected, "Status.SharingOverview");
                _receiveLoopTask = Task.Run(() => ReceiveLoopAsync(sslStream, sessionToken, collectionToken, initialAckGate: null));

                TransportAuditHelper.RecordLifecycle(
                    Options.Journal,
                    _timeProvider.GetUtcNow(),
                    "client_to_host",
                    resumedAuditSessionId,
                    resumedAuditDeviceId,
                    resumedPeerIpv4,
                    "session.resume",
                    "Success",
                    "mtls_client");

                return new SessionAuthResult(
                    Succeeded: true,
                    SessionId: _sessionId,
                    ResumeToken: null,
                    SessionExpiresAtUtc: _sessionExpiresAtUtc,
                    ErrorCategory: SafeErrorCategory.None,
                    SafeMessage: string.Empty);
            }
            catch
            {
                await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                UpdateState(SessionState.TemporarilyOffline, "Status.TemporarilyOffline");
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.Unknown,
                    SafeMessage: SessionManager.GenericResumeFailureMessage);
            }
        }
        finally
        {
            _operationLock.Release();
        }
    }

    public void CancelPendingConnect()
    {
        var attempt = Interlocked.Exchange(ref _connectAttemptCts, null);
        if (attempt is not null)
        {
            try
            {
                attempt.Cancel();
            }
            catch
            {
            }
        }
    }

    public async Task DisconnectAsync(CancellationToken cancellationToken = default)
    {
        CancellationTokenSource? collectionCtsToCancel;
        SslStream? stream;
        Task? recvTask;
        bool alreadyDisconnecting;
        string? auditSessionId;
        string? auditDeviceId;
        string? peerIpv4;
        var emitEnded = false;

        lock (_sessionSync)
        {
            alreadyDisconnecting = _isDisconnecting;
            auditSessionId = _auditSessionId;
            auditDeviceId = _auditDeviceId;
            peerIpv4 = _peerIpv4;
            _allowReconnect = false;
            _isDisconnecting = true;
            ClearSessionSecrets();
            if (_state != SessionState.Ended)
            {
                EnqueueStateChangeLocked(SessionState.Ended, "Status.Disconnected");
                emitEnded = true;
            }

            collectionCtsToCancel = _collectionCts;
            stream = _sslStream;
            recvTask = _receiveLoopTask;
        }

        if (emitEnded)
        {
            DrainStateNotifications();
            if (!string.IsNullOrEmpty(auditSessionId))
            {
                TransportAuditHelper.RecordLifecycle(
                    Options.Journal,
                    _timeProvider.GetUtcNow(),
                    "client_to_host",
                    auditSessionId,
                    auditDeviceId,
                    peerIpv4,
                    "session.disconnect",
                    "Success",
                    "mtls_client");
            }
        }

        CancelPendingConnect();

        // Cancel in-flight overview collection immediately while keeping ReceiveLoopAsync alive
        // within a bounded budget so unread ACK frames are drained and the peer can process
        // EndSessionNotice and close cleanly (preventing Windows TCP RST on unread receive data).
        if (collectionCtsToCancel is not null)
        {
            try
            {
                await collectionCtsToCancel.CancelAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        if (stream is not null)
        {
            using var gracefulCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            gracefulCts.CancelAfter(GracefulDisconnectBudget);

            var shouldWaitPeerClose = alreadyDisconnecting;
            if (!alreadyDisconnecting)
            {
                try
                {
                    var endNotice = BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.EndSessionNotice,
                        new EndSessionPayload(SessionEndReason.ClientDisconnected));

                    await WriteEnvelopeLockedAsync(stream, endNotice, GracefulDisconnectBudget, gracefulCts.Token)
                        .ConfigureAwait(false);
                    await ShutdownTlsStreamLockedBestEffortAsync(stream, gracefulCts.Token)
                        .ConfigureAwait(false);
                    shouldWaitPeerClose = true;
                }
                catch
                {
                }
            }

            if (shouldWaitPeerClose && recvTask is not null)
            {
                try
                {
                    await recvTask.WaitAsync(gracefulCts.Token).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }

        await CloseActiveTransportAsync().ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        await DisconnectAsync().ConfigureAwait(false);
        _operationLock.Dispose();
        _writeLock.Dispose();
    }

    private async Task<(TcpClient? tcp, SslStream? ssl, SessionAuthResult? failure)> OpenVerifiedTlsStreamAsync(
        CancellationToken cancellationToken)
    {
        if (!Options.ClientCertificate.HasPrivateKey)
        {
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.InvalidClientCertificate, "Client identity certificate is missing a private key."));
        }

        // Phase 1: TCP connect with short ConnectTimeout (independent of manual first-time fingerprint confirmation!).
        var tcpClient = new TcpClient();
        using (var tcpConnectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            tcpConnectCts.CancelAfter(Options.ConnectTimeout);
            try
            {
                await tcpClient.ConnectAsync(Options.TargetHost, Options.Port, tcpConnectCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                tcpClient.Dispose();
                return (null, null, new SessionAuthResult(
                    false, null, null, null, SafeErrorCategory.Timeout, "Connection timed out."));
            }
            catch (OperationCanceledException)
            {
                tcpClient.Dispose();
                return (null, null, new SessionAuthResult(
                    false, null, null, null, SafeErrorCategory.ApprovalCancelled, "Connection cancelled."));
            }
            catch
            {
                tcpClient.Dispose();
                return (null, null, new SessionAuthResult(
                    false, null, null, null, SafeErrorCategory.Unavailable, "Unable to connect to server."));
            }
        }

        // Phase 2: mTLS handshake with strict pin verification; first-time human verification uses FirstTimeConfirmationTimeout.
        bool isAlreadyPinned;
        try
        {
            isAlreadyPinned = Options.PinStore.GetPinnedFingerprint(Options.TargetHost, Options.Port) is not null;
        }
        catch
        {
            tcpClient.Dispose();
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.CertificateValidationFailed, "Server fingerprint pin store could not be read."));
        }

        var handshakeTimeout = isAlreadyPinned ? Options.ConnectTimeout : Options.FirstTimeConfirmationTimeout;
        var pinFailureCategory = SafeErrorCategory.CertificateValidationFailed;
        var pinFailureMessage = "Server certificate validation failed.";

        using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeCts.CancelAfter(handshakeTimeout);

        bool ValidateServerCert(
            object sender,
            X509Certificate? certificate,
            X509Chain? chain,
            SslPolicyErrors sslPolicyErrors)
        {
            if (certificate is null || handshakeCts.IsCancellationRequested)
            {
                pinFailureCategory = cancellationToken.IsCancellationRequested
                    ? SafeErrorCategory.ApprovalCancelled
                    : SafeErrorCategory.CertificateValidationFailed;
                return false;
            }

            try
            {
                using var cert2 = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
                if (!PeerCertificateValidator.ValidateCertificate(
                    cert2,
                    SelfSignedIdentityFactory.ServerAuthOid,
                    _timeProvider.GetUtcNow()))
                {
                    pinFailureCategory = SafeErrorCategory.CertificateValidationFailed;
                    pinFailureMessage = "Server certificate failed validity or usage checks.";
                    return false;
                }

                var serverFp = SpkiFingerprint.ComputeHex(cert2);
                var pinned = Options.PinStore.GetPinnedFingerprint(Options.TargetHost, Options.Port);
                if (pinned is not null)
                {
                    if (string.Equals(pinned, serverFp, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }

                    pinFailureCategory = SafeErrorCategory.ServerFingerprintMismatch;
                    pinFailureMessage = "Server identity fingerprint changed. Connection blocked.";
                    return false;
                }

                // First connection to this host:port -> require explicit manual confirmation (default: reject).
                var challenge = new ServerFingerprintChallenge(
                    Options.TargetHost,
                    Options.Port,
                    EndpointPinKey.Normalize(Options.TargetHost, Options.Port),
                    serverFp,
                    SpkiFingerprint.FormatForDisplay(serverFp));

                var confirmed = Options.ConfirmServerFingerprint?.Invoke(challenge) ?? false;

                // Strictly guard against writing a pin if user rejected OR cancelled/timed out while confirming!
                if (!confirmed || handshakeCts.IsCancellationRequested || cancellationToken.IsCancellationRequested)
                {
                    pinFailureCategory = cancellationToken.IsCancellationRequested
                        ? SafeErrorCategory.ApprovalCancelled
                        : handshakeCts.IsCancellationRequested
                            ? SafeErrorCategory.Timeout
                            : SafeErrorCategory.CertificateValidationFailed;
                    pinFailureMessage = cancellationToken.IsCancellationRequested
                        ? "Connection cancelled."
                        : "Server fingerprint was not confirmed.";
                    return false;
                }

                Options.PinStore.SavePin(Options.TargetHost, Options.Port, serverFp);
                return true;
            }
            catch (ServerFingerprintPinConflictException)
            {
                pinFailureCategory = SafeErrorCategory.ServerFingerprintMismatch;
                pinFailureMessage = "Server identity fingerprint changed. Connection blocked.";
                return false;
            }
            catch
            {
                pinFailureCategory = SafeErrorCategory.CertificateValidationFailed;
                pinFailureMessage = "Server certificate validation failed.";
                return false;
            }
        }

        var sslStream = new SslStream(
            tcpClient.GetStream(),
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: ValidateServerCert);

        try
        {
            var clientCerts = new X509CertificateCollection { Options.ClientCertificate };
            await sslStream.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = Options.TargetHost,
                    ClientCertificates = clientCerts,
                    AllowTlsResume = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                },
                handshakeCts.Token).ConfigureAwait(false);

            return (tcpClient, sslStream, null);
        }
        catch (AuthenticationException)
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false, null, null, null, pinFailureCategory, pinFailureMessage));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.Timeout, "TLS handshake timed out."));
        }
        catch (OperationCanceledException)
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.ApprovalCancelled, "Connection cancelled."));
        }
        catch
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.TlsHandshakeFailed, "Mutual TLS handshake failed."));
        }
    }

    private async Task ReceiveLoopAsync(
        SslStream sslStream,
        CancellationToken sessionCt,
        CancellationToken collectionCt,
        InitialAckGate? initialAckGate)
    {
        var serverEndedSession = false;

        try
        {
            while (!sessionCt.IsCancellationRequested)
            {
                var envelope = await BoundedMessageFramer.ReadEnvelopeAsync(
                    sslStream,
                    firstByteTimeout: Timeout.InfiniteTimeSpan,
                    frameTimeout: Options.IoTimeout,
                    cancellationToken: sessionCt).ConfigureAwait(false);

                if (envelope is null)
                {
                    break;
                }

                if (envelope.Type == ProtocolMessageType.OverviewAck)
                {
                    var ack = BoundedMessageFramer.DeserializePayload<OverviewAckPayload>(envelope);
                    if (_ackWaiters.TryRemove(ack.RefreshSequence, out var tcs))
                    {
                        if (ack.RefreshSequence == 0 && ack.Accepted && initialAckGate is not null)
                        {
                            lock (_sessionSync)
                            {
                                if (!serverEndedSession
                                    && !_isDisconnecting
                                    && _activeSessionToken == sessionCt
                                    && initialAckGate.TryOpenReconnect())
                                {
                                    _allowReconnect = true;
                                }
                            }
                        }

                        tcs.TrySetResult(ack.Accepted);
                    }
                }
                else if (envelope.Type == ProtocolMessageType.RefreshOverviewRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<RefreshOverviewRequestPayload>(envelope);
                    bool canStartRefresh;
                    lock (_sessionSync)
                    {
                        canStartRefresh = !_isDisconnecting
                            && !_activeTransportExited
                            && _state == SessionState.Connected
                            && _activeSessionToken == sessionCt
                            && !collectionCt.IsCancellationRequested;
                    }

                    if (!canStartRefresh)
                    {
                        continue;
                    }

                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await CollectAndSendOverviewAsync(
                                req.RefreshSequence,
                                req.RequestId,
                                "manual_refresh",
                                collectionCt,
                                sessionCt).ConfigureAwait(false);
                        }
                        catch
                        {
                        }
                    });
                }
                else if (envelope.Type == ProtocolMessageType.McpRefreshRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<McpRefreshRequestPayload>(envelope);
                    var resolvedReqId = TransportAuditHelper.NormalizeRequestId(req.RequestId);
                    bool canStartRefresh;
                    bool hasRefreshScope;
                    string? auditSessionId;
                    string? auditDeviceId;
                    string? peerIpv4;

                    lock (_sessionSync)
                    {
                        canStartRefresh = !_isDisconnecting
                            && !_activeTransportExited
                            && _state == SessionState.Connected
                            && _activeSessionToken == sessionCt
                            && !collectionCt.IsCancellationRequested;
                        hasRefreshScope = _grantedScopes.HasFlag(DiagnosticScopes.Refresh);
                        auditSessionId = _auditSessionId;
                        auditDeviceId = _auditDeviceId;
                        peerIpv4 = _peerIpv4;
                    }

                    if (!canStartRefresh)
                    {
                        continue;
                    }

                    // Client independently enforces Refresh authorization for MCP-dedicated refresh requests.
                    if (!hasRefreshScope)
                    {
                        TransportAuditHelper.TryRecord(
                            Options.Journal,
                            new RequestTrace
                            {
                                RequestId = resolvedReqId,
                                TimestampUtc = _timeProvider.GetUtcNow(),
                                Direction = "client_to_host",
                                SessionId = auditSessionId,
                                DeviceId = auditDeviceId,
                                PeerIpv4 = peerIpv4,
                                Method = "refresh_snapshot",
                                Fields = ["overview"],
                                Result = "Denied",
                                ErrorCode = "REFRESH_NOT_AUTHORIZED",
                                Initiator = "mcp",
                                AuthIdentity = "mtls_client",
                            });

                        try
                        {
                            var deny = BoundedMessageFramer.CreateEnvelope(
                                ProtocolMessageType.McpRefreshResponse,
                                new McpRefreshResponsePayload(
                                    req.RefreshSequence,
                                    resolvedReqId,
                                    Accepted: false,
                                    ErrorCode: "REFRESH_NOT_AUTHORIZED"));
                            await WriteEnvelopeLockedAsync(sslStream, deny, Options.IoTimeout, sessionCt)
                                .ConfigureAwait(false);
                        }
                        catch
                        {
                        }

                        continue;
                    }

                    _ = Task.Run(async () =>
                    {
                        var sentSnapshot = false;
                        try
                        {
                            sentSnapshot = await CollectAndSendOverviewAsync(
                                req.RefreshSequence,
                                resolvedReqId,
                                "mcp",
                                collectionCt,
                                sessionCt).ConfigureAwait(false);
                        }
                        catch
                        {
                        }

                        if (!sentSnapshot && !sessionCt.IsCancellationRequested)
                        {
                            try
                            {
                                var fail = BoundedMessageFramer.CreateEnvelope(
                                    ProtocolMessageType.McpRefreshResponse,
                                    new McpRefreshResponsePayload(
                                        req.RefreshSequence,
                                        resolvedReqId,
                                        Accepted: false,
                                        ErrorCode: "REFRESH_FAILED"));
                                await WriteEnvelopeLockedAsync(sslStream, fail, Options.IoTimeout, sessionCt)
                                    .ConfigureAwait(false);
                            }
                            catch
                            {
                            }
                        }
                    });
                }
                else if (envelope.Type == ProtocolMessageType.EndpointCheckRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<EndpointCheckRequestPayload>(envelope);
                    var resolvedReqId = TransportAuditHelper.NormalizeRequestId(req.RequestId);
                    bool canStartProbe;
                    DiagnosticScopes grantedScopes;
                    string[] approvedAliases;
                    string? auditSessionId;
                    string? auditDeviceId;
                    string? peerIpv4;

                    lock (_sessionSync)
                    {
                        canStartProbe = !_isDisconnecting
                            && !_activeTransportExited
                            && _state == SessionState.Connected
                            && _activeSessionToken == sessionCt
                            && !collectionCt.IsCancellationRequested;
                        grantedScopes = _grantedScopes;
                        approvedAliases = _approvedProbeAliases;
                        auditSessionId = _auditSessionId;
                        auditDeviceId = _auditDeviceId;
                        peerIpv4 = _peerIpv4;
                    }

                    if (!canStartProbe)
                    {
                        continue;
                    }

                    if (!grantedScopes.HasFlag(DiagnosticScopes.Connectivity)
                        || OverviewCollector is not IEndpointChecks endpointChecks
                        || !DetailsChunkCodec.TryValidateProbeRequest(
                            req.Targets,
                            req.Methods,
                            approvedAliases,
                            out var validTargets,
                            out var validMethods,
                            out var errCode))
                    {
                        var denyCode = !grantedScopes.HasFlag(DiagnosticScopes.Connectivity) || OverviewCollector is not IEndpointChecks
                            ? "PROBE_NOT_AUTHORIZED"
                            : "PROBE_NOT_AUTHORIZED";

                        TransportAuditHelper.TryRecord(
                            Options.Journal,
                            new RequestTrace
                            {
                                RequestId = resolvedReqId,
                                TimestampUtc = _timeProvider.GetUtcNow(),
                                Direction = "client_to_host",
                                SessionId = auditSessionId,
                                DeviceId = auditDeviceId,
                                PeerIpv4 = peerIpv4,
                                Method = "run_connectivity_test",
                                Fields = ["connectivityResults"],
                                Result = "Denied",
                                ErrorCode = denyCode,
                                Initiator = "mcp",
                                AuthIdentity = "mtls_client",
                            });

                        try
                        {
                            var deny = BoundedMessageFramer.CreateEnvelope(
                                ProtocolMessageType.EndpointCheckResponse,
                                new EndpointCheckResponsePayload(resolvedReqId, Accepted: false, Results: null, ErrorCode: denyCode));
                            await WriteEnvelopeLockedAsync(sslStream, deny, Options.IoTimeout, sessionCt)
                                .ConfigureAwait(false);
                        }
                        catch
                        {
                        }

                        continue;
                    }

                    _ = Task.Run(async () =>
                    {
                        var started = Stopwatch.StartNew();
                        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(collectionCt);
                        probeCts.CancelAfter(Options.ProbeTimeout);

                        var safeParams = new Dictionary<string, string>(StringComparer.Ordinal)
                        {
                            ["targets"] = string.Join(",", validTargets),
                            ["methods"] = string.Join(",", validMethods),
                        };

                        try
                        {
                            var rawResults = await endpointChecks
                                .CheckAsync(validTargets, validMethods, probeCts.Token)
                                .ConfigureAwait(false);
                            started.Stop();

                            var boundedResults = BoundClientProbeResults(rawResults, validTargets, validMethods);
                            var resp = BoundedMessageFramer.CreateEnvelope(
                                ProtocolMessageType.EndpointCheckResponse,
                                new EndpointCheckResponsePayload(resolvedReqId, Accepted: true, Results: boundedResults, ErrorCode: null));
                            await WriteEnvelopeLockedAsync(sslStream, resp, Options.IoTimeout, sessionCt)
                                .ConfigureAwait(false);

                            TransportAuditHelper.TryRecord(
                                Options.Journal,
                                new RequestTrace
                                {
                                    RequestId = resolvedReqId,
                                    TimestampUtc = _timeProvider.GetUtcNow(),
                                    Direction = "client_to_host",
                                    SessionId = auditSessionId,
                                    DeviceId = auditDeviceId,
                                    PeerIpv4 = peerIpv4,
                                    Method = "run_connectivity_test",
                                    Fields = ["connectivityResults"],
                                    Parameters = safeParams,
                                    ReturnedFieldCount = boundedResults.Length,
                                    DurationMs = started.ElapsedMilliseconds,
                                    Result = "Success",
                                    Initiator = "mcp",
                                    AuthIdentity = "mtls_client",
                                });
                        }
                        catch (OperationCanceledException) when (probeCts.IsCancellationRequested && !collectionCt.IsCancellationRequested)
                        {
                            started.Stop();
                            TransportAuditHelper.TryRecord(
                                Options.Journal,
                                new RequestTrace
                                {
                                    RequestId = resolvedReqId,
                                    TimestampUtc = _timeProvider.GetUtcNow(),
                                    Direction = "client_to_host",
                                    SessionId = auditSessionId,
                                    DeviceId = auditDeviceId,
                                    PeerIpv4 = peerIpv4,
                                    Method = "run_connectivity_test",
                                    Fields = ["connectivityResults"],
                                    Parameters = safeParams,
                                    DurationMs = started.ElapsedMilliseconds,
                                    Result = "Timeout",
                                    ErrorCode = "TIMEOUT",
                                    Initiator = "mcp",
                                    AuthIdentity = "mtls_client",
                                });

                            try
                            {
                                var timeoutResp = BoundedMessageFramer.CreateEnvelope(
                                    ProtocolMessageType.EndpointCheckResponse,
                                    new EndpointCheckResponsePayload(resolvedReqId, Accepted: false, Results: null, ErrorCode: "TIMEOUT"));
                                await WriteEnvelopeLockedAsync(sslStream, timeoutResp, Options.IoTimeout, sessionCt)
                                    .ConfigureAwait(false);
                            }
                            catch
                            {
                            }
                        }
                        catch
                        {
                            started.Stop();
                            TransportAuditHelper.TryRecord(
                                Options.Journal,
                                new RequestTrace
                                {
                                    RequestId = resolvedReqId,
                                    TimestampUtc = _timeProvider.GetUtcNow(),
                                    Direction = "client_to_host",
                                    SessionId = auditSessionId,
                                    DeviceId = auditDeviceId,
                                    PeerIpv4 = peerIpv4,
                                    Method = "run_connectivity_test",
                                    Fields = ["connectivityResults"],
                                    Parameters = safeParams,
                                    DurationMs = started.ElapsedMilliseconds,
                                    Result = "Failed",
                                    ErrorCode = "PROBE_FAILED",
                                    Initiator = "mcp",
                                    AuthIdentity = "mtls_client",
                                });

                            try
                            {
                                var failResp = BoundedMessageFramer.CreateEnvelope(
                                    ProtocolMessageType.EndpointCheckResponse,
                                    new EndpointCheckResponsePayload(resolvedReqId, Accepted: false, Results: null, ErrorCode: "PROBE_FAILED"));
                                await WriteEnvelopeLockedAsync(sslStream, failResp, Options.IoTimeout, sessionCt)
                                    .ConfigureAwait(false);
                            }
                            catch
                            {
                            }
                        }
                    });
                }
                else if (envelope.Type == ProtocolMessageType.EndSessionNotice)
                {
                    serverEndedSession = true;
                    var emitEnded = false;
                    string? auditSessionId;
                    string? auditDeviceId;
                    string? peerIpv4;
                    lock (_sessionSync)
                    {
                        auditSessionId = _auditSessionId;
                        auditDeviceId = _auditDeviceId;
                        peerIpv4 = _peerIpv4;
                        initialAckGate?.MarkEnded();
                        if (_activeSessionToken == sessionCt)
                        {
                            _activeTransportExited = true;
                        }

                        _allowReconnect = false;
                        ClearSessionSecrets();
                        if (_state != SessionState.Ended)
                        {
                            EnqueueStateChangeLocked(SessionState.Ended, "Status.Disconnected");
                            emitEnded = true;
                        }
                    }

                    if (emitEnded)
                    {
                        DrainStateNotifications();
                    }

                    if (!string.IsNullOrEmpty(auditSessionId))
                    {
                        TransportAuditHelper.RecordLifecycle(
                            Options.Journal,
                            _timeProvider.GetUtcNow(),
                            "host_to_client",
                            auditSessionId,
                            auditDeviceId,
                            peerIpv4,
                            "session.end",
                            "Success",
                            "mtls_server");
                    }

                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
        }
        finally
        {
            FailAllAckWaiters();
            var emitTemporarilyOffline = false;
            lock (_sessionSync)
            {
                if (_activeSessionToken == sessionCt)
                {
                    _activeTransportExited = true;
                    if (!serverEndedSession
                        && !_isDisconnecting
                        && !sessionCt.IsCancellationRequested
                        && (initialAckGate is null || initialAckGate.AllowsOfflineTransition)
                        && CanAttemptResume)
                    {
                        EnqueueStateChangeLocked(SessionState.TemporarilyOffline, "Status.TemporarilyOffline");
                        emitTemporarilyOffline = true;
                    }
                }
            }

            if (emitTemporarilyOffline)
            {
                DrainStateNotifications();
            }
        }
    }

    private async Task<bool> CollectAndSendOverviewAsync(
        long refreshSequence,
        string? requestId,
        string initiator,
        CancellationToken operationCt,
        CancellationToken? expectedSessionToken = null)
    {
        operationCt.ThrowIfCancellationRequested();

        var resolvedRequestId = TransportAuditHelper.NormalizeRequestId(requestId);
        var started = Stopwatch.StartNew();

        SslStream? stream;
        string? activeSessionId;
        string? auditSessionId;
        string? auditDeviceId;
        string? peerIpv4;

        lock (_sessionSync)
        {
            stream = _sslStream;
            activeSessionId = _sessionId;
            auditSessionId = _auditSessionId;
            auditDeviceId = _auditDeviceId;
            peerIpv4 = _peerIpv4;
            if (stream is null
                || string.IsNullOrEmpty(activeSessionId)
                || _isDisconnecting
                || _activeTransportExited
                || _state != SessionState.Connected
                || (expectedSessionToken is not null && _activeSessionToken != expectedSessionToken.Value))
            {
                return false;
            }

            EnqueueStateChangeLocked(SessionState.Connected, "Status.CollectingOverview");
        }

        DrainStateNotifications();

        var overview = await OverviewCollector.CollectAsync(ClientKeyId, operationCt).ConfigureAwait(false);
        operationCt.ThrowIfCancellationRequested();

        DiagnosticDetails? boundedDetails = null;
        byte[]? detailsUtf8 = null;
        var locallyTruncated = false;

        if (overview.Details is not null)
        {
            (boundedDetails, detailsUtf8, locallyTruncated) = DetailsChunkCodec.PrepareForWire(overview.Details);
        }

        lock (_sessionSync)
        {
            if (_isDisconnecting
                || _activeTransportExited
                || _state != SessionState.Connected
                || (expectedSessionToken is not null && _activeSessionToken != expectedSessionToken.Value))
            {
                return false;
            }

            _grantedScopes = boundedDetails?.Scopes ?? DiagnosticScopes.None;
            _approvedProbeAliases = _grantedScopes.HasFlag(DiagnosticScopes.Connectivity)
                ? DetailsChunkCodec.NormalizeApprovedAliases(boundedDetails?.ProbeAliases)
                : Array.Empty<string>();
        }

        var ackTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ackWaiters[refreshSequence] = ackTcs;

        var method = refreshSequence == 0
            ? "collect.initial"
            : string.Equals(initiator, "mcp", StringComparison.Ordinal)
                ? "refresh_snapshot"
                : "refresh.overview";
        var fields = TransportAuditHelper.GetFieldsForOverview(overview, boundedDetails);

        try
        {
            if (detailsUtf8 is not null && detailsUtf8.Length > 0)
            {
                var chunkEnvelopes = DetailsChunkCodec.CreateChunkEnvelopes(activeSessionId, refreshSequence, detailsUtf8);
                var snapshotEnvelope = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.OverviewSnapshot,
                    new OverviewSnapshotPayload(refreshSequence, overview, HasDetails: true, RequestId: resolvedRequestId));

                var batch = new List<ProtocolEnvelope>(chunkEnvelopes.Count + 1);
                batch.AddRange(chunkEnvelopes);
                batch.Add(snapshotEnvelope);

                await WriteEnvelopesAtomicallyLockedAsync(stream, batch, Options.IoTimeout, operationCt).ConfigureAwait(false);
            }
            else
            {
                var envelope = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.OverviewSnapshot,
                    new OverviewSnapshotPayload(refreshSequence, overview, HasDetails: false, RequestId: resolvedRequestId));

                await WriteEnvelopeLockedAsync(stream, envelope, Options.IoTimeout, operationCt).ConfigureAwait(false);
            }

            using var ackTimeout = CancellationTokenSource.CreateLinkedTokenSource(operationCt);
            ackTimeout.CancelAfter(Options.IoTimeout);
            var accepted = await ackTcs.Task.WaitAsync(ackTimeout.Token).ConfigureAwait(false);
            started.Stop();

            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = resolvedRequestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "client_to_host",
                    SessionId = auditSessionId,
                    DeviceId = auditDeviceId,
                    PeerIpv4 = peerIpv4,
                    Method = method,
                    Fields = fields,
                    ReturnedFieldCount = fields.Length,
                    InspectedCount = TransportAuditHelper.CountInspectedEvents(overview, boundedDetails),
                    Truncated = locallyTruncated || TransportAuditHelper.IsTruncated(overview, boundedDetails),
                    Bytes = detailsUtf8?.Length,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = accepted ? "Success" : "Failed",
                    ErrorCode = accepted ? null : "SNAPSHOT_REJECTED",
                    Initiator = initiator,
                    AuthIdentity = "mtls_client",
                });

            var emitSharing = false;
            lock (_sessionSync)
            {
                if (!operationCt.IsCancellationRequested
                    && !_isDisconnecting
                    && !_activeTransportExited
                    && _state == SessionState.Connected
                    && (expectedSessionToken is null || _activeSessionToken == expectedSessionToken.Value))
                {
                    EnqueueStateChangeLocked(SessionState.Connected, "Status.SharingOverview");
                    emitSharing = true;
                }
            }

            if (emitSharing)
            {
                DrainStateNotifications();
            }

            return accepted;
        }
        catch (OperationCanceledException) when (operationCt.IsCancellationRequested)
        {
            _ackWaiters.TryRemove(refreshSequence, out _);
            throw;
        }
        catch
        {
            _ackWaiters.TryRemove(refreshSequence, out _);
            started.Stop();
            TransportAuditHelper.TryRecord(
                Options.Journal,
                new RequestTrace
                {
                    RequestId = resolvedRequestId,
                    TimestampUtc = _timeProvider.GetUtcNow(),
                    Direction = "client_to_host",
                    SessionId = auditSessionId,
                    DeviceId = auditDeviceId,
                    PeerIpv4 = peerIpv4,
                    Method = method,
                    Fields = fields,
                    DurationMs = started.ElapsedMilliseconds,
                    Result = "Failed",
                    ErrorCode = "UPLOAD_FAILED",
                    Initiator = initiator,
                    AuthIdentity = "mtls_client",
                });
            return false;
        }
    }

    private static ProbeResult[] BoundClientProbeResults(
        ProbeResult[]? rawResults,
        string[] allowedTargets,
        string[] allowedMethods)
    {
        if (rawResults is null || rawResults.Length == 0)
        {
            return Array.Empty<ProbeResult>();
        }

        var targetSet = new HashSet<string>(allowedTargets, StringComparer.OrdinalIgnoreCase);
        var methodSet = new HashSet<string>(allowedMethods, StringComparer.OrdinalIgnoreCase);
        var maxCount = Math.Min(9, allowedTargets.Length * allowedMethods.Length);
        var list = new List<ProbeResult>(maxCount);

        foreach (var item in rawResults)
        {
            if (item is null || list.Count >= maxCount)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(item.Target) || !targetSet.Contains(item.Target.Trim()))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(item.Method) || !methodSet.Contains(item.Method.Trim()))
            {
                continue;
            }

            var canonicalTarget = allowedTargets.First(t => string.Equals(t, item.Target.Trim(), StringComparison.OrdinalIgnoreCase));
            var canonicalMethod = item.Method.Trim().ToUpperInvariant();
            var safeLatency = item.LatencyMs is >= 0 ? item.LatencyMs : null;
            var safeError = item.Success ? null : TransportAuditHelper.SanitizeErrorCode(item.ErrorCode);

            list.Add(new ProbeResult(canonicalTarget, canonicalMethod, item.Success, safeLatency, safeError, item.CheckedAtUtc));
        }

        return list.ToArray();
    }

    private async Task CleanupFailedConnectAttemptAsync(TcpClient tcpClient, SslStream sslStream)
    {
        lock (_sessionSync)
        {
            _allowReconnect = false;
            ClearSessionSecrets();
        }

        await CloseActiveTransportAsync().ConfigureAwait(false);
        await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
    }

    private async Task WriteEnvelopeLockedAsync(
        SslStream stream,
        ProtocolEnvelope envelope,
        TimeSpan timeout,
        CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await BoundedMessageFramer.WriteEnvelopeAsync(stream, envelope, timeout, ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task WriteEnvelopesAtomicallyLockedAsync(
        SslStream stream,
        IReadOnlyList<ProtocolEnvelope> envelopes,
        TimeSpan timeout,
        CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            foreach (var envelope in envelopes)
            {
                await BoundedMessageFramer.WriteEnvelopeAsync(stream, envelope, timeout, ct).ConfigureAwait(false);
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task ShutdownTlsStreamLockedBestEffortAsync(SslStream stream, CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await stream.ShutdownAsync().WaitAsync(ct).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task CloseActiveTransportAsync()
    {
        var collectionCts = Interlocked.Exchange(ref _collectionCts, null);
        if (collectionCts is not null)
        {
            try
            {
                await collectionCts.CancelAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        var cts = Interlocked.Exchange(ref _sessionCts, null);
        if (cts is not null)
        {
            try
            {
                await cts.CancelAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        var ssl = Interlocked.Exchange(ref _sslStream, null);
        var tcp = Interlocked.Exchange(ref _tcpClient, null);
        var recv = Interlocked.Exchange(ref _receiveLoopTask, null);

        await DisposePairAsync(tcp, ssl).ConfigureAwait(false);
        FailAllAckWaiters();

        if (recv is not null)
        {
            try
            {
                await recv.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        collectionCts?.Dispose();
        cts?.Dispose();
    }

    private void ClearSessionSecrets()
    {
        _sessionId = null;
        _resumeToken = null;
        _sessionExpiresAtUtc = null;
        _grantedScopes = DiagnosticScopes.None;
        _approvedProbeAliases = Array.Empty<string>();
    }

    private void FailAllAckWaiters()
    {
        foreach (var key in _ackWaiters.Keys.ToArray())
        {
            if (_ackWaiters.TryRemove(key, out var tcs))
            {
                tcs.TrySetResult(false);
            }
        }
    }

    private void UpdateState(SessionState state, string taskKey)
    {
        lock (_sessionSync)
        {
            EnqueueStateChangeLocked(state, taskKey);
        }

        DrainStateNotifications();
    }

    private void EnqueueStateChangeLocked(SessionState state, string taskKey)
    {
        _state = state;
        _currentTaskKey = taskKey;
        _stateNotifications.Enqueue((state, taskKey));
    }

    private void DrainStateNotifications()
    {
        lock (_sessionSync)
        {
            if (_isDispatchingStateNotifications)
            {
                return;
            }

            _isDispatchingStateNotifications = true;
        }

        // Release dispatch ownership exactly once under _sessionSync when the queue is observed empty,
        // avoiding any duplicate reset that could clear a subsequent dispatcher's ownership.
        while (true)
        {
            (SessionState State, string TaskKey) next;
            lock (_sessionSync)
            {
                if (_stateNotifications.Count == 0)
                {
                    _isDispatchingStateNotifications = false;
                    return;
                }

                next = _stateNotifications.Dequeue();
            }

            var handler = StateChanged;
            if (handler is null)
            {
                continue;
            }

            foreach (var del in handler.GetInvocationList())
            {
                try
                {
                    ((Action<SessionState, string>)del)(next.State, next.TaskKey);
                }
                catch
                {
                }
            }
        }
    }

    private sealed class InitialAckGate
    {
        private const int StatePending = 0;
        private const int StateReconnectOpened = 1;
        private const int StateCommitted = 2;
        private const int StateEnded = 3;

        private readonly CancellationToken _attemptCt;
        private readonly CancellationToken _sessionCt;
        private int _state;

        public InitialAckGate(CancellationToken attemptCt, CancellationToken sessionCt)
        {
            _attemptCt = attemptCt;
            _sessionCt = sessionCt;
        }

        public bool AllowsOfflineTransition
        {
            get
            {
                var current = Volatile.Read(ref _state);
                if (current == StateCommitted)
                {
                    return true;
                }

                if (current == StateEnded)
                {
                    return false;
                }

                return !_attemptCt.IsCancellationRequested;
            }
        }

        public bool TryOpenReconnect()
        {
            if (_attemptCt.IsCancellationRequested || _sessionCt.IsCancellationRequested)
            {
                return false;
            }

            return Interlocked.CompareExchange(ref _state, StateReconnectOpened, StatePending) == StatePending;
        }

        public void MarkCommitted()
        {
            Interlocked.CompareExchange(ref _state, StateCommitted, StateReconnectOpened);
        }

        public void MarkEnded() => Interlocked.Exchange(ref _state, StateEnded);
    }

    private static async Task DisposePairAsync(TcpClient? tcp, SslStream? ssl)
    {
        if (ssl is not null)
        {
            try
            {
                await ssl.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        if (tcp is not null)
        {
            try
            {
                tcp.Dispose();
            }
            catch
            {
            }
        }
    }
}

internal static class TransportSanitizer
{
    private static readonly Regex UncPathRegex = new(@"\\\\[A-Za-z0-9._-]+\\[^\s""'<>|]+", RegexOptions.Compiled);
    private static readonly Regex UserProfileRegex = new(@"[A-Za-z]:\\Users\\[^\\\s""'<>|]+", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex SecretPatternRegex = new(@"(?i)(bearer\s+[A-Za-z0-9._~+/=-]+|(?:password|passwd|pwd|secret|token|apikey|api_key)\s*[:=]\s*[^\s,;""']+)", RegexOptions.Compiled);

    public static string? SanitizeText(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var cleaned = StripControlChars(value.Trim());
        cleaned = RedactSensitive(cleaned);
        if (cleaned.Length > maxLen)
        {
            cleaned = cleaned[..maxLen];
        }

        return cleaned.Length == 0 ? null : cleaned;
    }

    public static string? SanitizeEventMessage(string? message, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return null;
        }

        var cleaned = StripControlChars(message.Trim(), allowNewlines: true);
        cleaned = RedactSensitive(cleaned);
        if (cleaned.Length > maxLen)
        {
            cleaned = cleaned[..maxLen];
        }

        return cleaned.Length == 0 ? null : cleaned;
    }

    private static string RedactSensitive(string text)
    {
        var result = SecretPatternRegex.Replace(text, "[REDACTED]");
        result = UncPathRegex.Replace(result, @"\\[REDACTED]");
        result = UserProfileRegex.Replace(result, @"C:\Users\[REDACTED]");
        return result;
    }

    private static string StripControlChars(string input, bool allowNewlines = false)
    {
        var chars = new char[input.Length];
        var len = 0;
        foreach (var ch in input)
        {
            if (char.IsControl(ch))
            {
                if (allowNewlines && (ch is '\r' or '\n' or '\t'))
                {
                    chars[len++] = ' ';
                }

                continue;
            }

            chars[len++] = ch;
        }

        return new string(chars, 0, len);
    }
}

internal static class TransportAuditHelper
{
    public static string NewAuditSessionId()
        => $"aud_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";

    public static string NewAuditDeviceId()
        => $"dev_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";

    public static string NormalizeRequestId(string? candidate)
    {
        if (!string.IsNullOrWhiteSpace(candidate))
        {
            var trimmed = candidate.Trim();
            if (trimmed.Length <= 64 && !trimmed.Contains("sess-", StringComparison.OrdinalIgnoreCase))
            {
                var valid = true;
                foreach (var ch in trimmed)
                {
                    if (!char.IsLetterOrDigit(ch) && ch is not ('-' or '_'))
                    {
                        valid = false;
                        break;
                    }
                }

                if (valid)
                {
                    return trimmed;
                }
            }
        }

        return RequestJournal.NewId();
    }

    public static string? TryNormalizeIpv4(string? remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(remoteAddress) || !IPAddress.TryParse(remoteAddress.Trim(), out var ip))
        {
            return null;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        return ip.AddressFamily == AddressFamily.InterNetwork ? ip.ToString() : null;
    }

    public static string? SanitizeErrorCode(string? errorCode)
    {
        if (string.IsNullOrWhiteSpace(errorCode))
        {
            return null;
        }

        var trimmed = errorCode.Trim();
        var chars = new char[Math.Min(trimmed.Length, 64)];
        var len = 0;
        foreach (var ch in trimmed)
        {
            if (len >= chars.Length)
            {
                break;
            }

            if (char.IsLetterOrDigit(ch) || ch is '_' or '-' or '.')
            {
                chars[len++] = ch;
            }
        }

        return len > 0 ? new string(chars, 0, len) : null;
    }

    public static string MapErrorCategory(SafeErrorCategory category) => category switch
    {
        SafeErrorCategory.Timeout => "TIMEOUT",
        SafeErrorCategory.MessageTooLarge => "MESSAGE_TOO_LARGE",
        SafeErrorCategory.ProtocolViolation => "PROTOCOL_VIOLATION",
        SafeErrorCategory.SessionEnded => "SESSION_ENDED",
        _ => "INTERNAL_ERROR",
    };

    public static string[] GetFieldsForScopes(DiagnosticScopes scopes)
    {
        var fields = new List<string>(8) { "overview" };
        if (scopes.HasFlag(DiagnosticScopes.Identity)) fields.Add("identity");
        if (scopes.HasFlag(DiagnosticScopes.Events)) fields.Add("events");
        if (scopes.HasFlag(DiagnosticScopes.Network)) fields.Add("network");
        if (scopes.HasFlag(DiagnosticScopes.SystemInfo)) fields.Add("systemInfo");
        if (scopes.HasFlag(DiagnosticScopes.Connectivity)) fields.Add("probeAliases");
        if (scopes.HasFlag(DiagnosticScopes.SecurityEvents)) fields.Add("securityEvents");
        if (scopes.HasFlag(DiagnosticScopes.ProcessArguments)) fields.Add("processArguments");
        return fields.ToArray();
    }

    public static string[] GetFieldsForOverview(SystemOverview overview, DiagnosticDetails? details)
    {
        var fields = new List<string>(8) { "overview" };
        if (overview.Diagnostics is not null)
        {
            fields.Add("diagnostics");
        }

        if (details is not null)
        {
            if (details.Scopes.HasFlag(DiagnosticScopes.Identity)) fields.Add("identity");
            if (details.Scopes.HasFlag(DiagnosticScopes.Events)) fields.Add("events");
            if (details.Scopes.HasFlag(DiagnosticScopes.Network)) fields.Add("network");
            if (details.Scopes.HasFlag(DiagnosticScopes.SystemInfo)) fields.Add("systemInfo");
            if (details.Scopes.HasFlag(DiagnosticScopes.Connectivity)) fields.Add("probeAliases");
            if (details.Scopes.HasFlag(DiagnosticScopes.SecurityEvents)) fields.Add("securityEvents");
            if (details.Scopes.HasFlag(DiagnosticScopes.ProcessArguments)) fields.Add("processArguments");
        }

        return fields.ToArray();
    }

    public static int? CountInspectedEvents(SystemOverview overview, DiagnosticDetails? details)
    {
        var count = 0;
        var hasAny = false;
        if (overview.Diagnostics?.SystemEvents.IsAvailable == true && overview.Diagnostics.SystemEvents.Value is not null)
        {
            count += overview.Diagnostics.SystemEvents.Value.InspectedEventCount;
            hasAny = true;
        }

        if (overview.Diagnostics?.ApplicationEvents.IsAvailable == true && overview.Diagnostics.ApplicationEvents.Value is not null)
        {
            count += overview.Diagnostics.ApplicationEvents.Value.InspectedEventCount;
            hasAny = true;
        }

        if (details?.Events is not null)
        {
            count += details.Events.Length;
            hasAny = true;
        }

        return hasAny ? count : null;
    }

    public static bool IsTruncated(SystemOverview overview, DiagnosticDetails? details)
    {
        var diagTrunc = overview.Diagnostics?.Processes.Value?.Truncated == true
            || overview.Diagnostics?.SystemEvents.Value?.Truncated == true
            || overview.Diagnostics?.ApplicationEvents.Value?.Truncated == true;
        var detailTrunc = details?.EventsTruncated == true
            || details?.Network?.Truncated == true
            || details?.SystemInfo?.Truncated == true;
        return diagTrunc || detailTrunc;
    }

    public static void RecordLifecycle(
        RequestJournal? journal,
        DateTimeOffset timestampUtc,
        string direction,
        string? auditSessionId,
        string? auditDeviceId,
        string? peerIpv4,
        string method,
        string result,
        string authIdentity)
    {
        TryRecord(
            journal,
            new RequestTrace
            {
                RequestId = RequestJournal.NewId(),
                TimestampUtc = timestampUtc,
                Direction = direction,
                SessionId = auditSessionId,
                DeviceId = auditDeviceId,
                PeerIpv4 = peerIpv4,
                Method = method,
                Fields = ["session"],
                Result = result,
                Initiator = "lifecycle",
                AuthIdentity = authIdentity,
            });
    }

    public static void TryRecord(RequestJournal? journal, RequestTrace entry)
    {
        if (journal is null)
        {
            return;
        }

        try
        {
            journal.Record(entry);
        }
        catch
        {
            // Never let audit journal I/O failures disrupt diagnostic transport availability.
        }
    }
}
