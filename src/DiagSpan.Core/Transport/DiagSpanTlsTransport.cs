using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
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

        var waiter = conn.RegisterRefreshWaiter(sequence);
        try
        {
            var envelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.RefreshOverviewRequest,
                new RefreshOverviewRequestPayload(sequence));

            await conn.WriteEnvelopeAsync(envelope, Options.IoTimeout, cancellationToken).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(Options.SessionOptions.RequestTimeout);
            return await waiter.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch
        {
            conn.CancelRefreshWaiter(sequence);
            return false;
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
                        activeConn = new ActiveSessionConnection(authenticatedSessionId, authenticatedClientKeyId, tcpClient, sslStream);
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
                    activeConn = new ActiveSessionConnection(authenticatedSessionId, authenticatedClientKeyId, tcpClient, sslStream);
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

                    if (envelope.Type == ProtocolMessageType.OverviewSnapshot)
                    {
                        var payload = BoundedMessageFramer.DeserializePayload<OverviewSnapshotPayload>(envelope);
                        var accepted = SessionManager.TryUpdateOverview(
                            authenticatedSessionId,
                            payload.RefreshSequence,
                            payload.Overview);

                        var ack = BoundedMessageFramer.CreateEnvelope(
                            ProtocolMessageType.OverviewAck,
                            new OverviewAckPayload(payload.RefreshSequence, accepted));
                        await activeConn.WriteEnvelopeAsync(ack, Options.IoTimeout, activeConn.CancellationToken)
                            .ConfigureAwait(false);

                        activeConn.CompleteRefreshWaiter(payload.RefreshSequence, accepted);
                        NotifySessionsChanged();
                    }
                    else if (envelope.Type == ProtocolMessageType.EndSessionNotice)
                    {
                        explicitEnd = true;
                        SessionManager.EndSession(authenticatedSessionId, SessionEndReason.ClientDisconnected);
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
                activeConn.FailAllRefreshWaiters();
                if (_connections.TryRemove(KeyValuePair.Create(authenticatedSessionId, activeConn)))
                {
                    if (!explicitEnd && !serverCt.IsCancellationRequested)
                    {
                        var snapshot = SessionManager.GetSession(authenticatedSessionId);
                        if (snapshot is not null && snapshot.State == SessionState.Connected)
                        {
                            SessionManager.MarkTemporarilyOffline(authenticatedSessionId);
                        }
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

                    var activeConn = new ActiveSessionConnection(committed.SessionId, clientKeyId, tcpClient, sslStream);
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

    private sealed class ActiveSessionConnection : IDisposable
    {
        private readonly TcpClient _tcpClient;
        private readonly SslStream _sslStream;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly CancellationTokenSource _connCts = new();
        private readonly ConcurrentDictionary<long, TaskCompletionSource<bool>> _refreshWaiters = new();
        private int _closed;
        private volatile bool _readyForRefresh;

        public ActiveSessionConnection(string sessionId, string clientKeyId, TcpClient tcpClient, SslStream sslStream)
        {
            SessionId = sessionId;
            ClientKeyId = clientKeyId;
            _tcpClient = tcpClient;
            _sslStream = sslStream;
        }

        public string SessionId { get; }
        public string ClientKeyId { get; }
        public bool IsClosed => Volatile.Read(ref _closed) != 0;
        public bool IsReadyForRefresh => _readyForRefresh && !IsClosed;
        public CancellationToken CancellationToken => _connCts.Token;

        public void MarkReadyForRefresh() => _readyForRefresh = true;

        public TaskCompletionSource<bool> RegisterRefreshWaiter(long sequence)
        {
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _refreshWaiters[sequence] = tcs;
            return tcs;
        }

        public void CompleteRefreshWaiter(long sequence, bool accepted)
        {
            if (_refreshWaiters.TryRemove(sequence, out var tcs))
            {
                tcs.TrySetResult(accepted);
            }
        }

        public void CancelRefreshWaiter(long sequence)
        {
            if (_refreshWaiters.TryRemove(sequence, out var tcs))
            {
                tcs.TrySetResult(false);
            }
        }

        public void FailAllRefreshWaiters()
        {
            foreach (var key in _refreshWaiters.Keys.ToArray())
            {
                if (_refreshWaiters.TryRemove(key, out var tcs))
                {
                    tcs.TrySetResult(false);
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

            FailAllRefreshWaiters();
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

                lock (_sessionSync)
                {
                    _tcpClient = tcpClient;
                    _sslStream = sslStream;
                    _sessionId = connectResp.SessionId;
                    _resumeToken = connectResp.ResumeToken;
                    _sessionExpiresAtUtc = connectResp.SessionExpiresAtUtc;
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
                var initialAccepted = await CollectAndSendOverviewAsync(0, initialUploadCts.Token, sessionToken).ConfigureAwait(false);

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

                lock (_sessionSync)
                {
                    _tcpClient = tcpClient;
                    _sslStream = sslStream;
                    _resumeToken = resp.RotatedResumeToken;
                    _sessionExpiresAtUtc = resp.SessionExpiresAtUtc;
                    _sessionCts = sessionCts;
                    _collectionCts = collectionCts;
                    _activeSessionToken = sessionToken;
                    _activeTransportExited = false;
                    _isDisconnecting = false;
                }

                UpdateState(SessionState.Connected, "Status.SharingOverview");
                _receiveLoopTask = Task.Run(() => ReceiveLoopAsync(sslStream, sessionToken, collectionToken, initialAckGate: null));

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
        var emitEnded = false;

        lock (_sessionSync)
        {
            alreadyDisconnecting = _isDisconnecting;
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
                            await CollectAndSendOverviewAsync(req.RefreshSequence, collectionCt, sessionCt).ConfigureAwait(false);
                        }
                        catch
                        {
                        }
                    });
                }
                else if (envelope.Type == ProtocolMessageType.EndSessionNotice)
                {
                    serverEndedSession = true;
                    var emitEnded = false;
                    lock (_sessionSync)
                    {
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
        CancellationToken operationCt,
        CancellationToken? expectedSessionToken = null)
    {
        operationCt.ThrowIfCancellationRequested();

        SslStream? stream;
        lock (_sessionSync)
        {
            stream = _sslStream;
            if (stream is null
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

        lock (_sessionSync)
        {
            if (_isDisconnecting
                || _activeTransportExited
                || _state != SessionState.Connected
                || (expectedSessionToken is not null && _activeSessionToken != expectedSessionToken.Value))
            {
                return false;
            }
        }

        var ackTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ackWaiters[refreshSequence] = ackTcs;

        try
        {
            var envelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.OverviewSnapshot,
                new OverviewSnapshotPayload(refreshSequence, overview));

            await WriteEnvelopeLockedAsync(stream, envelope, Options.IoTimeout, operationCt).ConfigureAwait(false);

            using var ackTimeout = CancellationTokenSource.CreateLinkedTokenSource(operationCt);
            ackTimeout.CancelAfter(Options.IoTimeout);
            var accepted = await ackTcs.Task.WaitAsync(ackTimeout.Token).ConfigureAwait(false);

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
            return false;
        }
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
