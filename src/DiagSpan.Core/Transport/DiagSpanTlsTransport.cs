using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Auth;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Sessions;

namespace DiagSpan.Core.Transport;

public sealed record DiagSpanServerOptions
{
    public required IPAddress BindAddress { get; init; }
    public int Port { get; init; }
    public required X509Certificate2 ServerCertificate { get; init; }
    public SslProtocols EnabledTlsProtocols { get; init; } = SslProtocols.Tls12 | SslProtocols.Tls13;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan IoTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public PairingCodeOptions PairingCodeOptions { get; init; } = new();
    public SessionOptions SessionOptions { get; init; } = new();
}

public sealed record DiagSpanClientOptions
{
    public required string TargetHost { get; init; }
    public required int Port { get; init; }
    public required string DeviceId { get; init; }
    public required string ClientVersion { get; init; }
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan IoTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public RemoteCertificateValidationCallback? TestCertificateValidationCallback { get; init; }
}

public sealed class DiagSpanTlsServer : IAsyncDisposable
{
    private readonly object _lifecycleSync = new();
    private readonly ConcurrentDictionary<string, ActiveSessionConnection> _connections = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, Task> _connectionTasks = new();

    private TcpListener? _listener;
    private CancellationTokenSource? _serverCts;
    private Task? _acceptLoopTask;
    private bool _isRunning;
    private IPEndPoint? _boundEndPoint;

    public DiagSpanTlsServer(
        DiagSpanServerOptions options,
        TimeProvider? timeProvider = null,
        BoundedAuditLog? auditLog = null)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
        AuditLog = auditLog ?? new BoundedAuditLog(timeProvider: timeProvider);
        PairingCodeStore = new PairingCodeStore(options.PairingCodeOptions, timeProvider, AuditLog);
        SessionManager = new SessionManager(PairingCodeStore, options.SessionOptions, timeProvider, AuditLog);
    }

    public event Action? SessionsChanged;
    public event Action<SafeErrorCategory, string>? SafeErrorOccurred;

    public DiagSpanServerOptions Options { get; }
    public BoundedAuditLog AuditLog { get; }
    public PairingCodeStore PairingCodeStore { get; }
    public SessionManager SessionManager { get; }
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
            _listener = null;
            _serverCts = null;
            _acceptLoopTask = null;
        }

        SessionManager.StopAll();

        try
        {
            listener?.Stop();
        }
        catch
        {
            // Ignore shutdown errors on listener stop.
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
                // Best-effort graceful shutdown.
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
                // Best-effort wait.
            }
        }

        AuditLog.Record("server", AuditEventCategory.ServerStopped, succeeded: true);
        NotifySessionsChanged();
    }

    public async Task<bool> RequestOverviewRefreshAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || !_connections.TryGetValue(sessionId, out var conn))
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

    public async Task<bool> RevokeSessionAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        var ended = SessionManager.EndSession(sessionId, SessionEndReason.ServerRevoked);

        if (_connections.TryRemove(sessionId, out var conn))
        {
            await conn.SendEndNoticeBestEffortAsync(SessionEndReason.ServerRevoked, cancellationToken)
                .ConfigureAwait(false);
            conn.Close();
        }

        if (ended)
        {
            NotifySessionsChanged();
        }

        return ended;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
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
        ActiveSessionConnection? activeConn = null;
        var explicitEnd = false;

        try
        {
            using (tcpClient)
            {
                var remoteAddress = (tcpClient.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "unknown";
                await using var sslStream = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false);

                using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt))
                {
                    handshakeCts.CancelAfter(Options.HandshakeTimeout);
                    try
                    {
                        await sslStream.AuthenticateAsServerAsync(
                            new SslServerAuthenticationOptions
                            {
                                ServerCertificate = Options.ServerCertificate,
                                ClientCertificateRequired = false,
                                EnabledSslProtocols = Options.EnabledTlsProtocols,
                                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                            },
                            handshakeCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        AuditLog.Record("tls-handshake", AuditEventCategory.ProtocolError, succeeded: false, SafeErrorCategory.TlsHandshakeFailed);
                        SafeErrorOccurred?.Invoke(SafeErrorCategory.TlsHandshakeFailed, "TLS handshake failed.");
                        return;
                    }
                }

                // First message MUST be PairRequest or ResumeRequest
                var firstEnvelope = await BoundedMessageFramer
                    .ReadEnvelopeAsync(sslStream, Options.IoTimeout, serverCt)
                    .ConfigureAwait(false);

                if (firstEnvelope is null)
                {
                    return;
                }

                if (firstEnvelope.Type == ProtocolMessageType.PairRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<PairRequestPayload>(firstEnvelope);
                    var auth = SessionManager.TryPair(
                        req.PairingCode,
                        req.DeviceId,
                        req.ComputerName,
                        remoteAddress);

                    var response = BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.PairResponse,
                        new PairResponsePayload(
                            auth.Succeeded,
                            auth.SessionId,
                            auth.ResumeToken,
                            auth.SessionExpiresAtUtc,
                            auth.ErrorCategory,
                            auth.SafeMessage));

                    await BoundedMessageFramer
                        .WriteEnvelopeAsync(sslStream, response, Options.IoTimeout, serverCt)
                        .ConfigureAwait(false);

                    if (!auth.Succeeded || string.IsNullOrEmpty(auth.SessionId))
                    {
                        return;
                    }

                    authenticatedSessionId = auth.SessionId;
                }
                else if (firstEnvelope.Type == ProtocolMessageType.ResumeRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<ResumeRequestPayload>(firstEnvelope);
                    var auth = SessionManager.TryResume(
                        req.SessionId,
                        req.ResumeToken,
                        remoteAddress);

                    var response = BoundedMessageFramer.CreateEnvelope(
                        ProtocolMessageType.ResumeResponse,
                        new ResumeResponsePayload(
                            auth.Succeeded,
                            auth.SessionId,
                            auth.ResumeToken,
                            auth.SessionExpiresAtUtc,
                            auth.ErrorCategory,
                            auth.SafeMessage));

                    await BoundedMessageFramer
                        .WriteEnvelopeAsync(sslStream, response, Options.IoTimeout, serverCt)
                        .ConfigureAwait(false);

                    if (!auth.Succeeded || string.IsNullOrEmpty(auth.SessionId))
                    {
                        return;
                    }

                    authenticatedSessionId = auth.SessionId;
                }
                else
                {
                    AuditLog.Record("unauthenticated-message", AuditEventCategory.ProtocolError, succeeded: false, SafeErrorCategory.ProtocolViolation);
                    await SendErrorBestEffortAsync(sslStream, SafeErrorCategory.ProtocolViolation, "Authentication required before other messages.").ConfigureAwait(false);
                    return;
                }

                activeConn = new ActiveSessionConnection(authenticatedSessionId, tcpClient, sslStream);
                if (_connections.TryGetValue(authenticatedSessionId, out var priorConn))
                {
                    priorConn.Close();
                }

                _connections[authenticatedSessionId] = activeConn;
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
            // Best-effort only.
        }
    }

    private void NotifySessionsChanged() => SessionsChanged?.Invoke();

    private sealed class ActiveSessionConnection : IDisposable
    {
        private readonly TcpClient _tcpClient;
        private readonly SslStream _sslStream;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly CancellationTokenSource _connCts = new();
        private readonly ConcurrentDictionary<long, TaskCompletionSource<bool>> _refreshWaiters = new();
        private int _closed;

        public ActiveSessionConnection(string sessionId, TcpClient tcpClient, SslStream sslStream)
        {
            SessionId = sessionId;
            _tcpClient = tcpClient;
            _sslStream = sslStream;
        }

        public string SessionId { get; }
        public bool IsClosed => Volatile.Read(ref _closed) != 0;
        public CancellationToken CancellationToken => _connCts.Token;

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
                // Best-effort notification.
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
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    private readonly SemaphoreSlim _operationLock = new(1, 1);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly ConcurrentDictionary<long, TaskCompletionSource<bool>> _ackWaiters = new();
    private readonly TimeProvider _timeProvider;

    private TcpClient? _tcpClient;
    private SslStream? _sslStream;
    private CancellationTokenSource? _sessionCts;
    private Task? _receiveLoopTask;
    private SessionState _state = SessionState.Disconnected;
    private string _currentTaskKey = "Status.Disconnected";
    private string? _sessionId;
    private string? _resumeToken;
    private DateTimeOffset? _sessionExpiresAtUtc;
    private bool _allowReconnect;

    public DiagSpanTlsClient(
        DiagSpanClientOptions options,
        ISystemOverviewCollector overviewCollector,
        TimeProvider? timeProvider = null)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
        OverviewCollector = overviewCollector ?? throw new ArgumentNullException(nameof(overviewCollector));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public event Action<SessionState, string>? StateChanged;

    public DiagSpanClientOptions Options { get; }
    public ISystemOverviewCollector OverviewCollector { get; }
    public SessionState State => _state;
    public string? ActiveSessionId => _sessionId;
    public string CurrentTaskKey => _currentTaskKey;
    public bool CanAttemptResume => _allowReconnect
        && !string.IsNullOrEmpty(_sessionId)
        && !string.IsNullOrEmpty(_resumeToken)
        && (_sessionExpiresAtUtc is null || _timeProvider.GetUtcNow() < _sessionExpiresAtUtc.Value);

    public async Task<SessionAuthResult> ConnectAndPairAsync(
        string pairingCode,
        CancellationToken cancellationToken = default)
    {
        await _operationLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await CloseActiveTransportAsync().ConfigureAwait(false);
            ClearSessionSecrets();
            UpdateState(SessionState.Authenticating, "Status.VerifyingServer");

            var (tcpClient, sslStream, tlsFailure) = await OpenVerifiedTlsStreamAsync(cancellationToken)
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
                var pairReq = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.PairRequest,
                    new PairRequestPayload(
                        PairingCode: pairingCode,
                        DeviceId: Options.DeviceId,
                        ComputerName: Options.DeviceId,
                        ClientVersion: Options.ClientVersion));

                await BoundedMessageFramer.WriteEnvelopeAsync(sslStream, pairReq, Options.IoTimeout, cancellationToken)
                    .ConfigureAwait(false);

                var respEnvelope = await BoundedMessageFramer.ReadEnvelopeAsync(sslStream, Options.IoTimeout, cancellationToken)
                    .ConfigureAwait(false);

                if (respEnvelope is null || respEnvelope.Type != ProtocolMessageType.PairResponse)
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ProtocolViolation,
                        SafeMessage: PairingCodeStore.GenericAuthFailureMessage);
                }

                var pairResp = BoundedMessageFramer.DeserializePayload<PairResponsePayload>(respEnvelope);
                if (!pairResp.Succeeded || string.IsNullOrEmpty(pairResp.SessionId) || string.IsNullOrEmpty(pairResp.ResumeToken))
                {
                    await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: pairResp.ErrorCategory == SafeErrorCategory.None
                            ? SafeErrorCategory.AuthenticationRejected
                            : pairResp.ErrorCategory,
                        SafeMessage: string.IsNullOrWhiteSpace(pairResp.SafeMessage)
                            ? PairingCodeStore.GenericAuthFailureMessage
                            : pairResp.SafeMessage);
                }

                _tcpClient = tcpClient;
                _sslStream = sslStream;
                _sessionId = pairResp.SessionId;
                _resumeToken = pairResp.ResumeToken;
                _sessionExpiresAtUtc = pairResp.SessionExpiresAtUtc;
                _allowReconnect = true;
                _sessionCts = new CancellationTokenSource();

                UpdateState(SessionState.Connected, "Status.SharingOverview");

                // Start background receive loop before sending initial overview so ACK is processed cleanly.
                _receiveLoopTask = Task.Run(() => ReceiveLoopAsync(sslStream, _sessionCts.Token));

                var initialAccepted = await CollectAndSendOverviewAsync(0, _sessionCts.Token).ConfigureAwait(false);
                if (!initialAccepted)
                {
                    await CloseActiveTransportAsync().ConfigureAwait(false);
                    ClearSessionSecrets();
                    UpdateState(SessionState.Disconnected, "Status.Disconnected");
                    return new SessionAuthResult(
                        Succeeded: false,
                        SessionId: null,
                        ResumeToken: null,
                        SessionExpiresAtUtc: null,
                        ErrorCategory: SafeErrorCategory.ProtocolViolation,
                        SafeMessage: "Initial overview upload failed.");
                }

                return new SessionAuthResult(
                    Succeeded: true,
                    SessionId: _sessionId,
                    ResumeToken: null,
                    SessionExpiresAtUtc: _sessionExpiresAtUtc,
                    ErrorCategory: SafeErrorCategory.None,
                    SafeMessage: string.Empty);
            }
            catch (ProtocolException ex)
            {
                await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                UpdateState(SessionState.Disconnected, "Status.Disconnected");
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: ex.ErrorCategory,
                    SafeMessage: ex.Message);
            }
            catch
            {
                await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
                UpdateState(SessionState.Disconnected, "Status.Disconnected");
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.Unknown,
                    SafeMessage: PairingCodeStore.GenericAuthFailureMessage);
            }
        }
        finally
        {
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

                _tcpClient = tcpClient;
                _sslStream = sslStream;
                _resumeToken = resp.RotatedResumeToken;
                _sessionExpiresAtUtc = resp.SessionExpiresAtUtc;
                _sessionCts = new CancellationTokenSource();

                UpdateState(SessionState.Connected, "Status.SharingOverview");
                _receiveLoopTask = Task.Run(() => ReceiveLoopAsync(sslStream, _sessionCts.Token));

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

    public async Task DisconnectAsync(CancellationToken cancellationToken = default)
    {
        // Immediately forbid reconnection, clear sensitive state, and cancel in-flight collection/tasks.
        _allowReconnect = false;
        ClearSessionSecrets();

        var ctsToCancel = _sessionCts;
        if (ctsToCancel is not null)
        {
            try
            {
                await ctsToCancel.CancelAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        UpdateState(SessionState.Ended, "Status.Disconnected");

        var stream = _sslStream;
        if (stream is not null)
        {
            try
            {
                var endNotice = BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.EndSessionNotice,
                    new EndSessionPayload(SessionEndReason.ClientDisconnected));

                using var shortCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                shortCts.CancelAfter(TimeSpan.FromSeconds(1));
                await WriteEnvelopeLockedAsync(stream, endNotice, TimeSpan.FromSeconds(1), shortCts.Token)
                    .ConfigureAwait(false);
                await ShutdownTlsStreamLockedBestEffortAsync(stream, shortCts.Token)
                    .ConfigureAwait(false);
            }
            catch
            {
                // Best-effort notification.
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
        var tcpClient = new TcpClient();
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(Options.ConnectTimeout);

        try
        {
            await tcpClient.ConnectAsync(Options.TargetHost, Options.Port, connectCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            tcpClient.Dispose();
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.Timeout, "Connection timed out."));
        }
        catch
        {
            tcpClient.Dispose();
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.Unavailable, "Unable to connect to server."));
        }

        var certValidationCallback = Options.TestCertificateValidationCallback
            ?? CreateStrictProductionValidationCallback(Options.TargetHost);

        var sslStream = new SslStream(
            tcpClient.GetStream(),
            leaveInnerStreamOpen: false,
            userCertificateValidationCallback: certValidationCallback);

        try
        {
            await sslStream.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = Options.TargetHost,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = Options.TestCertificateValidationCallback is null
                        ? X509RevocationMode.Online
                        : X509RevocationMode.NoCheck,
                },
                connectCts.Token).ConfigureAwait(false);

            return (tcpClient, sslStream, null);
        }
        catch (AuthenticationException)
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false,
                null,
                null,
                null,
                SafeErrorCategory.CertificateValidationFailed,
                "Server certificate validation failed."));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.Timeout, "TLS handshake timed out."));
        }
        catch
        {
            await DisposePairAsync(tcpClient, sslStream).ConfigureAwait(false);
            return (null, null, new SessionAuthResult(
                false, null, null, null, SafeErrorCategory.TlsHandshakeFailed, "TLS handshake failed."));
        }
    }

    private async Task ReceiveLoopAsync(SslStream sslStream, CancellationToken sessionCt)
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
                        tcs.TrySetResult(ack.Accepted);
                    }
                }
                else if (envelope.Type == ProtocolMessageType.RefreshOverviewRequest)
                {
                    var req = BoundedMessageFramer.DeserializePayload<RefreshOverviewRequestPayload>(envelope);
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await CollectAndSendOverviewAsync(req.RefreshSequence, sessionCt).ConfigureAwait(false);
                        }
                        catch
                        {
                            // Cancellation or transport failure handled by session lifecycle.
                        }
                    });
                }
                else if (envelope.Type == ProtocolMessageType.EndSessionNotice)
                {
                    serverEndedSession = true;
                    _allowReconnect = false;
                    ClearSessionSecrets();
                    UpdateState(SessionState.Ended, "Status.Disconnected");
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal disconnect/shutdown.
        }
        catch
        {
            // Transport drop.
        }
        finally
        {
            FailAllAckWaiters();
            if (!serverEndedSession && !sessionCt.IsCancellationRequested && CanAttemptResume)
            {
                UpdateState(SessionState.TemporarilyOffline, "Status.TemporarilyOffline");
            }
        }
    }

    private async Task<bool> CollectAndSendOverviewAsync(long refreshSequence, CancellationToken sessionCt)
    {
        var stream = _sslStream;
        if (stream is null || sessionCt.IsCancellationRequested)
        {
            return false;
        }

        UpdateState(SessionState.Connected, "Status.CollectingOverview");
        var overview = await OverviewCollector.CollectAsync(Options.DeviceId, sessionCt).ConfigureAwait(false);
        sessionCt.ThrowIfCancellationRequested();

        var ackTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ackWaiters[refreshSequence] = ackTcs;

        try
        {
            var envelope = BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.OverviewSnapshot,
                new OverviewSnapshotPayload(refreshSequence, overview));

            await WriteEnvelopeLockedAsync(stream, envelope, Options.IoTimeout, sessionCt).ConfigureAwait(false);

            using var ackTimeout = CancellationTokenSource.CreateLinkedTokenSource(sessionCt);
            ackTimeout.CancelAfter(Options.IoTimeout);
            var accepted = await ackTcs.Task.WaitAsync(ackTimeout.Token).ConfigureAwait(false);

            if (!sessionCt.IsCancellationRequested && _state == SessionState.Connected)
            {
                UpdateState(SessionState.Connected, "Status.SharingOverview");
            }

            return accepted;
        }
        catch
        {
            _ackWaiters.TryRemove(refreshSequence, out _);
            return false;
        }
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
            // Best-effort graceful TLS close_notify.
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task CloseActiveTransportAsync()
    {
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
        _state = state;
        _currentTaskKey = taskKey;
        StateChanged?.Invoke(state, taskKey);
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

    private static RemoteCertificateValidationCallback CreateStrictProductionValidationCallback(string targetHost)
    {
        return (_, certificate, _, sslPolicyErrors) =>
        {
            if (sslPolicyErrors != SslPolicyErrors.None || certificate is null)
            {
                return false;
            }

            using var cert2 = X509CertificateLoader.LoadCertificate(certificate.Export(X509ContentType.Cert));
            if (!cert2.MatchesHostname(targetHost, allowWildcards: true, allowCommonName: false))
            {
                return false;
            }

            var ekuExtensions = cert2.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToList();
            if (ekuExtensions.Count > 0)
            {
                var hasServerAuth = ekuExtensions
                    .Any(ext => ext.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ServerAuthOid));
                if (!hasServerAuth)
                {
                    return false;
                }
            }

            return true;
        };
    }
}
