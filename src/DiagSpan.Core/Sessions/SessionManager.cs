using System.Security.Cryptography;
using System.Text;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Auth;
using DiagSpan.Core.Overview;

namespace DiagSpan.Core.Sessions;

public enum SessionState
{
    Disconnected = 0,
    Authenticating = 1,
    Connected = 2,
    TemporarilyOffline = 3,
    Ended = 4,
}

public enum SessionEndReason
{
    None = 0,
    ClientDisconnected = 1,
    ServerRevoked = 2,
    SessionExpired = 3,
    GracePeriodExpired = 4,
    ServerStopped = 5,
    ProtocolViolation = 6,
    AuthenticationFailed = 7,
}

public sealed record SessionOptions
{
    public TimeSpan SessionLifetime { get; init; } = TimeSpan.FromHours(2);
    public TimeSpan DisconnectGracePeriod { get; init; } = TimeSpan.FromSeconds(45);
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(15);
}

public sealed record DeviceSessionSnapshot(
    string SessionId,
    string DeviceId,
    string ComputerName,
    string RemoteAddress,
    string ReadOnlyScope,
    DateTimeOffset ConnectedAtUtc,
    DateTimeOffset LastSeenAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? OfflineSinceUtc,
    SessionState State,
    SessionEndReason EndReason,
    string? LocalNote,
    SystemOverview? LatestOverview,
    DateTimeOffset? LastReceivedAtUtc,
    long RefreshSequence);

public sealed record SessionAuthResult(
    bool Succeeded,
    string? SessionId,
    string? ResumeToken,
    DateTimeOffset? SessionExpiresAtUtc,
    SafeErrorCategory ErrorCategory,
    string SafeMessage);

public sealed class SessionManager
{
    public const string DefaultReadOnlyScope = "BasicOverview";
    public const string GenericResumeFailureMessage = "Session cannot be resumed. Use a valid new code.";

    private readonly object _sync = new();
    private readonly Dictionary<string, SessionRecord> _sessions = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly BoundedAuditLog? _auditLog;
    private bool _stopped;

    public SessionManager(
        PairingCodeStore pairingCodeStore,
        SessionOptions? options = null,
        TimeProvider? timeProvider = null,
        BoundedAuditLog? auditLog = null)
    {
        PairingCodeStore = pairingCodeStore ?? throw new ArgumentNullException(nameof(pairingCodeStore));
        Options = options ?? new SessionOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _auditLog = auditLog;
    }

    public PairingCodeStore PairingCodeStore { get; }
    public SessionOptions Options { get; }

    public SessionAuthResult TryPair(
        string pairingCode,
        string deviceId,
        string computerName,
        string remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(deviceId) || string.IsNullOrWhiteSpace(computerName))
        {
            _auditLog?.Record("pairing-attempt", AuditEventCategory.AuthenticationFailed, succeeded: false, SafeErrorCategory.ProtocolViolation);
            return new SessionAuthResult(
                Succeeded: false,
                SessionId: null,
                ResumeToken: null,
                SessionExpiresAtUtc: null,
                ErrorCategory: SafeErrorCategory.ProtocolViolation,
                SafeMessage: PairingCodeStore.GenericAuthFailureMessage);
        }

        lock (_sync)
        {
            if (_stopped)
            {
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.SessionEnded,
                    SafeMessage: PairingCodeStore.GenericAuthFailureMessage);
            }
        }

        var consumption = PairingCodeStore.TryConsume(pairingCode);
        if (!consumption.Succeeded)
        {
            return new SessionAuthResult(
                Succeeded: false,
                SessionId: null,
                ResumeToken: null,
                SessionExpiresAtUtc: null,
                ErrorCategory: consumption.ErrorCategory,
                SafeMessage: consumption.SafeMessage);
        }

        var now = _timeProvider.GetUtcNow();
        var sessionId = $"sess-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12))}";
        var resumeToken = GenerateResumeToken();
        var resumeTokenHash = HashToken(resumeToken);
        var expiresAt = now.Add(Options.SessionLifetime);

        var record = new SessionRecord(
            sessionId: sessionId,
            deviceId: deviceId.Trim(),
            computerName: computerName.Trim(),
            remoteAddress: string.IsNullOrWhiteSpace(remoteAddress) ? "unknown" : remoteAddress.Trim(),
            connectedAtUtc: now,
            expiresAtUtc: expiresAt,
            resumeTokenHash: resumeTokenHash);

        lock (_sync)
        {
            if (_stopped)
            {
                return new SessionAuthResult(
                    Succeeded: false,
                    SessionId: null,
                    ResumeToken: null,
                    SessionExpiresAtUtc: null,
                    ErrorCategory: SafeErrorCategory.SessionEnded,
                    SafeMessage: PairingCodeStore.GenericAuthFailureMessage);
            }

            _sessions[sessionId] = record;
        }

        _auditLog?.Record(sessionId, AuditEventCategory.AuthenticationSucceeded, succeeded: true);
        return new SessionAuthResult(
            Succeeded: true,
            SessionId: sessionId,
            ResumeToken: resumeToken,
            SessionExpiresAtUtc: expiresAt,
            ErrorCategory: SafeErrorCategory.None,
            SafeMessage: string.Empty);
    }

    public SessionAuthResult TryResume(
        string sessionId,
        string resumeToken,
        string remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(resumeToken))
        {
            _auditLog?.Record("resume-attempt", AuditEventCategory.SessionResumeFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
            return ResumeRejected();
        }

        var now = _timeProvider.GetUtcNow();
        var candidateHash = HashToken(resumeToken);
        string? rotatedToken = null;
        DateTimeOffset expiresAt = default;
        var expiredEvents = new List<string>();

        lock (_sync)
        {
            if (_stopped || !_sessions.TryGetValue(sessionId, out var record))
            {
                _auditLog?.Record("resume-attempt", AuditEventCategory.SessionResumeFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
                return ResumeRejected();
            }

            if (RefreshExpiredStateLocked(record, now))
            {
                expiredEvents.Add(record.SessionId);
            }

            var canResumeState = record.State is SessionState.TemporarilyOffline or SessionState.Connected;
            var tokenMatches = record.ResumeTokenHash is not null
                && CryptographicOperations.FixedTimeEquals(record.ResumeTokenHash, candidateHash);

            if (canResumeState && tokenMatches && now < record.ExpiresAtUtc)
            {
                rotatedToken = GenerateResumeToken();
                record.ResumeTokenHash = HashToken(rotatedToken);
                record.State = SessionState.Connected;
                record.OfflineSinceUtc = null;
                record.LastSeenAtUtc = now;
                if (!string.IsNullOrWhiteSpace(remoteAddress))
                {
                    record.RemoteAddress = remoteAddress.Trim();
                }

                expiresAt = record.ExpiresAtUtc;
            }
        }

        foreach (var endedId in expiredEvents)
        {
            _auditLog?.Record(endedId, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }

        if (rotatedToken is not null)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionResumed, succeeded: true);
            return new SessionAuthResult(
                Succeeded: true,
                SessionId: sessionId,
                ResumeToken: rotatedToken,
                SessionExpiresAtUtc: expiresAt,
                ErrorCategory: SafeErrorCategory.None,
                SafeMessage: string.Empty);
        }

        _auditLog?.Record("resume-attempt", AuditEventCategory.SessionResumeFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
        return ResumeRejected();
    }

    public bool TryUpdateOverview(
        string authenticatedSessionId,
        long refreshSequence,
        SystemOverview overview)
    {
        ArgumentNullException.ThrowIfNull(overview);

        if (string.IsNullOrWhiteSpace(authenticatedSessionId) || refreshSequence < 0)
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        var updated = false;
        var expiredNow = false;

        lock (_sync)
        {
            if (!_sessions.TryGetValue(authenticatedSessionId, out var record))
            {
                return false;
            }

            expiredNow = RefreshExpiredStateLocked(record, now);
            if (!expiredNow
                && record.State == SessionState.Connected
                && string.Equals(record.DeviceId, overview.DeviceId, StringComparison.Ordinal)
                && refreshSequence >= record.AppliedRefreshSequence)
            {
                record.LatestOverview = overview;
                record.LastReceivedAtUtc = now;
                record.LastSeenAtUtc = now;
                record.AppliedRefreshSequence = Math.Max(record.AppliedRefreshSequence, refreshSequence);
                record.IssuedRefreshSequence = Math.Max(record.IssuedRefreshSequence, refreshSequence);

                if (overview.ComputerName.IsAvailable && !string.IsNullOrWhiteSpace(overview.ComputerName.Value))
                {
                    record.ComputerName = overview.ComputerName.Value.Trim();
                }

                updated = true;
            }
        }

        if (expiredNow)
        {
            _auditLog?.Record(authenticatedSessionId, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }
        else if (updated)
        {
            _auditLog?.Record(authenticatedSessionId, AuditEventCategory.OverviewRefreshed, succeeded: true);
        }

        return updated;
    }

    public long BeginRefresh(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return 0;
        }

        var now = _timeProvider.GetUtcNow();
        var expiredNow = false;
        long nextSeq = 0;

        lock (_sync)
        {
            if (!_sessions.TryGetValue(sessionId, out var record))
            {
                return 0;
            }

            expiredNow = RefreshExpiredStateLocked(record, now);
            if (!expiredNow && record.State == SessionState.Connected)
            {
                record.IssuedRefreshSequence++;
                nextSeq = record.IssuedRefreshSequence;
            }
        }

        if (expiredNow)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }

        return nextSeq;
    }

    public bool MarkTemporarilyOffline(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        var markedOffline = false;
        var expiredNow = false;

        lock (_sync)
        {
            if (!_sessions.TryGetValue(sessionId, out var record))
            {
                return false;
            }

            expiredNow = RefreshExpiredStateLocked(record, now);
            if (!expiredNow && record.State == SessionState.Connected)
            {
                record.State = SessionState.TemporarilyOffline;
                record.OfflineSinceUtc = now;
                markedOffline = true;
            }
        }

        if (expiredNow)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }
        else if (markedOffline)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionTemporarilyOffline, succeeded: true);
        }

        return markedOffline;
    }

    public bool EndSession(string sessionId, SessionEndReason reason)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        var ended = false;

        lock (_sync)
        {
            if (_sessions.TryGetValue(sessionId, out var record) && record.State != SessionState.Ended)
            {
                record.State = SessionState.Ended;
                record.EndReason = reason;
                record.ResumeTokenHash = null;
                ended = true;
            }
        }

        if (ended)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionEnded, succeeded: true);
        }

        return ended;
    }

    public bool SetLocalNote(string sessionId, string? localNote)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        lock (_sync)
        {
            if (!_sessions.TryGetValue(sessionId, out var record))
            {
                return false;
            }

            record.LocalNote = string.IsNullOrWhiteSpace(localNote) ? null : localNote.Trim();
            return true;
        }
    }

    public void StopAll()
    {
        PairingCodeStore.RevokeAll();

        var endedIds = new List<string>();
        lock (_sync)
        {
            _stopped = true;
            foreach (var record in _sessions.Values)
            {
                if (record.State != SessionState.Ended)
                {
                    record.State = SessionState.Ended;
                    record.EndReason = SessionEndReason.ServerStopped;
                    record.ResumeTokenHash = null;
                    endedIds.Add(record.SessionId);
                }
            }
        }

        foreach (var id in endedIds)
        {
            _auditLog?.Record(id, AuditEventCategory.SessionEnded, succeeded: true);
        }
    }

    public void ResetForStart()
    {
        lock (_sync)
        {
            _stopped = false;
        }
    }

    public DeviceSessionSnapshot? GetSession(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        var expiredNow = false;
        DeviceSessionSnapshot? snapshot = null;

        lock (_sync)
        {
            if (_sessions.TryGetValue(sessionId, out var record))
            {
                expiredNow = RefreshExpiredStateLocked(record, now);
                snapshot = record.ToSnapshot();
            }
        }

        if (expiredNow)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }

        return snapshot;
    }

    public IReadOnlyList<DeviceSessionSnapshot> GetVisibleSessions()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var visible = new List<DeviceSessionSnapshot>();

        lock (_sync)
        {
            foreach (var record in _sessions.Values)
            {
                if (RefreshExpiredStateLocked(record, now))
                {
                    expiredIds.Add(record.SessionId);
                }

                if (record.State is SessionState.Connected or SessionState.TemporarilyOffline)
                {
                    visible.Add(record.ToSnapshot());
                }
            }
        }

        foreach (var id in expiredIds)
        {
            _auditLog?.Record(id, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }

        return visible;
    }

    public int GetOnlineCount()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var count = 0;

        lock (_sync)
        {
            foreach (var record in _sessions.Values)
            {
                if (RefreshExpiredStateLocked(record, now))
                {
                    expiredIds.Add(record.SessionId);
                }

                if (record.State == SessionState.Connected)
                {
                    count++;
                }
            }
        }

        foreach (var id in expiredIds)
        {
            _auditLog?.Record(id, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }

        return count;
    }

    private bool RefreshExpiredStateLocked(SessionRecord record, DateTimeOffset now)
    {
        if (record.State == SessionState.Ended)
        {
            return false;
        }

        if (now >= record.ExpiresAtUtc)
        {
            record.State = SessionState.Ended;
            record.EndReason = SessionEndReason.SessionExpired;
            record.ResumeTokenHash = null;
            return true;
        }

        if (record.State == SessionState.TemporarilyOffline
            && record.OfflineSinceUtc is DateTimeOffset offlineSince
            && now >= offlineSince.Add(Options.DisconnectGracePeriod))
        {
            record.State = SessionState.Ended;
            record.EndReason = SessionEndReason.GracePeriodExpired;
            record.ResumeTokenHash = null;
            return true;
        }

        return false;
    }

    private static SessionAuthResult ResumeRejected() =>
        new(
            Succeeded: false,
            SessionId: null,
            ResumeToken: null,
            SessionExpiresAtUtc: null,
            ErrorCategory: SafeErrorCategory.AuthenticationRejected,
            SafeMessage: GenericResumeFailureMessage);

    private static string GenerateResumeToken()
        => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static byte[] HashToken(string token)
        => SHA256.HashData(Encoding.UTF8.GetBytes(token));

    private sealed class SessionRecord
    {
        public SessionRecord(
            string sessionId,
            string deviceId,
            string computerName,
            string remoteAddress,
            DateTimeOffset connectedAtUtc,
            DateTimeOffset expiresAtUtc,
            byte[] resumeTokenHash)
        {
            SessionId = sessionId;
            DeviceId = deviceId;
            ComputerName = computerName;
            RemoteAddress = remoteAddress;
            ConnectedAtUtc = connectedAtUtc;
            LastSeenAtUtc = connectedAtUtc;
            ExpiresAtUtc = expiresAtUtc;
            ResumeTokenHash = resumeTokenHash;
            State = SessionState.Connected;
        }

        public string SessionId { get; }
        public string DeviceId { get; }
        public string ComputerName { get; set; }
        public string RemoteAddress { get; set; }
        public DateTimeOffset ConnectedAtUtc { get; }
        public DateTimeOffset LastSeenAtUtc { get; set; }
        public DateTimeOffset ExpiresAtUtc { get; }
        public DateTimeOffset? OfflineSinceUtc { get; set; }
        public SessionState State { get; set; }
        public SessionEndReason EndReason { get; set; }
        public string? LocalNote { get; set; }
        public SystemOverview? LatestOverview { get; set; }
        public DateTimeOffset? LastReceivedAtUtc { get; set; }
        public long IssuedRefreshSequence { get; set; }
        public long AppliedRefreshSequence { get; set; }
        public byte[]? ResumeTokenHash { get; set; }

        public DeviceSessionSnapshot ToSnapshot() =>
            new(
                SessionId: SessionId,
                DeviceId: DeviceId,
                ComputerName: ComputerName,
                RemoteAddress: RemoteAddress,
                ReadOnlyScope: DefaultReadOnlyScope,
                ConnectedAtUtc: ConnectedAtUtc,
                LastSeenAtUtc: LastSeenAtUtc,
                ExpiresAtUtc: ExpiresAtUtc,
                OfflineSinceUtc: OfflineSinceUtc,
                State: State,
                EndReason: EndReason,
                LocalNote: LocalNote,
                LatestOverview: LatestOverview,
                LastReceivedAtUtc: LastReceivedAtUtc,
                RefreshSequence: AppliedRefreshSequence);
    }
}

public sealed class DeviceSelectionGuard
{
    private readonly object _sync = new();
    private readonly Dictionary<string, long> _latestSequenceBySession = new(StringComparer.Ordinal);
    private readonly HashSet<string> _disconnectedSessions = new(StringComparer.Ordinal);
    private string? _selectedSessionId;

    public string? SelectedSessionId
    {
        get
        {
            lock (_sync)
            {
                return _selectedSessionId;
            }
        }
    }

    public void Select(string? sessionId)
    {
        lock (_sync)
        {
            _selectedSessionId = string.IsNullOrWhiteSpace(sessionId) ? null : sessionId.Trim();
        }
    }

    public void NotifyDisconnected(string sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return;
        }

        lock (_sync)
        {
            _disconnectedSessions.Add(sessionId);
            _latestSequenceBySession.Remove(sessionId);
        }
    }

    public long RecordRefreshRequest(string sessionId, long sequence)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            throw new ArgumentException("Session ID is required.", nameof(sessionId));
        }

        lock (_sync)
        {
            _disconnectedSessions.Remove(sessionId);
            if (_latestSequenceBySession.TryGetValue(sessionId, out var existing))
            {
                var updated = Math.Max(existing, sequence);
                _latestSequenceBySession[sessionId] = updated;
                return updated;
            }

            _latestSequenceBySession[sessionId] = sequence;
            return sequence;
        }
    }

    public bool ShouldApplyResponse(string responseSessionId, long responseSequence)
    {
        if (string.IsNullOrWhiteSpace(responseSessionId))
        {
            return false;
        }

        lock (_sync)
        {
            if (!string.Equals(_selectedSessionId, responseSessionId, StringComparison.Ordinal))
            {
                return false;
            }

            if (_disconnectedSessions.Contains(responseSessionId))
            {
                return false;
            }

            if (_latestSequenceBySession.TryGetValue(responseSessionId, out var expectedMin))
            {
                return responseSequence >= expectedMin;
            }

            return true;
        }
    }
}
