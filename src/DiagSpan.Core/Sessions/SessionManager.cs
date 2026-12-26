using System.Security.Cryptography;
using System.Text;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Storage;

namespace DiagSpan.Core.Sessions;

public enum SessionState
{
    Disconnected = 0,
    Authenticating = 1,
    AwaitingApproval = 2,
    Connected = 3,
    TemporarilyOffline = 4,
    Ended = 5,
}

public enum SessionEndReason
{
    None = 0,
    ClientDisconnected = 1,
    ServerDisconnected = 2,
    ServerRevoked = 3,
    SessionExpired = 4,
    GracePeriodExpired = 5,
    ServerStopped = 6,
    ProtocolViolation = 7,
    AuthenticationFailed = 8,
}

public sealed record ApprovalOptions
{
    public TimeSpan ApprovalTimeout { get; init; } = TimeSpan.FromSeconds(60);
    public int MaxConcurrentPending { get; init; } = 16;
    public int MaxRequestsPerKeyInWindow { get; init; } = 5;
    public TimeSpan RateLimitWindow { get; init; } = TimeSpan.FromMinutes(1);
}

public sealed record SessionOptions
{
    public TimeSpan SessionLifetime { get; init; } = TimeSpan.FromHours(2);
    public TimeSpan DisconnectGracePeriod { get; init; } = TimeSpan.FromSeconds(45);
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(15);
}

public sealed record PendingApprovalSnapshot(
    string RequestId,
    string ClientKeyId,
    string RemoteAddress,
    string ClientVersion,
    DateTimeOffset RequestedAtUtc,
    DateTimeOffset ExpiresAtUtc);

public sealed record DeviceSessionSnapshot(
    string SessionId,
    string ClientKeyId,
    string ComputerName,
    string? FriendlyName,
    string RemoteAddress,
    string ClientVersion,
    string ReadOnlyScope,
    DateTimeOffset FirstApprovedAtUtc,
    DateTimeOffset ConnectedAtUtc,
    DateTimeOffset LastSeenAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? OfflineSinceUtc,
    SessionState State,
    SessionEndReason EndReason,
    SystemOverview? LatestOverview,
    DateTimeOffset? LastReceivedAtUtc,
    long RefreshSequence,
    long ConnectionGeneration = 0)
{
    public string DisplayName => !string.IsNullOrWhiteSpace(FriendlyName)
        ? FriendlyName
        : ComputerName;
}

public sealed record ManagedDeviceSnapshot(
    string ClientKeyId,
    string ComputerName,
    string? FriendlyName,
    string LastIp,
    string ClientVersion,
    DateTimeOffset FirstApprovedAtUtc,
    DateTimeOffset LastSeenAtUtc,
    SessionState State,
    string? ActiveSessionId,
    DateTimeOffset? ConnectedAtUtc,
    SystemOverview? LatestOverview,
    DateTimeOffset? LastReceivedAtUtc)
{
    public string DisplayName => !string.IsNullOrWhiteSpace(FriendlyName)
        ? FriendlyName
        : ComputerName;

    public bool IsOnline => State == SessionState.Connected;
}

public sealed record SessionAuthResult(
    bool Succeeded,
    string? SessionId,
    string? ResumeToken,
    DateTimeOffset? SessionExpiresAtUtc,
    SafeErrorCategory ErrorCategory,
    string SafeMessage);

public sealed record RevocationResult(
    bool DeletedFromStore,
    IReadOnlyList<string> EndedSessionIds,
    IReadOnlyList<string> CancelledRequestIds);

public sealed record CleanupResult(
    IReadOnlyList<string> ExpiredSessionIds,
    IReadOnlyList<string> TimedOutRequestIds);

public sealed record PreparedPendingApproval(
    string RequestId,
    string ClientKeyId,
    string RemoteAddress,
    string ClientVersion,
    string SessionId,
    string ResumeToken,
    DateTimeOffset ApprovedAtUtc,
    DateTimeOffset SessionExpiresAtUtc);

public sealed record PreparedTrustedConnect(
    string ClientKeyId,
    string RemoteAddress,
    string ClientVersion,
    string SessionId,
    string ResumeToken,
    DateTimeOffset ConnectedAtUtc,
    DateTimeOffset SessionExpiresAtUtc);

public sealed class SessionManager
{
    public const string DefaultReadOnlyScope = "BasicOverview";
    public const string GenericAuthFailureMessage = "Connection was not authorized.";
    public const string GenericResumeFailureMessage = "Session cannot be resumed. Please reconnect.";
    public const string DuplicateIdentityMessage = "An active connection for this device identity already exists.";
    public const string RateLimitedMessage = "Too many approval requests. Please wait before trying again.";

    private readonly object _sync = new();
    private readonly Dictionary<string, SessionRecord> _sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PendingApprovalRecord> _pendingById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> _approvalAttemptsByKey = new(StringComparer.Ordinal);
    private readonly Dictionary<string, SystemOverview> _lastOverviewByKey = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _lastReceivedByKey = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly BoundedAuditLog? _auditLog;
    private bool _stopped;

    public SessionManager(
        ITrustedDeviceStore trustedDeviceStore,
        SessionOptions? options = null,
        ApprovalOptions? approvalOptions = null,
        TimeProvider? timeProvider = null,
        BoundedAuditLog? auditLog = null)
    {
        TrustedDeviceStore = trustedDeviceStore ?? throw new ArgumentNullException(nameof(trustedDeviceStore));
        Options = options ?? new SessionOptions();
        ApprovalOptions = approvalOptions ?? new ApprovalOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _auditLog = auditLog;
    }

    public ITrustedDeviceStore TrustedDeviceStore { get; }
    public SessionOptions Options { get; }
    public ApprovalOptions ApprovalOptions { get; }

    public bool IsTrusted(string clientKeyId)
        => !string.IsNullOrWhiteSpace(clientKeyId) && TrustedDeviceStore.IsTrusted(clientKeyId);

    public SessionAuthResult TryConnectTrusted(
        string authenticatedClientKeyId,
        string remoteAddress,
        string clientVersion)
    {
        var prepared = TryPrepareTrustedConnect(authenticatedClientKeyId, remoteAddress, clientVersion, out var failure);
        if (prepared is null)
        {
            return failure!;
        }

        return CommitPreparedTrustedConnect(prepared);
    }

    /// <summary>
    /// Validates a trusted device connection and generates credentials WITHOUT occupying an active session slot
    /// until encrypted client liveness confirmation (<c>ConnectConfirm</c>) succeeds.
    /// </summary>
    public PreparedTrustedConnect? TryPrepareTrustedConnect(
        string authenticatedClientKeyId,
        string remoteAddress,
        string clientVersion,
        out SessionAuthResult? failure)
    {
        failure = null;
        if (string.IsNullOrWhiteSpace(authenticatedClientKeyId))
        {
            failure = AuthFailed(SafeErrorCategory.InvalidClientCertificate, GenericAuthFailureMessage);
            return null;
        }

        var keyId = NormalizeKeyId(authenticatedClientKeyId);
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        PreparedTrustedConnect? prepared = null;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (_stopped)
            {
                failure = AuthFailed(SafeErrorCategory.SessionEnded, GenericAuthFailureMessage);
            }
            else
            {
                var trusted = TrustedDeviceStore.GetByKeyId(keyId);
                if (trusted is null)
                {
                    failure = AuthFailed(SafeErrorCategory.AuthenticationRejected, GenericAuthFailureMessage);
                }
                else if (HasActiveConnectedSessionLocked(keyId))
                {
                    failure = AuthFailed(SafeErrorCategory.DuplicateIdentityActive, DuplicateIdentityMessage);
                }
                else
                {
                    var safeIp = string.IsNullOrWhiteSpace(remoteAddress) ? "unknown" : remoteAddress.Trim();
                    var safeVersion = string.IsNullOrWhiteSpace(clientVersion) ? trusted.ClientVersion : clientVersion.Trim();
                    var sessionId = $"sess-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12))}";
                    var resumeToken = GenerateResumeToken();
                    var expiresAt = now.Add(Options.SessionLifetime);

                    prepared = new PreparedTrustedConnect(
                        ClientKeyId: keyId,
                        RemoteAddress: safeIp,
                        ClientVersion: safeVersion,
                        SessionId: sessionId,
                        ResumeToken: resumeToken,
                        ConnectedAtUtc: now,
                        SessionExpiresAtUtc: expiresAt);
                }
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        if (prepared is null && failure is not null)
        {
            _auditLog?.Record(SpkiFingerprint.ShortId(keyId), AuditEventCategory.AuthenticationFailed, succeeded: false, failure.ErrorCategory);
        }

        return prepared;
    }

    public SessionAuthResult CommitPreparedTrustedConnect(PreparedTrustedConnect prepared)
    {
        ArgumentNullException.ThrowIfNull(prepared);

        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        SessionAuthResult result;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (_stopped)
            {
                result = AuthFailed(SafeErrorCategory.SessionEnded, GenericAuthFailureMessage);
            }
            else
            {
                var trusted = TrustedDeviceStore.GetByKeyId(prepared.ClientKeyId);
                if (trusted is null)
                {
                    result = AuthFailed(SafeErrorCategory.AuthenticationRejected, GenericAuthFailureMessage);
                }
                else if (HasActiveConnectedSessionLocked(prepared.ClientKeyId))
                {
                    result = AuthFailed(SafeErrorCategory.DuplicateIdentityActive, DuplicateIdentityMessage);
                }
                else
                {
                    EndOfflineSessionsForKeyLocked(prepared.ClientKeyId, SessionEndReason.ClientDisconnected);
                    TrustedDeviceStore.UpdateDeviceMetadata(prepared.ClientKeyId, computerName: null, prepared.RemoteAddress, prepared.ClientVersion, now);
                    trusted = TrustedDeviceStore.GetByKeyId(prepared.ClientKeyId) ?? trusted;

                    var record = new SessionRecord(
                        sessionId: prepared.SessionId,
                        clientKeyId: trusted.ClientKeyId,
                        computerName: trusted.ComputerName,
                        friendlyName: trusted.FriendlyName,
                        remoteAddress: prepared.RemoteAddress,
                        clientVersion: prepared.ClientVersion,
                        firstApprovedAtUtc: trusted.FirstApprovedAtUtc,
                        connectedAtUtc: prepared.ConnectedAtUtc,
                        expiresAtUtc: prepared.SessionExpiresAtUtc,
                        resumeTokenHash: HashToken(prepared.ResumeToken));

                    _sessions[prepared.SessionId] = record;

                    result = new SessionAuthResult(
                        Succeeded: true,
                        SessionId: prepared.SessionId,
                        ResumeToken: prepared.ResumeToken,
                        SessionExpiresAtUtc: prepared.SessionExpiresAtUtc,
                        ErrorCategory: SafeErrorCategory.None,
                        SafeMessage: string.Empty);
                }
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);

        if (result.Succeeded && result.SessionId is not null)
        {
            _auditLog?.Record(result.SessionId, AuditEventCategory.AuthenticationSucceeded, succeeded: true);
        }
        else
        {
            _auditLog?.Record(SpkiFingerprint.ShortId(prepared.ClientKeyId), AuditEventCategory.AuthenticationFailed, succeeded: false, result.ErrorCategory);
        }

        return result;
    }

    public bool TryCreatePendingApproval(
        string authenticatedClientKeyId,
        string remoteAddress,
        string clientVersion,
        out PendingApprovalSnapshot? pending,
        out SafeErrorCategory errorCategory)
    {
        pending = null;
        if (string.IsNullOrWhiteSpace(authenticatedClientKeyId))
        {
            errorCategory = SafeErrorCategory.InvalidClientCertificate;
            return false;
        }

        var keyId = NormalizeKeyId(authenticatedClientKeyId);
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (_stopped)
            {
                errorCategory = SafeErrorCategory.SessionEnded;
                goto Done;
            }

            if (HasActiveConnectedSessionLocked(keyId) || HasPendingForKeyLocked(keyId))
            {
                errorCategory = SafeErrorCategory.DuplicateIdentityActive;
                goto Done;
            }

            if (_pendingById.Count >= ApprovalOptions.MaxConcurrentPending)
            {
                errorCategory = SafeErrorCategory.RateLimited;
                goto Done;
            }

            if (!TryRecordApprovalAttemptLocked(keyId, now))
            {
                errorCategory = SafeErrorCategory.RateLimited;
                goto Done;
            }

            var requestId = $"req-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
            var safeIp = string.IsNullOrWhiteSpace(remoteAddress) ? "unknown" : remoteAddress.Trim();
            var safeVersion = string.IsNullOrWhiteSpace(clientVersion) ? "0.0.0" : clientVersion.Trim();
            var expiresAt = now.Add(ApprovalOptions.ApprovalTimeout);

            var record = new PendingApprovalRecord(
                requestId,
                keyId,
                safeIp,
                safeVersion,
                now,
                expiresAt);

            _pendingById[requestId] = record;
            pending = record.ToSnapshot();
            errorCategory = SafeErrorCategory.None;
        }

    Done:
        EmitCleanupAudits(expiredIds, timedOutRequests);

        if (pending is not null)
        {
            _auditLog?.Record(pending.RequestId, AuditEventCategory.ApprovalRequested, succeeded: true);
            return true;
        }

        _auditLog?.Record(SpkiFingerprint.ShortId(keyId), AuditEventCategory.ApprovalRequested, succeeded: false, errorCategory);
        return false;
    }

    public SessionAuthResult TryApprovePending(string requestId)
    {
        var prepared = TryPreparePendingApproval(requestId, out var failure);
        if (prepared is null)
        {
            return failure!;
        }

        return CommitPreparedApproval(prepared);
    }

    /// <summary>
    /// Validates a pending approval and prepares session credentials WITHOUT persisting trust to SQLite yet.
    /// Call <see cref="CommitPreparedApproval"/> only after client liveness is confirmed over the encrypted TLS stream.
    /// </summary>
    public PreparedPendingApproval? TryPreparePendingApproval(string requestId, out SessionAuthResult? failure)
    {
        failure = null;
        if (string.IsNullOrWhiteSpace(requestId))
        {
            failure = AuthFailed(SafeErrorCategory.ApprovalCancelled, GenericAuthFailureMessage);
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        PreparedPendingApproval? prepared = null;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (_stopped)
            {
                failure = AuthFailed(SafeErrorCategory.SessionEnded, GenericAuthFailureMessage);
            }
            else if (!_pendingById.TryGetValue(requestId, out var pending))
            {
                failure = AuthFailed(SafeErrorCategory.ApprovalCancelled, "Approval request is no longer active.");
            }
            else if (now >= pending.ExpiresAtUtc)
            {
                _pendingById.Remove(requestId);
                failure = AuthFailed(SafeErrorCategory.ApprovalTimedOut, "Approval request expired.");
            }
            else if (HasActiveConnectedSessionLocked(pending.ClientKeyId))
            {
                failure = AuthFailed(SafeErrorCategory.DuplicateIdentityActive, DuplicateIdentityMessage);
            }
            else
            {
                var sessionId = $"sess-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12))}";
                var resumeToken = GenerateResumeToken();
                var expiresAt = now.Add(Options.SessionLifetime);

                prepared = new PreparedPendingApproval(
                    RequestId: pending.RequestId,
                    ClientKeyId: pending.ClientKeyId,
                    RemoteAddress: pending.RemoteAddress,
                    ClientVersion: pending.ClientVersion,
                    SessionId: sessionId,
                    ResumeToken: resumeToken,
                    ApprovedAtUtc: now,
                    SessionExpiresAtUtc: expiresAt);
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        if (prepared is null && failure is not null)
        {
            _auditLog?.Record(requestId, AuditEventCategory.ApprovalApproved, succeeded: false, failure.ErrorCategory);
        }

        return prepared;
    }

    /// <summary>
    /// Atomically persists a previously prepared approval into SQLite and registers the live session.
    /// </summary>
    public SessionAuthResult CommitPreparedApproval(PreparedPendingApproval prepared)
    {
        ArgumentNullException.ThrowIfNull(prepared);

        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        SessionAuthResult result;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (_stopped)
            {
                _pendingById.Remove(prepared.RequestId);
                result = AuthFailed(SafeErrorCategory.SessionEnded, GenericAuthFailureMessage);
            }
            else if (!_pendingById.Remove(prepared.RequestId, out var pending))
            {
                result = AuthFailed(SafeErrorCategory.ApprovalCancelled, "Approval request is no longer active.");
            }
            else if (now >= pending.ExpiresAtUtc)
            {
                result = AuthFailed(SafeErrorCategory.ApprovalTimedOut, "Approval request expired.");
            }
            else if (HasActiveConnectedSessionLocked(prepared.ClientKeyId))
            {
                result = AuthFailed(SafeErrorCategory.DuplicateIdentityActive, DuplicateIdentityMessage);
            }
            else
            {
                var initialName = SpkiFingerprint.ShortId(prepared.ClientKeyId);
                var trusted = TrustedDeviceStore.UpsertApprovedDevice(
                    prepared.ClientKeyId,
                    initialName,
                    prepared.RemoteAddress,
                    prepared.ClientVersion,
                    prepared.ApprovedAtUtc);

                var record = new SessionRecord(
                    sessionId: prepared.SessionId,
                    clientKeyId: trusted.ClientKeyId,
                    computerName: trusted.ComputerName,
                    friendlyName: trusted.FriendlyName,
                    remoteAddress: prepared.RemoteAddress,
                    clientVersion: prepared.ClientVersion,
                    firstApprovedAtUtc: trusted.FirstApprovedAtUtc,
                    connectedAtUtc: prepared.ApprovedAtUtc,
                    expiresAtUtc: prepared.SessionExpiresAtUtc,
                    resumeTokenHash: HashToken(prepared.ResumeToken));

                _sessions[prepared.SessionId] = record;

                result = new SessionAuthResult(
                    Succeeded: true,
                    SessionId: prepared.SessionId,
                    ResumeToken: prepared.ResumeToken,
                    SessionExpiresAtUtc: prepared.SessionExpiresAtUtc,
                    ErrorCategory: SafeErrorCategory.None,
                    SafeMessage: string.Empty);
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);

        if (result.Succeeded && result.SessionId is not null)
        {
            _auditLog?.Record(prepared.RequestId, AuditEventCategory.ApprovalApproved, succeeded: true);
            _auditLog?.Record(result.SessionId, AuditEventCategory.AuthenticationSucceeded, succeeded: true);
        }
        else
        {
            _auditLog?.Record(prepared.RequestId, AuditEventCategory.ApprovalApproved, succeeded: false, result.ErrorCategory);
        }

        return result;
    }

    public bool RejectPending(string requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return false;
        }

        bool removed;
        lock (_sync)
        {
            removed = _pendingById.Remove(requestId);
        }

        if (removed)
        {
            _auditLog?.Record(requestId, AuditEventCategory.ApprovalRejected, succeeded: true, SafeErrorCategory.ApprovalRejected);
        }

        return removed;
    }

    public bool CancelPending(string requestId, bool timedOut = false)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return false;
        }

        bool removed;
        lock (_sync)
        {
            removed = _pendingById.Remove(requestId);
        }

        if (removed)
        {
            _auditLog?.Record(
                requestId,
                timedOut ? AuditEventCategory.ApprovalTimedOut : AuditEventCategory.ApprovalCancelled,
                succeeded: true,
                timedOut ? SafeErrorCategory.ApprovalTimedOut : SafeErrorCategory.ApprovalCancelled);
        }

        return removed;
    }

    public IReadOnlyList<PendingApprovalSnapshot> GetPendingApprovals()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        List<PendingApprovalSnapshot> list;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            list = _pendingById.Values
                .OrderBy(p => p.RequestedAtUtc)
                .Select(p => p.ToSnapshot())
                .ToList();
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        return list;
    }

    public SessionAuthResult TryResume(
        string authenticatedClientKeyId,
        string sessionId,
        string resumeToken,
        string remoteAddress)
    {
        if (string.IsNullOrWhiteSpace(authenticatedClientKeyId)
            || string.IsNullOrWhiteSpace(sessionId)
            || string.IsNullOrWhiteSpace(resumeToken))
        {
            _auditLog?.Record("resume-attempt", AuditEventCategory.SessionResumeFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
            return ResumeRejected();
        }

        var keyId = NormalizeKeyId(authenticatedClientKeyId);
        var now = _timeProvider.GetUtcNow();
        var candidateHash = HashToken(resumeToken);
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        string? rotatedToken = null;
        DateTimeOffset expiresAt = default;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (_stopped
                || !TrustedDeviceStore.IsTrusted(keyId)
                || !_sessions.TryGetValue(sessionId, out var record))
            {
                goto Rejected;
            }

            // Strictly bind resume token to both the session and the mTLS-verified device key,
            // and never allow concurrent overwrite of an already-connected session.
            var keyMatches = string.Equals(record.ClientKeyId, keyId, StringComparison.Ordinal);
            var canResumeState = record.State == SessionState.TemporarilyOffline;
            var tokenMatches = record.ResumeTokenHash is not null
                && CryptographicOperations.FixedTimeEquals(record.ResumeTokenHash, candidateHash);

            if (keyMatches && canResumeState && tokenMatches && now < record.ExpiresAtUtc)
            {
                rotatedToken = GenerateResumeToken();
                record.ResumeTokenHash = HashToken(rotatedToken);
                record.State = SessionState.Connected;
                record.OfflineSinceUtc = null;
                record.LastSeenAtUtc = now;
                record.ConnectionGeneration++;
                ClearSensitiveDetailsLocked(record);
                if (!string.IsNullOrWhiteSpace(remoteAddress))
                {
                    record.RemoteAddress = remoteAddress.Trim();
                }

                TrustedDeviceStore.UpdateDeviceMetadata(keyId, null, record.RemoteAddress, null, now);
                expiresAt = record.ExpiresAtUtc;
            }
        }

    Rejected:
        EmitCleanupAudits(expiredIds, timedOutRequests);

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
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);

            if (!_sessions.TryGetValue(authenticatedSessionId, out var record))
            {
                goto Done;
            }

            if (record.State == SessionState.Connected
                && refreshSequence >= record.AppliedRefreshSequence)
            {
                // Enforce identity ownership strictly from the mTLS-verified ClientKeyId; ignore spoofed payload IDs.
                var normalizedOverview = overview with { DeviceId = record.ClientKeyId };
                record.LatestOverview = normalizedOverview;
                record.LastReceivedAtUtc = now;
                record.LastSeenAtUtc = now;
                record.AppliedRefreshSequence = Math.Max(record.AppliedRefreshSequence, refreshSequence);
                record.IssuedRefreshSequence = Math.Max(record.IssuedRefreshSequence, refreshSequence);
                record.ClientVersion = string.IsNullOrWhiteSpace(normalizedOverview.ClientVersion)
                    ? record.ClientVersion
                    : normalizedOverview.ClientVersion.Trim();

                string? realComputerName = null;
                if (normalizedOverview.ComputerName.IsAvailable && !string.IsNullOrWhiteSpace(normalizedOverview.ComputerName.Value))
                {
                    realComputerName = normalizedOverview.ComputerName.Value.Trim();
                    record.ComputerName = realComputerName;
                }

                _lastOverviewByKey[record.ClientKeyId] = normalizedOverview with { Details = null };
                _lastReceivedByKey[record.ClientKeyId] = now;

                TrustedDeviceStore.UpdateDeviceMetadata(
                    record.ClientKeyId,
                    realComputerName,
                    record.RemoteAddress,
                    record.ClientVersion,
                    now);

                updated = true;
            }
        }

    Done:
        EmitCleanupAudits(expiredIds, timedOutRequests);
        if (updated)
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
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        long nextSeq = 0;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            if (_sessions.TryGetValue(sessionId, out var record) && record.State == SessionState.Connected)
            {
                record.IssuedRefreshSequence++;
                nextSeq = record.IssuedRefreshSequence;
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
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
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            if (_sessions.TryGetValue(sessionId, out var record) && record.State == SessionState.Connected)
            {
                record.State = SessionState.TemporarilyOffline;
                record.OfflineSinceUtc = now;
                ClearSensitiveDetailsLocked(record);
                markedOffline = true;
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        if (markedOffline)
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
                ClearSensitiveDetailsLocked(record);
                ended = true;
            }
        }

        if (ended)
        {
            _auditLog?.Record(sessionId, AuditEventCategory.SessionEnded, succeeded: true);
        }

        return ended;
    }

    public RevocationResult RevokeAndDeleteDevice(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return new RevocationResult(false, Array.Empty<string>(), Array.Empty<string>());
        }

        var keyId = NormalizeKeyId(clientKeyId);
        var endedSessionIds = new List<string>();
        var cancelledRequestIds = new List<string>();
        bool deleted;

        lock (_sync)
        {
            deleted = TrustedDeviceStore.Delete(keyId);
            _lastOverviewByKey.Remove(keyId);
            _lastReceivedByKey.Remove(keyId);

            foreach (var record in _sessions.Values)
            {
                if (string.Equals(record.ClientKeyId, keyId, StringComparison.Ordinal))
                {
                    ClearSensitiveDetailsLocked(record);
                    if (record.State != SessionState.Ended)
                    {
                        record.State = SessionState.Ended;
                        record.EndReason = SessionEndReason.ServerRevoked;
                        record.ResumeTokenHash = null;
                        endedSessionIds.Add(record.SessionId);
                    }
                }
            }

            foreach (var pending in _pendingById.Values
                .Where(p => string.Equals(p.ClientKeyId, keyId, StringComparison.Ordinal))
                .ToList())
            {
                _pendingById.Remove(pending.RequestId);
                cancelledRequestIds.Add(pending.RequestId);
            }
        }

        if (deleted || endedSessionIds.Count > 0)
        {
            _auditLog?.Record(SpkiFingerprint.ShortId(keyId), AuditEventCategory.DeviceTrustRevoked, succeeded: true);
        }

        foreach (var id in endedSessionIds)
        {
            _auditLog?.Record(id, AuditEventCategory.SessionEnded, succeeded: true);
        }

        return new RevocationResult(deleted, endedSessionIds, cancelledRequestIds);
    }

    public bool UpdateFriendlyName(string clientKeyId, string? friendlyName)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var keyId = NormalizeKeyId(clientKeyId);
        var normalizedNote = string.IsNullOrWhiteSpace(friendlyName) ? null : friendlyName.Trim();
        bool updated;

        lock (_sync)
        {
            updated = TrustedDeviceStore.UpdateFriendlyName(keyId, normalizedNote);
            if (updated)
            {
                foreach (var record in _sessions.Values)
                {
                    if (string.Equals(record.ClientKeyId, keyId, StringComparison.Ordinal))
                    {
                        record.FriendlyName = normalizedNote;
                    }
                }
            }
        }

        if (updated)
        {
            _auditLog?.Record(SpkiFingerprint.ShortId(keyId), AuditEventCategory.FriendlyNameUpdated, succeeded: true);
        }

        return updated;
    }

    public CleanupResult CleanupExpired()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        return new CleanupResult(expiredIds, timedOutRequests);
    }

    public void StopAll()
    {
        var endedIds = new List<string>();
        var cancelledRequests = new List<string>();

        lock (_sync)
        {
            _stopped = true;
            foreach (var req in _pendingById.Keys.ToList())
            {
                cancelledRequests.Add(req);
            }

            _pendingById.Clear();

            foreach (var record in _sessions.Values)
            {
                ClearSensitiveDetailsLocked(record);
                if (record.State != SessionState.Ended)
                {
                    record.State = SessionState.Ended;
                    record.EndReason = SessionEndReason.ServerStopped;
                    record.ResumeTokenHash = null;
                    endedIds.Add(record.SessionId);
                }
            }
        }

        foreach (var reqId in cancelledRequests)
        {
            _auditLog?.Record(reqId, AuditEventCategory.ApprovalCancelled, succeeded: true, SafeErrorCategory.SessionEnded);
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
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        DeviceSessionSnapshot? snapshot = null;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            if (_sessions.TryGetValue(sessionId, out var record))
            {
                snapshot = record.ToSnapshot();
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        return snapshot;
    }

    public IReadOnlyList<DeviceSessionSnapshot> GetVisibleSessions()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        var visible = new List<DeviceSessionSnapshot>();

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            foreach (var record in _sessions.Values)
            {
                if (record.State is SessionState.Connected or SessionState.TemporarilyOffline)
                {
                    visible.Add(record.ToSnapshot());
                }
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        return visible;
    }

    public IReadOnlyList<ManagedDeviceSnapshot> GetAllManagedDevices()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        var list = new List<ManagedDeviceSnapshot>();

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            var trustedDevices = TrustedDeviceStore.GetAll();

            foreach (var device in trustedDevices)
            {
                var activeSession = _sessions.Values
                    .Where(s => string.Equals(s.ClientKeyId, device.ClientKeyId, StringComparison.Ordinal)
                        && s.State is SessionState.Connected or SessionState.TemporarilyOffline)
                    .OrderByDescending(s => s.ConnectedAtUtc)
                    .FirstOrDefault();

                var state = activeSession?.State ?? SessionState.Disconnected;
                var overview = activeSession?.LatestOverview
                    ?? (_lastOverviewByKey.TryGetValue(device.ClientKeyId, out var cached) ? cached : null);
                var receivedAt = activeSession?.LastReceivedAtUtc
                    ?? (_lastReceivedByKey.TryGetValue(device.ClientKeyId, out var rec) ? rec : null);

                list.Add(new ManagedDeviceSnapshot(
                    ClientKeyId: device.ClientKeyId,
                    ComputerName: device.ComputerName,
                    FriendlyName: device.FriendlyName,
                    LastIp: activeSession?.RemoteAddress ?? device.LastIp,
                    ClientVersion: activeSession?.ClientVersion ?? device.ClientVersion,
                    FirstApprovedAtUtc: device.FirstApprovedAtUtc,
                    LastSeenAtUtc: activeSession?.LastSeenAtUtc ?? device.LastSeenAtUtc,
                    State: state,
                    ActiveSessionId: activeSession?.SessionId,
                    ConnectedAtUtc: activeSession?.ConnectedAtUtc,
                    LatestOverview: overview,
                    LastReceivedAtUtc: receivedAt));
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        return list
            .OrderByDescending(d => d.State == SessionState.Connected)
            .ThenByDescending(d => d.State == SessionState.TemporarilyOffline)
            .ThenByDescending(d => d.LastSeenAtUtc)
            .ToList();
    }

    public int GetOnlineCount()
    {
        var now = _timeProvider.GetUtcNow();
        var expiredIds = new List<string>();
        var timedOutRequests = new List<string>();
        var count = 0;

        lock (_sync)
        {
            CleanupExpiredLocked(now, expiredIds, timedOutRequests);
            foreach (var record in _sessions.Values)
            {
                if (record.State == SessionState.Connected)
                {
                    count++;
                }
            }
        }

        EmitCleanupAudits(expiredIds, timedOutRequests);
        return count;
    }

    private SessionAuthResult CreateSessionLocked(
        TrustedDeviceRecord trusted,
        string remoteAddress,
        string clientVersion,
        DateTimeOffset now)
    {
        var sessionId = $"sess-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12))}";
        var resumeToken = GenerateResumeToken();
        var resumeTokenHash = HashToken(resumeToken);
        var expiresAt = now.Add(Options.SessionLifetime);

        var record = new SessionRecord(
            sessionId: sessionId,
            clientKeyId: trusted.ClientKeyId,
            computerName: trusted.ComputerName,
            friendlyName: trusted.FriendlyName,
            remoteAddress: remoteAddress,
            clientVersion: clientVersion,
            firstApprovedAtUtc: trusted.FirstApprovedAtUtc,
            connectedAtUtc: now,
            expiresAtUtc: expiresAt,
            resumeTokenHash: resumeTokenHash);

        _sessions[sessionId] = record;

        return new SessionAuthResult(
            Succeeded: true,
            SessionId: sessionId,
            ResumeToken: resumeToken,
            SessionExpiresAtUtc: expiresAt,
            ErrorCategory: SafeErrorCategory.None,
            SafeMessage: string.Empty);
    }

    private bool HasActiveConnectedSessionLocked(string clientKeyId) =>
        _sessions.Values.Any(s =>
            string.Equals(s.ClientKeyId, clientKeyId, StringComparison.Ordinal)
            && s.State == SessionState.Connected);

    private bool HasPendingForKeyLocked(string clientKeyId) =>
        _pendingById.Values.Any(p => string.Equals(p.ClientKeyId, clientKeyId, StringComparison.Ordinal));

    private void EndOfflineSessionsForKeyLocked(string clientKeyId, SessionEndReason reason)
    {
        foreach (var session in _sessions.Values)
        {
            if (string.Equals(session.ClientKeyId, clientKeyId, StringComparison.Ordinal)
                && session.State == SessionState.TemporarilyOffline)
            {
                session.State = SessionState.Ended;
                session.EndReason = reason;
                session.ResumeTokenHash = null;
                ClearSensitiveDetailsLocked(session);
            }
        }
    }

    private static void ClearSensitiveDetailsLocked(SessionRecord record)
    {
        if (record.LatestOverview?.Details is not null)
        {
            record.LatestOverview = record.LatestOverview with { Details = null };
        }
    }

    private bool TryRecordApprovalAttemptLocked(string clientKeyId, DateTimeOffset now)
    {
        if (!_approvalAttemptsByKey.TryGetValue(clientKeyId, out var queue))
        {
            queue = new Queue<DateTimeOffset>();
            _approvalAttemptsByKey[clientKeyId] = queue;
        }

        var cutoff = now - ApprovalOptions.RateLimitWindow;
        while (queue.Count > 0 && queue.Peek() <= cutoff)
        {
            queue.Dequeue();
        }

        if (queue.Count >= ApprovalOptions.MaxRequestsPerKeyInWindow)
        {
            return false;
        }

        queue.Enqueue(now);
        return true;
    }

    private void CleanupExpiredLocked(
        DateTimeOffset now,
        List<string> expiredSessionIds,
        List<string> timedOutRequestIds)
    {
        foreach (var pending in _pendingById.Values.Where(p => now >= p.ExpiresAtUtc).ToList())
        {
            _pendingById.Remove(pending.RequestId);
            timedOutRequestIds.Add(pending.RequestId);
        }

        foreach (var record in _sessions.Values)
        {
            if (record.State == SessionState.Ended)
            {
                continue;
            }

            if (now >= record.ExpiresAtUtc)
            {
                record.State = SessionState.Ended;
                record.EndReason = SessionEndReason.SessionExpired;
                record.ResumeTokenHash = null;
                ClearSensitiveDetailsLocked(record);
                expiredSessionIds.Add(record.SessionId);
                continue;
            }

            if (record.State == SessionState.TemporarilyOffline
                && record.OfflineSinceUtc is DateTimeOffset offlineSince
                && now >= offlineSince.Add(Options.DisconnectGracePeriod))
            {
                record.State = SessionState.Ended;
                record.EndReason = SessionEndReason.GracePeriodExpired;
                record.ResumeTokenHash = null;
                ClearSensitiveDetailsLocked(record);
                expiredSessionIds.Add(record.SessionId);
            }
        }

        // Prune empty rate-limit buckets periodically
        var rateCutoff = now - ApprovalOptions.RateLimitWindow;
        foreach (var (key, queue) in _approvalAttemptsByKey.ToList())
        {
            while (queue.Count > 0 && queue.Peek() <= rateCutoff)
            {
                queue.Dequeue();
            }

            if (queue.Count == 0)
            {
                _approvalAttemptsByKey.Remove(key);
            }
        }
    }

    private void EmitCleanupAudits(List<string> expiredSessionIds, List<string> timedOutRequestIds)
    {
        foreach (var reqId in timedOutRequestIds)
        {
            _auditLog?.Record(reqId, AuditEventCategory.ApprovalTimedOut, succeeded: true, SafeErrorCategory.ApprovalTimedOut);
        }

        foreach (var sessId in expiredSessionIds)
        {
            _auditLog?.Record(sessId, AuditEventCategory.SessionEnded, succeeded: true, SafeErrorCategory.SessionEnded);
        }
    }

    private static SessionAuthResult AuthFailed(SafeErrorCategory category, string message) =>
        new(
            Succeeded: false,
            SessionId: null,
            ResumeToken: null,
            SessionExpiresAtUtc: null,
            ErrorCategory: category,
            SafeMessage: message);

    private static SessionAuthResult ResumeRejected() =>
        AuthFailed(SafeErrorCategory.AuthenticationRejected, GenericResumeFailureMessage);

    private static string NormalizeKeyId(string clientKeyId) => clientKeyId.Trim().ToLowerInvariant();

    private static string GenerateResumeToken()
        => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static byte[] HashToken(string token)
        => SHA256.HashData(Encoding.UTF8.GetBytes(token));

    private sealed class PendingApprovalRecord
    {
        public PendingApprovalRecord(
            string requestId,
            string clientKeyId,
            string remoteAddress,
            string clientVersion,
            DateTimeOffset requestedAtUtc,
            DateTimeOffset expiresAtUtc)
        {
            RequestId = requestId;
            ClientKeyId = clientKeyId;
            RemoteAddress = remoteAddress;
            ClientVersion = clientVersion;
            RequestedAtUtc = requestedAtUtc;
            ExpiresAtUtc = expiresAtUtc;
        }

        public string RequestId { get; }
        public string ClientKeyId { get; }
        public string RemoteAddress { get; }
        public string ClientVersion { get; }
        public DateTimeOffset RequestedAtUtc { get; }
        public DateTimeOffset ExpiresAtUtc { get; }

        public PendingApprovalSnapshot ToSnapshot() =>
            new(RequestId, ClientKeyId, RemoteAddress, ClientVersion, RequestedAtUtc, ExpiresAtUtc);
    }

    private sealed class SessionRecord
    {
        public SessionRecord(
            string sessionId,
            string clientKeyId,
            string computerName,
            string? friendlyName,
            string remoteAddress,
            string clientVersion,
            DateTimeOffset firstApprovedAtUtc,
            DateTimeOffset connectedAtUtc,
            DateTimeOffset expiresAtUtc,
            byte[] resumeTokenHash)
        {
            SessionId = sessionId;
            ClientKeyId = clientKeyId;
            ComputerName = computerName;
            FriendlyName = friendlyName;
            RemoteAddress = remoteAddress;
            ClientVersion = clientVersion;
            FirstApprovedAtUtc = firstApprovedAtUtc;
            ConnectedAtUtc = connectedAtUtc;
            LastSeenAtUtc = connectedAtUtc;
            ExpiresAtUtc = expiresAtUtc;
            ResumeTokenHash = resumeTokenHash;
            State = SessionState.Connected;
        }

        public string SessionId { get; }
        public string ClientKeyId { get; }
        public string ComputerName { get; set; }
        public string? FriendlyName { get; set; }
        public string RemoteAddress { get; set; }
        public string ClientVersion { get; set; }
        public DateTimeOffset FirstApprovedAtUtc { get; }
        public DateTimeOffset ConnectedAtUtc { get; }
        public DateTimeOffset LastSeenAtUtc { get; set; }
        public DateTimeOffset ExpiresAtUtc { get; }
        public DateTimeOffset? OfflineSinceUtc { get; set; }
        public SessionState State { get; set; }
        public SessionEndReason EndReason { get; set; }
        public SystemOverview? LatestOverview { get; set; }
        public DateTimeOffset? LastReceivedAtUtc { get; set; }
        public long IssuedRefreshSequence { get; set; }
        public long AppliedRefreshSequence { get; set; }
        public long ConnectionGeneration { get; set; }
        public byte[]? ResumeTokenHash { get; set; }

        public DeviceSessionSnapshot ToSnapshot() =>
            new(
                SessionId: SessionId,
                ClientKeyId: ClientKeyId,
                ComputerName: ComputerName,
                FriendlyName: FriendlyName,
                RemoteAddress: RemoteAddress,
                ClientVersion: ClientVersion,
                ReadOnlyScope: DefaultReadOnlyScope,
                FirstApprovedAtUtc: FirstApprovedAtUtc,
                ConnectedAtUtc: ConnectedAtUtc,
                LastSeenAtUtc: LastSeenAtUtc,
                ExpiresAtUtc: ExpiresAtUtc,
                OfflineSinceUtc: OfflineSinceUtc,
                State: State,
                EndReason: EndReason,
                LatestOverview: LatestOverview,
                LastReceivedAtUtc: LastReceivedAtUtc,
                RefreshSequence: AppliedRefreshSequence,
                ConnectionGeneration: ConnectionGeneration);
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
