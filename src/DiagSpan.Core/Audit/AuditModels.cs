namespace DiagSpan.Core.Audit;

public enum AuditEventCategory
{
    ServerStarted = 0,
    ServerStopped = 1,
    ApprovalRequested = 2,
    ApprovalApproved = 3,
    ApprovalRejected = 4,
    ApprovalCancelled = 5,
    ApprovalTimedOut = 6,
    AuthenticationSucceeded = 7,
    AuthenticationFailed = 8,
    SessionResumed = 9,
    SessionResumeFailed = 10,
    OverviewRefreshed = 11,
    SessionTemporarilyOffline = 12,
    SessionEnded = 13,
    DeviceTrustRevoked = 14,
    FriendlyNameUpdated = 15,
    ProtocolError = 16,
}

public enum SafeErrorCategory
{
    None = 0,
    AuthenticationRejected = 1,
    CertificateValidationFailed = 2,
    ServerFingerprintMismatch = 3,
    TlsHandshakeFailed = 4,
    InvalidClientCertificate = 5,
    ApprovalRejected = 6,
    ApprovalTimedOut = 7,
    ApprovalCancelled = 8,
    RateLimited = 9,
    DuplicateIdentityActive = 10,
    ProtocolViolation = 11,
    MessageTooLarge = 12,
    Timeout = 13,
    RestrictedByPolicy = 14,
    InsufficientPermissions = 15,
    Unavailable = 16,
    SessionEnded = 17,
    Unknown = 18,
}

public sealed record AuditEntry(
    DateTimeOffset TimestampUtc,
    string CorrelationId,
    AuditEventCategory Category,
    bool Succeeded,
    SafeErrorCategory ErrorCategory = SafeErrorCategory.None);

public sealed class BoundedAuditLog
{
    public const int DefaultCapacity = 500;

    private readonly object _sync = new();
    private readonly Queue<AuditEntry> _entries;
    private readonly TimeProvider _timeProvider;

    public BoundedAuditLog(int capacity = DefaultCapacity, TimeProvider? timeProvider = null)
    {
        if (capacity <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity));
        }

        Capacity = capacity;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _entries = new Queue<AuditEntry>(Math.Min(capacity, 64));
    }

    public int Capacity { get; }

    public void Record(
        string correlationId,
        AuditEventCategory category,
        bool succeeded,
        SafeErrorCategory errorCategory = SafeErrorCategory.None)
    {
        var safeCorrelationId = string.IsNullOrWhiteSpace(correlationId)
            ? "system"
            : correlationId.Trim();

        var entry = new AuditEntry(
            _timeProvider.GetUtcNow(),
            safeCorrelationId,
            category,
            succeeded,
            errorCategory);

        lock (_sync)
        {
            while (_entries.Count >= Capacity)
            {
                _entries.Dequeue();
            }

            _entries.Enqueue(entry);
        }
    }

    public IReadOnlyList<AuditEntry> GetEntries()
    {
        lock (_sync)
        {
            return _entries.ToArray();
        }
    }
}
