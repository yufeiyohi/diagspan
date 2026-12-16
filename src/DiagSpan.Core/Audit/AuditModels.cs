namespace DiagSpan.Core.Audit;

public enum AuditEventCategory
{
    ServerStarted = 0,
    ServerStopped = 1,
    PairingCodeIssued = 2,
    PairingCodeRevoked = 3,
    AuthenticationSucceeded = 4,
    AuthenticationFailed = 5,
    SessionResumed = 6,
    SessionResumeFailed = 7,
    OverviewRefreshed = 8,
    SessionTemporarilyOffline = 9,
    SessionEnded = 10,
    ProtocolError = 11,
}

public enum SafeErrorCategory
{
    None = 0,
    AuthenticationRejected = 1,
    CertificateValidationFailed = 2,
    TlsHandshakeFailed = 3,
    ProtocolViolation = 4,
    MessageTooLarge = 5,
    Timeout = 6,
    RestrictedByPolicy = 7,
    InsufficientPermissions = 8,
    Unavailable = 9,
    SessionEnded = 10,
    Unknown = 11,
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
