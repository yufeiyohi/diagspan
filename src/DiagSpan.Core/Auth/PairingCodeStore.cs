using System.Security.Cryptography;
using System.Text;
using DiagSpan.Core.Audit;

namespace DiagSpan.Core.Auth;

public enum PairingCodeStatus
{
    Active = 0,
    Consumed = 1,
    Revoked = 2,
    Expired = 3,
}

public sealed record PairingCodeOptions
{
    public TimeSpan DefaultLifetime { get; init; } = TimeSpan.FromMinutes(10);
    public TimeSpan MinLifetime { get; init; } = TimeSpan.FromMinutes(1);
    public TimeSpan MaxLifetime { get; init; } = TimeSpan.FromMinutes(60);
    public int MaxFailedAttemptsPerWindow { get; init; } = 10;
    public TimeSpan FailureWindow { get; init; } = TimeSpan.FromMinutes(1);
}

public sealed record IssuedPairingCode(
    string CodeId,
    string Code,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

public sealed record PairingCodeConsumptionResult(
    bool Succeeded,
    string? CodeId,
    SafeErrorCategory ErrorCategory,
    string SafeMessage);

public sealed class PairingCodeStore
{
    public const string GenericAuthFailureMessage = "Authentication failed. Use a valid new code.";

    // Unambiguous Crockford-like alphabet (32 symbols = 5 bits/char; 16 chars = 80 bits entropy)
    private const string CodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const int CodeRawLength = 16;

    private readonly object _sync = new();
    private readonly Dictionary<string, StoredPairingCode> _codesById = new(StringComparer.Ordinal);
    private readonly Queue<DateTimeOffset> _recentFailures = new();
    private readonly TimeProvider _timeProvider;
    private readonly BoundedAuditLog? _auditLog;

    public PairingCodeStore(
        PairingCodeOptions? options = null,
        TimeProvider? timeProvider = null,
        BoundedAuditLog? auditLog = null)
    {
        Options = options ?? new PairingCodeOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _auditLog = auditLog;
    }

    public PairingCodeOptions Options { get; }

    public IssuedPairingCode IssueCode(TimeSpan? lifetime = null)
    {
        var effectiveLifetime = lifetime ?? Options.DefaultLifetime;
        if (effectiveLifetime < Options.MinLifetime || effectiveLifetime > Options.MaxLifetime)
        {
            throw new ArgumentOutOfRangeException(
                nameof(lifetime),
                $"Pairing code lifetime must be between {Options.MinLifetime} and {Options.MaxLifetime}.");
        }

        var now = _timeProvider.GetUtcNow();
        var expiresAt = now.Add(effectiveLifetime);
        var codeId = $"code-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var formattedCode = GenerateFormattedCode();
        var codeHash = ComputeNormalizedHash(formattedCode);

        lock (_sync)
        {
            PruneOldEntriesLocked(now);
            _codesById[codeId] = new StoredPairingCode(codeId, codeHash, now, expiresAt);
        }

        _auditLog?.Record(codeId, AuditEventCategory.PairingCodeIssued, succeeded: true);
        return new IssuedPairingCode(codeId, formattedCode, now, expiresAt);
    }

    public PairingCodeConsumptionResult TryConsume(string candidateCode)
    {
        var now = _timeProvider.GetUtcNow();

        if (string.IsNullOrWhiteSpace(candidateCode))
        {
            RecordFailure(now);
            return RejectedResult();
        }

        var candidateHash = ComputeNormalizedHash(candidateCode);
        StoredPairingCode? matched = null;

        lock (_sync)
        {
            PruneFailureWindowLocked(now);
            if (_recentFailures.Count >= Options.MaxFailedAttemptsPerWindow)
            {
                _auditLog?.Record("pairing-throttled", AuditEventCategory.AuthenticationFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
                return RejectedResult();
            }

            foreach (var entry in _codesById.Values)
            {
                if (entry.Status == PairingCodeStatus.Active && now >= entry.ExpiresAtUtc)
                {
                    entry.Status = PairingCodeStatus.Expired;
                }

                if (CryptographicOperations.FixedTimeEquals(entry.CodeHash, candidateHash))
                {
                    if (entry.Status == PairingCodeStatus.Active && now < entry.ExpiresAtUtc)
                    {
                        matched = entry;
                    }
                }
            }

            if (matched is not null)
            {
                matched.Status = PairingCodeStatus.Consumed;
            }
            else
            {
                _recentFailures.Enqueue(now);
            }
        }

        if (matched is not null)
        {
            return new PairingCodeConsumptionResult(
                Succeeded: true,
                CodeId: matched.CodeId,
                ErrorCategory: SafeErrorCategory.None,
                SafeMessage: string.Empty);
        }

        _auditLog?.Record("pairing-attempt", AuditEventCategory.AuthenticationFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
        return RejectedResult();
    }

    public bool Revoke(string codeId)
    {
        if (string.IsNullOrWhiteSpace(codeId))
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        bool revoked;

        lock (_sync)
        {
            if (!_codesById.TryGetValue(codeId, out var entry))
            {
                return false;
            }

            if (entry.Status == PairingCodeStatus.Active && now >= entry.ExpiresAtUtc)
            {
                entry.Status = PairingCodeStatus.Expired;
                return false;
            }

            if (entry.Status != PairingCodeStatus.Active)
            {
                return false;
            }

            entry.Status = PairingCodeStatus.Revoked;
            revoked = true;
        }

        if (revoked)
        {
            _auditLog?.Record(codeId, AuditEventCategory.PairingCodeRevoked, succeeded: true);
        }

        return revoked;
    }

    public void RevokeAll()
    {
        var now = _timeProvider.GetUtcNow();
        List<string>? revokedIds = null;

        lock (_sync)
        {
            foreach (var entry in _codesById.Values)
            {
                if (entry.Status == PairingCodeStatus.Active)
                {
                    entry.Status = now >= entry.ExpiresAtUtc
                        ? PairingCodeStatus.Expired
                        : PairingCodeStatus.Revoked;

                    if (entry.Status == PairingCodeStatus.Revoked)
                    {
                        revokedIds ??= new List<string>();
                        revokedIds.Add(entry.CodeId);
                    }
                }
            }
        }

        if (revokedIds is not null)
        {
            foreach (var codeId in revokedIds)
            {
                _auditLog?.Record(codeId, AuditEventCategory.PairingCodeRevoked, succeeded: true);
            }
        }
    }

    public PairingCodeStatus? GetStatus(string codeId)
    {
        if (string.IsNullOrWhiteSpace(codeId))
        {
            return null;
        }

        var now = _timeProvider.GetUtcNow();
        lock (_sync)
        {
            if (!_codesById.TryGetValue(codeId, out var entry))
            {
                return null;
            }

            if (entry.Status == PairingCodeStatus.Active && now >= entry.ExpiresAtUtc)
            {
                entry.Status = PairingCodeStatus.Expired;
            }

            return entry.Status;
        }
    }

    private void RecordFailure(DateTimeOffset now)
    {
        lock (_sync)
        {
            PruneFailureWindowLocked(now);
            _recentFailures.Enqueue(now);
        }

        _auditLog?.Record("pairing-attempt", AuditEventCategory.AuthenticationFailed, succeeded: false, SafeErrorCategory.AuthenticationRejected);
    }

    private void PruneFailureWindowLocked(DateTimeOffset now)
    {
        var cutoff = now - Options.FailureWindow;
        while (_recentFailures.Count > 0 && _recentFailures.Peek() <= cutoff)
        {
            _recentFailures.Dequeue();
        }
    }

    private void PruneOldEntriesLocked(DateTimeOffset now)
    {
        if (_codesById.Count < 128)
        {
            return;
        }

        var cutoff = now.AddHours(-2);
        var removable = _codesById.Values
            .Where(c => c.Status != PairingCodeStatus.Active && c.ExpiresAtUtc < cutoff)
            .Select(c => c.CodeId)
            .ToList();

        foreach (var id in removable)
        {
            _codesById.Remove(id);
        }
    }

    private static PairingCodeConsumptionResult RejectedResult() =>
        new(
            Succeeded: false,
            CodeId: null,
            ErrorCategory: SafeErrorCategory.AuthenticationRejected,
            SafeMessage: GenericAuthFailureMessage);

    private static string GenerateFormattedCode()
    {
        Span<byte> randomBytes = stackalloc byte[CodeRawLength];
        RandomNumberGenerator.Fill(randomBytes);

        var chars = new char[CodeRawLength + 3];
        var writeIdx = 0;
        for (var i = 0; i < CodeRawLength; i++)
        {
            if (i > 0 && i % 4 == 0)
            {
                chars[writeIdx++] = '-';
            }

            chars[writeIdx++] = CodeAlphabet[randomBytes[i] & 0x1F];
        }

        return new string(chars);
    }

    private static byte[] ComputeNormalizedHash(string rawCode)
    {
        var normalizedBuilder = new StringBuilder(rawCode.Length);
        foreach (var ch in rawCode)
        {
            if (char.IsLetterOrDigit(ch))
            {
                normalizedBuilder.Append(char.ToUpperInvariant(ch));
            }
        }

        var bytes = Encoding.UTF8.GetBytes(normalizedBuilder.ToString());
        return SHA256.HashData(bytes);
    }

    private sealed class StoredPairingCode
    {
        public StoredPairingCode(
            string codeId,
            byte[] codeHash,
            DateTimeOffset issuedAtUtc,
            DateTimeOffset expiresAtUtc)
        {
            CodeId = codeId;
            CodeHash = codeHash;
            IssuedAtUtc = issuedAtUtc;
            ExpiresAtUtc = expiresAtUtc;
            Status = PairingCodeStatus.Active;
        }

        public string CodeId { get; }
        public byte[] CodeHash { get; }
        public DateTimeOffset IssuedAtUtc { get; }
        public DateTimeOffset ExpiresAtUtc { get; }
        public PairingCodeStatus Status { get; set; }
    }
}
