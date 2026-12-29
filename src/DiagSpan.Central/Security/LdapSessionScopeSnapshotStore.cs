using System.Security.Cryptography;

namespace DiagSpan.Central.Security;

public interface ILdapSessionScopeSnapshotStore
{
    bool TryCreateSnapshot(
        string provider,
        string userKey,
        IReadOnlyList<string> directoryGroupDns,
        DateTimeOffset expiresAtUtc,
        out string handle);

    IReadOnlyList<string>? TryGetDirectoryGroupDns(
        string? handle,
        string provider,
        string userKey);

    void Remove(string? handle);
}

/// <summary>
/// Bounded, single-process, expiring in-memory store holding trusted LDAP direct memberOf DN snapshots
/// keyed by a cryptographically random login handle so raw AD DNs never enter browser cookies/headers
/// and large group lists never cause cookie chunking or header overflow. Never truncates DNs silently;
/// fails closed on missing/expired handles or capacity overflow.
/// </summary>
public sealed class InMemoryLdapSessionScopeSnapshotStore : ILdapSessionScopeSnapshotStore
{
    public const int DefaultMaxSessions = 10_000;
    public const int DefaultMaxDnsPerSession = 4_096;

    private readonly object _sync = new();
    private readonly Dictionary<string, SnapshotEntry> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly int _maxSessions;
    private readonly int _maxDnsPerSession;

    public InMemoryLdapSessionScopeSnapshotStore(
        TimeProvider timeProvider,
        int maxSessions = DefaultMaxSessions,
        int maxDnsPerSession = DefaultMaxDnsPerSession)
    {
        _timeProvider = timeProvider;
        _maxSessions = Math.Max(1, maxSessions);
        _maxDnsPerSession = Math.Max(1, maxDnsPerSession);
    }

    public bool TryCreateSnapshot(
        string provider,
        string userKey,
        IReadOnlyList<string> directoryGroupDns,
        DateTimeOffset expiresAtUtc,
        out string handle)
    {
        handle = string.Empty;
        if (string.IsNullOrWhiteSpace(provider) || string.IsNullOrWhiteSpace(userKey))
        {
            return false;
        }

        var distinctDns = directoryGroupDns
            .Where(static d => !string.IsNullOrWhiteSpace(d))
            .Select(static d => d.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        // Fail closed rather than silently truncating a user's directory group list.
        if (distinctDns.Length > _maxDnsPerSession)
        {
            return false;
        }

        var nowUtc = _timeProvider.GetUtcNow();
        var normProvider = provider.Trim().ToLowerInvariant();
        var normUserKey = userKey.Trim().ToLowerInvariant();

        lock (_sync)
        {
            PruneExpiredLocked(nowUtc);
            if (_entries.Count >= _maxSessions)
            {
                return false;
            }

            handle = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                .Replace('+', '-')
                .Replace('/', '_')
                .TrimEnd('=');

            _entries[handle] = new SnapshotEntry(
                Provider: normProvider,
                UserKey: normUserKey,
                DirectoryGroupDns: distinctDns,
                ExpiresAtUtc: expiresAtUtc.ToUniversalTime());
            return true;
        }
    }

    public IReadOnlyList<string>? TryGetDirectoryGroupDns(
        string? handle,
        string provider,
        string userKey)
    {
        if (string.IsNullOrWhiteSpace(handle)
            || string.IsNullOrWhiteSpace(provider)
            || string.IsNullOrWhiteSpace(userKey))
        {
            return null;
        }

        var nowUtc = _timeProvider.GetUtcNow();
        var normProvider = provider.Trim().ToLowerInvariant();
        var normUserKey = userKey.Trim().ToLowerInvariant();

        lock (_sync)
        {
            if (!_entries.TryGetValue(handle.Trim(), out var entry))
            {
                return null;
            }

            if (nowUtc >= entry.ExpiresAtUtc)
            {
                _entries.Remove(handle.Trim());
                return null;
            }

            if (!string.Equals(entry.Provider, normProvider, StringComparison.Ordinal)
                || !string.Equals(entry.UserKey, normUserKey, StringComparison.Ordinal))
            {
                return null;
            }

            return entry.DirectoryGroupDns;
        }
    }

    public void Remove(string? handle)
    {
        if (string.IsNullOrWhiteSpace(handle))
        {
            return;
        }

        lock (_sync)
        {
            _entries.Remove(handle.Trim());
        }
    }

    private void PruneExpiredLocked(DateTimeOffset nowUtc)
    {
        var expired = _entries
            .Where(kv => nowUtc >= kv.Value.ExpiresAtUtc)
            .Select(static kv => kv.Key)
            .ToList();
        foreach (var k in expired)
        {
            _entries.Remove(k);
        }
    }

    private sealed record SnapshotEntry(
        string Provider,
        string UserKey,
        string[] DirectoryGroupDns,
        DateTimeOffset ExpiresAtUtc);
}
