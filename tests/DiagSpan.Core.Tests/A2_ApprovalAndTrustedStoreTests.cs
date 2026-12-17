using DiagSpan.Core.Audit;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// A2 (v0.1.2): First-time manual approval lifecycle (60s expiry, reject/cancel/stop cleanup,
/// concurrency and rate limits), SQLite trusted device persistence across restarts,
/// offline friendly name editing and fallback, and atomic delete/revocation.
/// </summary>
public sealed class A2_ApprovalAndTrustedStoreTests
{
    [Fact]
    public void PendingApproval_ExpiresAtExactSixtySecondBoundary_AndDoesNotPersistTrust()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(store, timeProvider: clock);

        const string keyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const string keyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        Assert.True(manager.TryCreatePendingApproval(keyA, "127.0.0.1", "0.1.2", out var pendingA, out _));
        Assert.True(manager.TryCreatePendingApproval(keyB, "127.0.0.1", "0.1.2", out var pendingB, out _));
        Assert.NotNull(pendingA);
        Assert.NotNull(pendingB);
        Assert.Equal(clock.GetUtcNow().AddSeconds(60), pendingA.ExpiresAtUtc);

        clock.Advance(TimeSpan.FromSeconds(59));
        var approved = manager.TryApprovePending(pendingA.RequestId);
        Assert.True(approved.Succeeded);
        Assert.True(store.IsTrusted(keyA));

        clock.Advance(TimeSpan.FromSeconds(1));
        var expired = manager.TryApprovePending(pendingB.RequestId);
        Assert.False(expired.Succeeded);
        Assert.False(store.IsTrusted(keyB));
        Assert.Empty(manager.GetPendingApprovals());
    }

    [Fact]
    public void PendingApproval_RejectCancelAndStop_CleanUpWithoutPersistingTrust()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(store, timeProvider: clock);

        const string keyReject = "1111111111111111111111111111111111111111111111111111111111111111";
        const string keyCancel = "2222222222222222222222222222222222222222222222222222222222222222";
        const string keyStop = "3333333333333333333333333333333333333333333333333333333333333333";

        Assert.True(manager.TryCreatePendingApproval(keyReject, "127.0.0.1", "0.1.2", out var pReject, out _));
        Assert.True(manager.RejectPending(pReject!.RequestId));
        Assert.False(manager.TryApprovePending(pReject.RequestId).Succeeded);
        Assert.False(store.IsTrusted(keyReject));

        Assert.True(manager.TryCreatePendingApproval(keyCancel, "127.0.0.1", "0.1.2", out var pCancel, out _));
        Assert.True(manager.CancelPending(pCancel!.RequestId));
        Assert.False(manager.TryApprovePending(pCancel.RequestId).Succeeded);
        Assert.False(store.IsTrusted(keyCancel));

        Assert.True(manager.TryCreatePendingApproval(keyStop, "127.0.0.1", "0.1.2", out var pStop, out _));
        manager.StopAll();
        Assert.Empty(manager.GetPendingApprovals());
        Assert.False(manager.TryApprovePending(pStop!.RequestId).Succeeded);
        Assert.False(store.IsTrusted(keyStop));
    }

    [Fact]
    public void PendingApproval_EnforcesDuplicateIdentityConcurrencyCapAndRateLimits()
    {
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var manager = new SessionManager(
            store,
            approvalOptions: new ApprovalOptions
            {
                MaxConcurrentPending = 2,
                MaxRequestsPerKeyInWindow = 2,
                RateLimitWindow = TimeSpan.FromMinutes(1),
            },
            timeProvider: clock);

        const string key1 = "4444444444444444444444444444444444444444444444444444444444444444";
        const string key2 = "5555555555555555555555555555555555555555555555555555555555555555";
        const string key3 = "6666666666666666666666666666666666666666666666666666666666666666";

        Assert.True(manager.TryCreatePendingApproval(key1, "127.0.0.1", "0.1.2", out var p1, out _));
        // Duplicate pending for same key rejected
        Assert.False(manager.TryCreatePendingApproval(key1, "127.0.0.1", "0.1.2", out _, out var dupErr));
        Assert.Equal(SafeErrorCategory.DuplicateIdentityActive, dupErr);

        // Second key fills concurrent cap (2)
        Assert.True(manager.TryCreatePendingApproval(key2, "127.0.0.1", "0.1.2", out _, out _));
        Assert.False(manager.TryCreatePendingApproval(key3, "127.0.0.1", "0.1.2", out _, out var capErr));
        Assert.Equal(SafeErrorCategory.RateLimited, capErr);

        // Repeated attempts by key1 hit per-key rate limit after 2 attempts inside window
        Assert.True(manager.RejectPending(p1!.RequestId));
        Assert.True(manager.TryCreatePendingApproval(key1, "127.0.0.1", "0.1.2", out var p1Second, out _));
        Assert.True(manager.RejectPending(p1Second!.RequestId));
        Assert.False(manager.TryCreatePendingApproval(key1, "127.0.0.1", "0.1.2", out _, out var rateErr));
        Assert.Equal(SafeErrorCategory.RateLimited, rateErr);

        // Once rate-limit window elapses, key1 can request again
        clock.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));
        Assert.True(manager.TryCreatePendingApproval(key1, "127.0.0.1", "0.1.2", out _, out _));
    }

    [Fact]
    public void SqliteTrustedDeviceStore_PersistsAcrossRestart_SupportsOfflineFriendlyName_AndExcludesSecrets()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"diagspan-test-{Guid.NewGuid():N}.db");
        const string keyId = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        var approvedAt = new DateTimeOffset(2026, 12, 16, 10, 0, 0, TimeSpan.Zero);

        try
        {
            using (var store1 = new SqliteTrustedDeviceStore(dbPath))
            {
                var saved = store1.UpsertApprovedDevice(keyId, "FINANCE-LT-01", "10.0.1.25", "0.1.2", approvedAt);
                Assert.Equal("FINANCE-LT-01", saved.DisplayName);

                Assert.True(store1.UpdateFriendlyName(keyId, "Alice Laptop"));
            }

            // Reopen DB (simulating server restart)
            using (var store2 = new SqliteTrustedDeviceStore(dbPath))
            {
                var loaded = store2.GetByKeyId(keyId);
                Assert.NotNull(loaded);
                Assert.Equal(keyId, loaded.ClientKeyId);
                Assert.Equal("FINANCE-LT-01", loaded.ComputerName);
                Assert.Equal("Alice Laptop", loaded.FriendlyName);
                Assert.Equal("Alice Laptop", loaded.DisplayName);
                Assert.Equal("10.0.1.25", loaded.LastIp);
                Assert.Equal("0.1.2", loaded.ClientVersion);
                Assert.Equal(approvedAt, loaded.FirstApprovedAtUtc);

                // Clearing friendly name while offline falls back to real computer name
                Assert.True(store2.UpdateFriendlyName(keyId, "   "));
                var cleared = store2.GetByKeyId(keyId);
                Assert.NotNull(cleared);
                Assert.Null(cleared.FriendlyName);
                Assert.Equal("FINANCE-LT-01", cleared.DisplayName);
            }

            // Inspect SQLite schema: must never store snapshots, private keys, or resume tokens
            using var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "PRAGMA table_info(TrustedDevices);";
            var columns = new List<string>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                columns.Add(reader.GetString(1));
            }

            Assert.DoesNotContain(columns, c => c.Contains("Snapshot", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(columns, c => c.Contains("Overview", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(columns, c => c.Contains("PrivateKey", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(columns, c => c.Contains("Token", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (File.Exists(dbPath))
            {
                File.Delete(dbPath);
            }
        }
    }
}
