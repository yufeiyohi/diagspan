using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using DiagSpan.Central.Groups;
using DiagSpan.Central.History;
using DiagSpan.Central.Mcp;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using Xunit;

namespace DiagSpan.Central.Tests;

public sealed class MySqlPersistenceTests
{
    [Fact]
    public void MySqlConnectionFactory_EmptyConnectionString_FailsClosed()
    {
        Assert.Throws<InvalidOperationException>(() => new MySqlConnectionFactory(""));
        Assert.Throws<InvalidOperationException>(() => new MySqlConnectionFactory("   "));
    }

    [Fact]
    public async Task MySqlSchemaInitializer_ExecutesIdempotentCreateTableStatements()
    {
        var recordedSql = new List<string>();
        var factory = new FakeDbConnectionFactory(cmd =>
        {
            recordedSql.Add(cmd.CommandText);
            return 0;
        });

        var initializer = new MySqlSchemaInitializer(factory);
        await initializer.InitializeAsync(CancellationToken.None);
        await initializer.InitializeAsync(CancellationToken.None);

        Assert.Equal(36, recordedSql.Count);
        Assert.All(recordedSql, sql => Assert.Contains("CREATE TABLE IF NOT EXISTS", sql, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(recordedSql, sql => sql.Contains("central_user_preferences", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_trusted_devices", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_session_ownership", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_device_groups", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_device_group_cidrs", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_device_group_ad_dns", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_device_group_ad_dns", StringComparison.Ordinal)
            && sql.Contains("utf8mb4_bin", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(recordedSql, sql => sql.Contains("central_device_group_memberships", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_pending_approval_routes", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_session_work", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_mcp_settings", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_mcp_users", StringComparison.Ordinal)
            && sql.Contains("utf8mb4_bin", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(recordedSql, sql => sql.Contains("central_mcp_tokens", StringComparison.Ordinal)
            && sql.Contains("utf8mb4_bin", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(recordedSql, sql => sql.Contains("central_mcp_calls", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_history_settings", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_history_user_grants", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_diagnostic_snapshots", StringComparison.Ordinal)
            && sql.Contains("utf8mb4_bin", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(recordedSql, sql => sql.Contains("central_audit_log", StringComparison.Ordinal));
        Assert.Contains(recordedSql, sql => sql.Contains("central_system_settings", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MySqlUserPreferenceStore_UsesParameterizedSqlAndIsolatesProviderAndUserKey()
    {
        var table = new Dictionary<(string Provider, string UserKey), string>();
        var commands = new List<(string Sql, Dictionary<string, object?> Params)>();

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                var p = SnapshotParams(cmd);
                commands.Add((cmd.CommandText, p));
                var key = ((string)p["@provider"]!, (string)p["@userKey"]!);
                table[key] = (string)p["@layout"]!;
                return 1;
            },
            onScalar: cmd =>
            {
                var p = SnapshotParams(cmd);
                commands.Add((cmd.CommandText, p));
                var key = ((string)p["@provider"]!, (string)p["@userKey"]!);
                return table.TryGetValue(key, out var val) ? val : null;
            });

        var store = new MySqlUserPreferenceStore(factory);
        const string injectionUser = "alice'; DROP TABLE central_user_preferences; --";

        await store.SaveLayoutAsync("local", injectionUser, CentralLayouts.Board, DateTimeOffset.UtcNow, CancellationToken.None);
        await store.SaveLayoutAsync("ldap", injectionUser, CentralLayouts.Table, DateTimeOffset.UtcNow, CancellationToken.None);

        Assert.Equal(CentralLayouts.Board, await store.GetLayoutAsync("local", injectionUser, CancellationToken.None));
        Assert.Equal(CentralLayouts.Table, await store.GetLayoutAsync("ldap", injectionUser, CancellationToken.None));

        // Verify SQL never contains interpolated user input!
        Assert.All(commands, c => Assert.DoesNotContain("DROP TABLE", c.Sql, StringComparison.OrdinalIgnoreCase));
        Assert.All(commands, c => Assert.Contains("@provider", c.Sql, StringComparison.Ordinal));
        Assert.All(commands, c => Assert.Contains("@userKey", c.Sql, StringComparison.Ordinal));
    }

    [Fact]
    public void MySqlTrustedDeviceStore_UsesParameterizedSqlAndImplementsITrustedDeviceStore()
    {
        var rows = new Dictionary<string, object?[]>(StringComparer.Ordinal);
        var executedSql = new List<string>();

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("INSERT INTO central_trusted_devices", StringComparison.Ordinal))
                {
                    var key = (string)p["@keyId"]!;
                    var firstApproved = rows.TryGetValue(key, out var prev) ? prev[4] : p["@approvedAt"];
                    var friendly = prev is not null ? prev[6] : null;
                    rows[key] = [key, p["@computerName"], p["@lastIp"], p["@clientVersion"], firstApproved, p["@lastSeenAt"], friendly];
                    return 1;
                }

                if (cmd.CommandText.Contains("SET friendly_name", StringComparison.Ordinal))
                {
                    var key = (string)p["@keyId"]!;
                    if (!rows.TryGetValue(key, out var existing))
                    {
                        return 0;
                    }

                    existing[6] = p["@friendlyName"] is DBNull ? null : p["@friendlyName"];
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_trusted_devices", StringComparison.Ordinal))
                {
                    return rows.Remove((string)p["@keyId"]!) ? 1 : 0;
                }

                return 0;
            },
            onScalar: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                return rows.ContainsKey((string)p["@keyId"]!) ? 1 : null;
            },
            onReader: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (p.TryGetValue("@keyId", out var keyObj) && keyObj is string key)
                {
                    return rows.TryGetValue(key, out var row) ? new FakeDbDataReader([row]) : new FakeDbDataReader([]);
                }

                return new FakeDbDataReader(rows.Values.ToList());
            });

        var store = new MySqlTrustedDeviceStore(factory);
        var now = DateTimeOffset.Parse("2026-12-27T09:00:00Z");

        var upserted = store.UpsertApprovedDevice("AA11BB22", "PC-01", "127.0.0.1", "0.2.0", now);
        Assert.Equal("aa11bb22", upserted.ClientKeyId);
        Assert.Equal("PC-01", upserted.ComputerName);
        Assert.True(store.IsTrusted("AA11BB22"));
        Assert.Single(store.GetAll());

        Assert.True(store.UpdateFriendlyName("aa11bb22", "Front Desk"));
        Assert.Equal("Front Desk", store.GetByKeyId("aa11bb22")?.FriendlyName);

        Assert.True(store.Delete("aa11bb22"));
        Assert.False(store.IsTrusted("aa11bb22"));

        Assert.All(executedSql, sql => Assert.DoesNotContain("Front Desk", sql, StringComparison.Ordinal));
        Assert.All(executedSql, sql => Assert.DoesNotContain("PC-01", sql, StringComparison.Ordinal));
    }

    [Fact]
    public async Task MySqlSessionOwnershipStore_EnforcesAtomicClaimAndOwnerCheckedRelease()
    {
        var owners = new Dictionary<string, object?[]>(StringComparer.Ordinal);
        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("INSERT IGNORE INTO central_session_ownership", StringComparison.Ordinal))
                {
                    var sid = (string)p["@sessionId"]!;
                    if (owners.ContainsKey(sid))
                    {
                        return 0;
                    }

                    owners[sid] = [sid, p["@provider"], p["@userKey"], p["@username"], p["@claimedAtUtc"]];
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_session_ownership", StringComparison.Ordinal))
                {
                    var sid = (string)p["@sessionId"]!;
                    if (!owners.TryGetValue(sid, out var existing))
                    {
                        return 0;
                    }

                    if (p.TryGetValue("@provider", out var prov) && p.TryGetValue("@userKey", out var uk))
                    {
                        if (!Equals(existing[1], prov) || !Equals(existing[2], uk))
                        {
                            return 0;
                        }
                    }

                    owners.Remove(sid);
                    return 1;
                }

                return 0;
            },
            onReader: cmd =>
            {
                var p = SnapshotParams(cmd);
                var sid = (string)p["@sessionId"]!;
                return owners.TryGetValue(sid, out var row) ? new FakeDbDataReader([row]) : new FakeDbDataReader([]);
            });

        var store = new MySqlSessionOwnershipStore(factory);
        var userA = new AuthenticatedUser("ldap", "guid:a", "eng.a", CentralRoles.Engineer);
        var userB = new AuthenticatedUser("ldap", "guid:b", "eng.b", CentralRoles.Engineer);
        var admin = new AuthenticatedUser("local", "admin", "admin", CentralRoles.Admin);

        Assert.Equal(ClaimSessionResult.Claimed, await store.TryClaimAsync("sess-1", userA, DateTimeOffset.UtcNow, CancellationToken.None));
        Assert.Equal(ClaimSessionResult.AlreadyOwnedBySelf, await store.TryClaimAsync("sess-1", userA, DateTimeOffset.UtcNow, CancellationToken.None));
        Assert.Equal(ClaimSessionResult.OwnedByAnother, await store.TryClaimAsync("sess-1", userB, DateTimeOffset.UtcNow, CancellationToken.None));

        // Non-owner cannot release without force
        Assert.Equal(ReleaseSessionResult.ForbiddenNotOwner, await store.TryReleaseAsync("sess-1", userB, allowForceRelease: false, CancellationToken.None));
        // Owner can release
        Assert.Equal(ReleaseSessionResult.Released, await store.TryReleaseAsync("sess-1", userA, allowForceRelease: false, CancellationToken.None));
        // Releasing unclaimed session -> NotOwned
        Assert.Equal(ReleaseSessionResult.NotOwned, await store.TryReleaseAsync("sess-1", userA, allowForceRelease: false, CancellationToken.None));

        // Admin force-release works
        Assert.Equal(ClaimSessionResult.Claimed, await store.TryClaimAsync("sess-1", userB, DateTimeOffset.UtcNow, CancellationToken.None));
        Assert.Equal(ReleaseSessionResult.Released, await store.TryReleaseAsync("sess-1", admin, allowForceRelease: true, CancellationToken.None));
    }

    [Fact]
    public async Task MySqlDeviceGroupStore_UsesParameterizedTransactionalSql_AndAvoidsNPlusOne()
    {
        var groups = new Dictionary<string, (string Name, string Norm, string Created, string Updated)>(StringComparer.Ordinal);
        var cidrs = new Dictionary<string, string>(StringComparer.Ordinal);
        var adDns = new List<(string GroupId, string Norm, string Display)>();
        var memberships = new Dictionary<string, string>(StringComparer.Ordinal);
        var pendingRoutes = new Dictionary<string, (string DeviceId, string GroupId, string RoutedAt)>(StringComparer.Ordinal);
        var executedSql = new List<string>();
        var readCount = 0;

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("INSERT INTO central_device_groups", StringComparison.Ordinal))
                {
                    groups[(string)p["@id"]!] = ((string)p["@name"]!, (string)p["@nameNorm"]!, (string)p["@createdAt"]!, (string)p["@updatedAt"]!);
                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_device_group_cidrs", StringComparison.Ordinal))
                {
                    cidrs[(string)p["@cidr"]!] = (string)p["@groupId"]!;
                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_device_group_ad_dns", StringComparison.Ordinal))
                {
                    adDns.Add(((string)p["@groupId"]!, (string)p["@dnNorm"]!, (string)p["@dnDisplay"]!));
                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_device_group_memberships", StringComparison.Ordinal))
                {
                    memberships[(string)p["@deviceId"]!] = (string)p["@groupId"]!;
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_device_group_memberships", StringComparison.Ordinal))
                {
                    return memberships.Remove((string)p["@deviceId"]!) ? 1 : 0;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_pending_approval_routes", StringComparison.Ordinal))
                {
                    pendingRoutes[(string)p["@requestId"]!] = ((string)p["@deviceId"]!, (string)p["@groupId"]!, (string)p["@routedAt"]!);
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_pending_approval_routes WHERE request_id", StringComparison.Ordinal))
                {
                    return pendingRoutes.Remove((string)p["@reqId"]!) ? 1 : 0;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_device_groups WHERE id", StringComparison.Ordinal))
                {
                    return groups.Remove((string)p["@id"]!) ? 1 : 0;
                }

                return 0;
            },
            onScalar: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("SELECT created_at_utc FROM central_device_groups", StringComparison.Ordinal))
                {
                    return groups.TryGetValue((string)p["@id"]!, out var g) ? g.Created : null;
                }

                if (cmd.CommandText.Contains("WHERE name_normalized", StringComparison.Ordinal))
                {
                    var norm = (string)p["@nameNorm"]!;
                    return groups.Values.Any(g => g.Norm == norm) ? 1 : null;
                }

                if (cmd.CommandText.Contains("FROM central_device_group_cidrs WHERE cidr IN", StringComparison.Ordinal))
                {
                    return p.Values.OfType<string>().Any(cidrs.ContainsKey) ? 1 : null;
                }

                if (cmd.CommandText.Contains("FROM central_device_group_memberships WHERE group_id", StringComparison.Ordinal))
                {
                    var gid = (string)p["@id"]!;
                    return memberships.Values.Contains(gid) ? 1 : null;
                }

                return null;
            },
            onReader: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                readCount++;
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("FROM central_device_groups", StringComparison.Ordinal))
                {
                    return new FakeDbDataReader(groups.Select(kv => new object?[] { kv.Key, kv.Value.Name, kv.Value.Created, kv.Value.Updated }).ToList());
                }

                if (cmd.CommandText.Contains("FROM central_device_group_cidrs", StringComparison.Ordinal))
                {
                    return new FakeDbDataReader(cidrs.Select(kv => new object?[] { kv.Value, kv.Key }).ToList());
                }

                if (cmd.CommandText.Contains("SELECT DISTINCT group_id", StringComparison.Ordinal))
                {
                    var dnParams = p.Values.OfType<string>().ToHashSet(StringComparer.Ordinal);
                    var matched = adDns.Where(d => dnParams.Contains(d.Norm)).Select(d => new object?[] { d.GroupId }).ToList();
                    return new FakeDbDataReader(matched);
                }

                if (cmd.CommandText.Contains("FROM central_device_group_ad_dns", StringComparison.Ordinal))
                {
                    return new FakeDbDataReader(adDns.Select(d => new object?[] { d.GroupId, d.Display }).ToList());
                }

                if (cmd.CommandText.Contains("FROM central_pending_approval_routes WHERE group_id", StringComparison.Ordinal))
                {
                    var gid = (string)p["@id"]!;
                    return new FakeDbDataReader(pendingRoutes.Where(kv => kv.Value.GroupId == gid).Select(kv => new object?[] { kv.Key }).ToList());
                }

                return new FakeDbDataReader([]);
            });

        var store = new MySqlDeviceGroupStore(factory);
        var now = DateTimeOffset.UtcNow;
        const string injectionName = "Site'; DROP TABLE central_device_groups; --";

        var created = await store.CreateGroupAsync(
            injectionName,
            injectionName.ToLowerInvariant(),
            ["10.50.0.0/16"],
            [("CN=Site-Admins,DC=example,DC=com", "cn=site-admins,dc=example,dc=com")],
            now,
            CancellationToken.None);
        Assert.Equal(DeviceGroupMutationStatus.Succeeded, created.Status);
        var groupId = created.Group!.Id;

        // Duplicate CIDR across groups rejected
        var dupCidr = await store.CreateGroupAsync("Other", "other", ["10.50.0.0/16"], [], now, CancellationToken.None);
        Assert.Equal(DeviceGroupMutationStatus.DuplicateCidr, dupCidr.Status);

        // Bulk GetAllGroupsAsync uses exactly 3 reader queries regardless of group count (no N+1)
        readCount = 0;
        var all = await store.GetAllGroupsAsync(CancellationToken.None);
        Assert.Single(all);
        Assert.Equal(3, readCount);

        // Parameterized AD DN lookup must enforce exact binary collation (utf8mb4_bin)
        var allowed = await store.GetAllowedGroupIdsForAdDnsAsync(["CN=Site-Admins,DC=example,DC=com"], CancellationToken.None);
        Assert.Contains(groupId, allowed);
        Assert.Contains(executedSql, sql =>
            sql.Contains("SELECT DISTINCT group_id", StringComparison.Ordinal)
            && sql.Contains("COLLATE utf8mb4_bin", StringComparison.OrdinalIgnoreCase));

        // Stale pending route (not in activePendingRequestIds) is pruned so delete succeeds once empty
        Assert.Equal(DeviceGroupMutationStatus.Succeeded, await store.SetPendingRouteAsync("req-stale", "dev1", groupId, now, CancellationToken.None));
        Assert.Equal(DeviceGroupMutationStatus.GroupNotEmpty, await store.DeleteGroupAsync(groupId, new HashSet<string>(["req-stale"]), CancellationToken.None));
        Assert.Equal(DeviceGroupMutationStatus.Succeeded, await store.DeleteGroupAsync(groupId, new HashSet<string>(), CancellationToken.None));

        Assert.All(executedSql, sql => Assert.DoesNotContain("DROP TABLE", sql, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void DeviceGroupValidator_AndCidrIndex_EnforceCanonicalCidrsDnSyntaxAndLongestPrefix()
    {
        // Rejects host bits, missing prefix, invalid prefix, invalid DN
        Assert.False(DeviceGroupValidator.TryNormalizeCidr("10.0.0.1/24", out _));
        Assert.False(DeviceGroupValidator.TryNormalizeCidr("10.0.0.0", out _));
        Assert.False(DeviceGroupValidator.TryNormalizeCidr("10.0.0.0/33", out _));
        Assert.False(DeviceGroupValidator.TryValidateSingleDn("not-a-dn", out _, out _));
        Assert.False(DeviceGroupValidator.TryValidateSingleDn("CN=Bad\\", out _, out _));

        // Canonicalizes IPv4-mapped IPv6 CIDR to IPv4 CIDR
        Assert.True(DeviceGroupValidator.TryNormalizeCidr("::ffff:192.0.2.0/120", out var mappedCanon));
        Assert.Equal("192.0.2.0/24", mappedCanon);

        // Accepts escaped comma inside valid DN
        Assert.True(DeviceGroupValidator.TryValidateSingleDn(@"CN=Ops\, West,OU=Groups,DC=example,DC=com", out _, out _));

        // Longest prefix match including IPv4-mapped IPv6 and scoped filtering
        var g1 = new DeviceGroupRecord("g1", "Broad", ["10.0.0.0/8"], [], DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        var g2 = new DeviceGroupRecord("g2", "Specific", ["10.1.2.0/24"], [], DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);
        var g3 = new DeviceGroupRecord("g3", "IPv6", ["2001:db8:cafe::/48"], [], DateTimeOffset.UtcNow, DateTimeOffset.UtcNow);

        var adminIndex = CidrRecommendationIndex.Build([g1, g2, g3]);
        Assert.Equal("g2", adminIndex.MatchLongestPrefix("::ffff:10.1.2.99"));
        Assert.Equal("g1", adminIndex.MatchLongestPrefix("10.9.9.9"));
        Assert.Equal("g3", adminIndex.MatchLongestPrefix("2001:db8:cafe:1234::1%eth0"));
        Assert.Null(adminIndex.MatchLongestPrefix("198.51.100.1"));

        // Scoped index never leaks out-of-scope group g2
        var scopedIndex = CidrRecommendationIndex.Build([g1, g2, g3], new HashSet<string>(["g1"]));
        Assert.Equal("g1", scopedIndex.MatchLongestPrefix("10.1.2.99"));
        Assert.Null(scopedIndex.MatchLongestPrefix("2001:db8:cafe:1234::1"));
    }

    [Fact]
    public async Task MySqlSessionWorkStore_UsesParameterizedAtomicCompareAndSwap_AndRemovesForSessions()
    {
        var rows = new Dictionary<string, (string Ticket, string Notes, int Revision, string UpdatedAt, string UpdatedBy)>(StringComparer.Ordinal);
        var executedSql = new List<string>();

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("INSERT IGNORE INTO central_session_work", StringComparison.Ordinal))
                {
                    var sid = (string)p["@sessionId"]!;
                    if (rows.ContainsKey(sid))
                    {
                        return 0;
                    }

                    rows[sid] = ((string)p["@ticket"]!, (string)p["@notes"]!, 1, (string)p["@updatedAtUtc"]!, (string)p["@updatedBy"]!);
                    return 1;
                }

                if (cmd.CommandText.Contains("UPDATE central_session_work", StringComparison.Ordinal))
                {
                    var sid = (string)p["@sessionId"]!;
                    var expectedRev = (int)p["@expectedRevision"]!;
                    if (!rows.TryGetValue(sid, out var cur) || cur.Revision != expectedRev)
                    {
                        return 0;
                    }

                    rows[sid] = ((string)p["@ticket"]!, (string)p["@notes"]!, cur.Revision + 1, (string)p["@updatedAtUtc"]!, (string)p["@updatedBy"]!);
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_session_work WHERE session_id IN", StringComparison.Ordinal))
                {
                    var removed = 0;
                    foreach (var sid in p.Values.OfType<string>())
                    {
                        if (rows.Remove(sid))
                        {
                            removed++;
                        }
                    }

                    return removed;
                }

                return 0;
            },
            onReader: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                var sid = (string)p["@sessionId"]!;
                if (rows.TryGetValue(sid, out var r))
                {
                    return new FakeDbDataReader([[r.Ticket, r.Notes, r.Revision, r.UpdatedAt, r.UpdatedBy]]);
                }

                return new FakeDbDataReader([]);
            });

        var store = new MySqlSessionWorkStore(factory);
        var now = DateTimeOffset.Parse("2026-12-27T15:30:00Z");

        var initial = await store.GetAsync("sess-w1", CancellationToken.None);
        Assert.Equal(0, initial.Revision);
        Assert.Equal(string.Empty, initial.Ticket);

        // Save rev 0 -> 1 succeeds
        var (ok1, w1) = await store.TrySaveAsync("sess-w1", "INC-99", "note'; DROP TABLE central_session_work; --", 0, "eng.a", now, CancellationToken.None);
        Assert.True(ok1);
        Assert.Equal(1, w1!.Revision);

        // Stale rev 0 -> fails (conflict)
        var (okDup, _) = await store.TrySaveAsync("sess-w1", "INC-99", "stale", 0, "eng.a", now, CancellationToken.None);
        Assert.False(okDup);

        // Save rev 1 -> 2 succeeds
        var (ok2, w2) = await store.TrySaveAsync("sess-w1", "INC-100", "updated", 1, "eng.b", now.AddMinutes(1), CancellationToken.None);
        Assert.True(ok2);
        Assert.Equal(2, w2!.Revision);
        Assert.Equal("eng.b", w2.UpdatedBy);

        var loaded = await store.GetAsync("sess-w1", CancellationToken.None);
        Assert.Equal(2, loaded.Revision);
        Assert.Equal("INC-100", loaded.Ticket);

        await store.RemoveForSessionsAsync(["sess-w1"], CancellationToken.None);
        Assert.Equal(0, (await store.GetAsync("sess-w1", CancellationToken.None)).Revision);
        Assert.All(executedSql, sql => Assert.DoesNotContain("DROP TABLE", sql, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task MySqlDeviceGroupStore_MoveDeviceGroupAtomically_UsesSingleTransactionAndPreservesOnNoOpOrInvalid()
    {
        var groups = new HashSet<string>(["grp-a", "grp-b"], StringComparer.Ordinal);
        var memberships = new Dictionary<string, string>(StringComparer.Ordinal) { ["dev-1"] = "grp-a" };
        var ownerships = new HashSet<string>(["sess-1"], StringComparer.Ordinal);
        var works = new HashSet<string>(["sess-1"], StringComparer.Ordinal);
        var txCmdLog = new List<(DbTransaction? Tx, string Sql)>();

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                txCmdLog.Add((cmd.Transaction, cmd.CommandText));
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("INSERT INTO central_device_group_memberships", StringComparison.Ordinal))
                {
                    memberships[(string)p["@deviceId"]!] = (string)p["@groupId"]!;
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_session_ownership", StringComparison.Ordinal))
                {
                    foreach (var sid in p.Values.OfType<string>()) ownerships.Remove(sid);
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_session_work", StringComparison.Ordinal))
                {
                    foreach (var sid in p.Values.OfType<string>()) works.Remove(sid);
                    return 1;
                }

                return 0;
            },
            onScalar: cmd =>
            {
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("SELECT created_at_utc FROM central_device_groups", StringComparison.Ordinal))
                {
                    return groups.Contains((string)p["@id"]!) ? "2026-12-27T15:00:00Z" : null;
                }

                if (cmd.CommandText.Contains("SELECT group_id FROM central_device_group_memberships", StringComparison.Ordinal))
                {
                    return memberships.TryGetValue((string)p["@deviceId"]!, out var g) ? g : null;
                }

                return null;
            });

        var store = new MySqlDeviceGroupStore(factory);
        var now = DateTimeOffset.UtcNow;

        // 1. Invalid target group -> NotFound, zero mutations, ownership & work preserved
        var (badStatus, badChanged) = await store.MoveDeviceGroupAtomicallyAsync("dev-1", "grp-missing", ["sess-1"], now, CancellationToken.None);
        Assert.Equal(DeviceGroupMutationStatus.NotFound, badStatus);
        Assert.False(badChanged);
        Assert.Empty(txCmdLog);
        Assert.Contains("sess-1", ownerships);
        Assert.Contains("sess-1", works);

        // 2. No-op move (same grp-a) -> Succeeded/Changed=false, zero mutations, ownership & work preserved
        var (noOpStatus, noOpChanged) = await store.MoveDeviceGroupAtomicallyAsync("dev-1", "grp-a", ["sess-1"], now, CancellationToken.None);
        Assert.Equal(DeviceGroupMutationStatus.Succeeded, noOpStatus);
        Assert.False(noOpChanged);
        Assert.Empty(txCmdLog);
        Assert.Contains("sess-1", ownerships);
        Assert.Contains("sess-1", works);

        // 3. Actual move grp-a -> grp-b -> membership + ownership delete + work delete + snapshot invalidation ALL in the SAME transaction!
        var (okStatus, okChanged) = await store.MoveDeviceGroupAtomicallyAsync("dev-1", "grp-b", ["sess-1"], now, CancellationToken.None);
        Assert.Equal(DeviceGroupMutationStatus.Succeeded, okStatus);
        Assert.True(okChanged);
        Assert.Equal(4, txCmdLog.Count);
        Assert.NotNull(txCmdLog[0].Tx);
        Assert.All(txCmdLog, entry => Assert.Same(txCmdLog[0].Tx, entry.Tx));
        Assert.Contains(txCmdLog, entry =>
            entry.Sql.Contains("UPDATE central_diagnostic_snapshots", StringComparison.Ordinal)
            && entry.Sql.Contains("invalidated_at_utc", StringComparison.Ordinal));
        Assert.DoesNotContain(txCmdLog, entry =>
            entry.Sql.Contains("DELETE FROM central_diagnostic_snapshots", StringComparison.Ordinal));
        Assert.Equal("grp-b", memberships["dev-1"]);
        Assert.DoesNotContain("sess-1", ownerships);
        Assert.DoesNotContain("sess-1", works);
    }

    private static Dictionary<string, object?> SnapshotParams(DbCommand cmd)
    {
        var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (DbParameter p in cmd.Parameters)
        {
            dict[p.ParameterName] = p.Value;
        }

        return dict;
    }

    private sealed class FakeDbConnectionFactory(
        Func<DbCommand, int>? onNonQuery = null,
        Func<DbCommand, object?>? onScalar = null,
        Func<DbCommand, DbDataReader>? onReader = null) : IDbConnectionFactory
    {
        public DbConnection CreateConnection() => new FakeDbConnection(onNonQuery, onScalar, onReader);
        public Task<bool> CanConnectAsync(CancellationToken ct) => Task.FromResult(true);
    }

    private sealed class FakeDbConnection(
        Func<DbCommand, int>? onNonQuery,
        Func<DbCommand, object?>? onScalar,
        Func<DbCommand, DbDataReader>? onReader) : DbConnection
    {
        private ConnectionState _state = ConnectionState.Closed;

        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "fake";
        public override string DataSource => "fake";
        public override string ServerVersion => "8.4.0";
        public override ConnectionState State => _state;

        public override void ChangeDatabase(string databaseName) { }
        public override void Close() => _state = ConnectionState.Closed;
        public override void Open() => _state = ConnectionState.Open;
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new FakeDbTransaction(this, isolationLevel);
        protected override DbCommand CreateDbCommand() => new FakeDbCommand(this, onNonQuery, onScalar, onReader);
    }

    [Fact]
    public async Task MySqlMcpStore_UsesParameterizedSql_AndEnforcesBoundedRecentCalls()
    {
        var executedSql = new List<string>();
        var settingsRow = (object?[]?)null;
        var users = new Dictionary<(string Provider, string UserKey), object?[]>();
        var tokens = new Dictionary<string, object?[]>(StringComparer.Ordinal);
        var calls = new List<(long Id, string At, string User, string TokenId, string Tool, string Outcome)>();
        long nextCallId = 0;

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("INSERT INTO central_mcp_settings", StringComparison.Ordinal))
                {
                    settingsRow = [p["@enabled"], p["@rpm"], p["@updatedAt"]];
                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_mcp_users", StringComparison.Ordinal))
                {
                    var key = ((string)p["@provider"]!, (string)p["@userKey"]!);
                    if (users.TryGetValue(key, out var existing))
                    {
                        existing[3] = p["@username"];
                        existing[7] = p["@now"];
                    }
                    else
                    {
                        users[key] = [p["@userId"], key.Item1, key.Item2, p["@username"], 1, 0, p["@now"], p["@now"]];
                    }

                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_mcp_tokens", StringComparison.Ordinal))
                {
                    var id = (string)p["@id"]!;
                    tokens[id] = [id, p["@userId"], p["@name"], p["@digest"], p["@scopes"], p["@createdAt"], p["@expiresAt"], null, null];
                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_mcp_calls", StringComparison.Ordinal))
                {
                    calls.Add((++nextCallId, (string)p["@atUtc"]!, (string)p["@username"]!, (string)p["@tokenId"]!, (string)p["@tool"]!, (string)p["@outcome"]!));
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_mcp_calls", StringComparison.Ordinal))
                {
                    var limit = Convert.ToInt32(p["@keepLimit"]!);
                    if (calls.Count > limit)
                    {
                        var keepIds = calls.OrderByDescending(c => c.Id).Take(limit).Select(c => c.Id).ToHashSet();
                        calls.RemoveAll(c => !keepIds.Contains(c.Id));
                    }

                    return 1;
                }

                return 0;
            },
            onReader: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("FROM central_mcp_settings", StringComparison.Ordinal))
                {
                    return settingsRow is null ? new FakeDbDataReader([]) : new FakeDbDataReader([settingsRow]);
                }

                if (cmd.CommandText.Contains("FROM central_mcp_users", StringComparison.Ordinal))
                {
                    var key = ((string)p["@provider"]!, (string)p["@userKey"]!);
                    return users.TryGetValue(key, out var row) ? new FakeDbDataReader([row]) : new FakeDbDataReader([]);
                }

                if (cmd.CommandText.Contains("FROM central_mcp_calls", StringComparison.Ordinal))
                {
                    var limit = Convert.ToInt32(p["@limit"]!);
                    var rows = calls
                        .OrderByDescending(c => c.Id)
                        .Take(limit)
                        .Select(c => new object?[] { c.At, c.User, c.TokenId, c.Tool, c.Outcome })
                        .ToList();
                    return new FakeDbDataReader(rows);
                }

                return new FakeDbDataReader([]);
            });

        var store = new MySqlMcpStore(factory);
        var now = DateTimeOffset.Parse("2026-12-27T22:00:00Z");

        var defaults = await store.GetSettingsAsync(CancellationToken.None);
        Assert.False(defaults.Enabled);
        Assert.Equal(McpSettingsRecord.DefaultRequestsPerMinute, defaults.RequestsPerMinute);

        await store.UpdateSettingsAsync(true, 45, now, CancellationToken.None);
        var updated = await store.GetSettingsAsync(CancellationToken.None);
        Assert.True(updated.Enabled);
        Assert.Equal(45, updated.RequestsPerMinute);

        const string injectionName = "alice'; DROP TABLE central_mcp_tokens; --";
        var user = await store.EnsureUserAsync("ldap", "guid:0123456789abcdef0123456789abcdef", injectionName, now, CancellationToken.None);
        Assert.StartsWith("usr-", user.UserId, StringComparison.Ordinal);

        var (secret, digest) = McpTokenSecretHelper.GenerateSecret();
        var createdToken = await store.CreateTokenAsync(user.UserId, injectionName, digest, [McpTokenScopes.Read], now, now.AddDays(7), CancellationToken.None);
        Assert.Equal(digest, createdToken.SecretSha256Hex);
        Assert.DoesNotContain(secret, string.Join('\n', executedSql), StringComparison.Ordinal);

        for (var i = 0; i < MySqlMcpStore.MaxRecentCalls + 5; i++)
        {
            await store.RecordCallAsync(now.AddSeconds(i), "alice", createdToken.Id, "list_devices", "ok", CancellationToken.None);
        }

        var recent = await store.GetRecentCallsAsync(CancellationToken.None);
        Assert.Equal(MySqlMcpStore.MaxRecentCalls, recent.Count);

        // Filtering with minAtUtc emits SQL WHERE at_utc > @minAtUtc BEFORE LIMIT and filters aged-out rows on read
        var filtered = await store.GetRecentCallsAsync(CancellationToken.None, now.AddSeconds(MySqlMcpStore.MaxRecentCalls));
        Assert.Contains(executedSql, sql =>
            sql.Contains("FROM central_mcp_calls", StringComparison.Ordinal)
            && sql.Contains("WHERE at_utc > @minAtUtc", StringComparison.Ordinal));
        Assert.Equal(4, filtered.Count);
        Assert.All(executedSql, sql => Assert.DoesNotContain("DROP TABLE", sql, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task MySqlHistoryAndAuditStores_UseParameterizedSql_EnforceSanitizedTargets_AndProtectActiveOrphanWork()
    {
        var executedSql = new List<string>();
        var snapshots = new Dictionary<string, object?[]>(StringComparer.Ordinal);
        var audits = new List<object?[]>();
        var workRows = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["sess-active"] = "2026-01-01T00:00:00.0000000Z",
            ["sess-grace"] = "2026-01-01T00:00:00.0000000Z",
            ["sess-orphan"] = "2026-01-01T00:00:00.0000000Z",
        };

        var factory = new FakeDbConnectionFactory(
            onNonQuery: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                var p = SnapshotParams(cmd);
                if (cmd.CommandText.Contains("DELETE FROM central_diagnostic_snapshots WHERE device_id", StringComparison.Ordinal))
                {
                    var dev = (string)p["@deviceId"]!;
                    var keys = snapshots.Where(kv => Equals(kv.Value[2], dev)).Select(kv => kv.Key).ToList();
                    foreach (var k in keys) snapshots.Remove(k);
                    return keys.Count;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_diagnostic_snapshots", StringComparison.Ordinal))
                {
                    var id = (string)p["@id"]!;
                    snapshots[id] = [id, p["@sessionId"], p["@deviceId"], p["@deviceApprovedAt"], p["@computerName"], p["@groupId"], p["@generation"], p["@capturedAt"], p["@reason"], p["@ticket"], p["@notes"], p["@workRevision"], p["@workUpdatedAt"], p["@workUpdatedBy"], p["@hasDetails"], p["@overviewJson"], p["@detailsJson"], p["@payloadBytes"], p["@overviewExpiresAt"], p["@detailsExpiresAt"]];
                    return 1;
                }

                if (cmd.CommandText.Contains("INSERT INTO central_audit_log", StringComparison.Ordinal))
                {
                    audits.Add([p["@auditId"], p["@atUtc"], p["@source"], p["@actor"], p["@action"], p["@target"], p["@outcome"]]);
                    return 1;
                }

                if (cmd.CommandText.Contains("DELETE FROM central_session_work WHERE updated_at_utc <= @cutoff", StringComparison.Ordinal))
                {
                    var protectedIds = p.Where(kv => kv.Key.StartsWith("@p", StringComparison.Ordinal)).Select(kv => (string)kv.Value!).ToHashSet(StringComparer.Ordinal);
                    var toRemove = workRows.Keys.Where(k => !protectedIds.Contains(k)).ToList();
                    foreach (var k in toRemove) workRows.Remove(k);
                    return toRemove.Count;
                }

                return 0;
            },
            onScalar: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                if (cmd.CommandText.Contains("COUNT(*) FROM central_audit_log", StringComparison.Ordinal))
                {
                    return audits.Count;
                }

                return null;
            },
            onReader: cmd =>
            {
                executedSql.Add(cmd.CommandText);
                if (cmd.CommandText.Contains("FROM central_audit_log", StringComparison.Ordinal))
                {
                    return new FakeDbDataReader(audits);
                }

                return new FakeDbDataReader([]);
            });

        var histStore = new MySqlHistoryStore(factory);
        var auditStore = new MySqlAuditStore(factory);
        var workStore = new MySqlSessionWorkStore(factory);
        var now = DateTimeOffset.Parse("2026-12-28T00:00:00Z");

        const string sqliTicket = "INC'; DROP TABLE central_diagnostic_snapshots; --";
        var snap1 = new DiagnosticSnapshotRecord(
            "snap-1", "sess-1", "aa11", now, "HOST-1", "grp-1", 0, now, HistorySnapshotReasons.ManualSave,
            sqliTicket, "note", 1, now, "eng", true, "{}", "{}", 4, now.AddDays(90), now.AddDays(30));
        await histStore.SaveSnapshotAsync(snap1, replaceExistingForDevice: true, CancellationToken.None);
        Assert.Single(snapshots);

        // Audit rejects non-allowlisted actions and strips unsafe targets (DNs/paths/query args)
        await auditStore.RecordAsync(now, AuditSources.Web, "admin", "not.allowlisted", "id-1", "ok", CancellationToken.None);
        await auditStore.RecordAsync(now, AuditSources.Web, "admin", AuditActions.HistorySave, "CN=Secret,DC=corp", "ok", CancellationToken.None);
        await auditStore.RecordAsync(now, AuditSources.Web, "admin", AuditActions.HistorySave, "snap-1", "ok", CancellationToken.None);

        Assert.Equal(2, audits.Count);
        Assert.Equal(DBNull.Value, audits[0][5]); // DN stripped to NULL!
        Assert.Equal("snap-1", audits[1][5]);

        // Orphan work deletion protects active + grace session IDs
        var deletedWork = await workStore.DeleteOrphanedOlderThanAsync(
            now.AddDays(-30),
            new HashSet<string>(["sess-active", "sess-grace"], StringComparer.Ordinal),
            CancellationToken.None);
        Assert.Equal(1, deletedWork);
        Assert.True(workRows.ContainsKey("sess-active"));
        Assert.True(workRows.ContainsKey("sess-grace"));
        Assert.False(workRows.ContainsKey("sess-orphan"));
        Assert.All(executedSql, sql => Assert.DoesNotContain("DROP TABLE", sql, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task MySqlHistoryStore_QueryAuthorizedPage_UsesSqlCountAndLimitOffset_MetadataOnly_FiltersBeforePaging_AndOmitsTicketForMcp()
    {
        var recordedSql = new List<string>();
        var now = DateTimeOffset.Parse("2026-12-28T00:00:00Z");

        var factory = new FakeDbConnectionFactory(
            onScalar: cmd =>
            {
                recordedSql.Add(cmd.CommandText);
                return 2;
            },
            onReader: cmd =>
            {
                recordedSql.Add(cmd.CommandText);
                if (cmd.CommandText.Contains("s.ticket", StringComparison.Ordinal))
                {
                    return new FakeDbDataReader([[
                        "snap-1", "sess-1", "dev-1", "HOST-1", "grp-a", 1L,
                        now.ToString("O"), "manual_save", "INC-42", 1, now.AddDays(30).ToString("O"),
                    ]]);
                }

                return new FakeDbDataReader([[
                    "snap-1", "sess-1", "dev-1", "HOST-1", "grp-a", 1L,
                    now.ToString("O"), "manual_save", 1, now.AddDays(30).ToString("O"),
                ]]);
            });

        var store = new MySqlHistoryStore(factory);

        // 1. Scoped non-admin Web query: COUNT + LIMIT/OFFSET, filters trust+membership+allowed groups+expiry BEFORE paging, NO notes/overview_json/details_json!
        var scopedWeb = new HistoryPageQuery(
            NowUtc: now,
            Scope: new StaffAccessScope(false, new HashSet<string>(["grp-a"], StringComparer.Ordinal)),
            IncludeTicket: true,
            DeviceIdFilter: null,
            SessionIdFilter: null,
            TicketContainsFilter: "INC",
            Offset: 0,
            Limit: 25);
        var (webItems, webTotal) = await store.QueryAuthorizedPageAsync(scopedWeb, CancellationToken.None);
        Assert.Equal(2, webTotal);
        Assert.Single(webItems);
        Assert.Equal("INC-42", webItems[0].Ticket);
        Assert.Equal(2, recordedSql.Count); // Zero N+1: strictly COUNT(*) + paged SELECT!

        Assert.All(recordedSql, sql =>
        {
            Assert.Contains("central_trusted_devices", sql, StringComparison.Ordinal);
            Assert.Contains("first_approved_at_utc = s.device_approved_at_utc", sql, StringComparison.Ordinal);
            Assert.Contains("central_device_group_memberships", sql, StringComparison.Ordinal);
            Assert.Contains("s.invalidated_at_utc IS NULL", sql, StringComparison.Ordinal);
            Assert.Contains("s.overview_expires_at_utc > @nowUtc", sql, StringComparison.Ordinal);
            Assert.Contains("s.group_id IN (@g0)", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("overview_json", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("details_json", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("s.notes", sql, StringComparison.Ordinal);
        });
        Assert.Contains("LIMIT @limit OFFSET @offset", recordedSql[1], StringComparison.Ordinal);

        // 2. Admin MCP query: allows unassigned (no group_id IN filter), NEVER selects ticket/notes/overview_json/details_json!
        recordedSql.Clear();
        var adminMcp = new HistoryPageQuery(
            NowUtc: now,
            Scope: StaffAccessScope.AllDevices,
            IncludeTicket: false,
            DeviceIdFilter: null,
            SessionIdFilter: null,
            TicketContainsFilter: "SHOULD_BE_IGNORED",
            Offset: 0,
            Limit: 10);
        var (mcpItems, mcpTotal) = await store.QueryAuthorizedPageAsync(adminMcp, CancellationToken.None);
        Assert.Equal(2, mcpTotal);
        Assert.Single(mcpItems);
        Assert.Null(mcpItems[0].Ticket);
        Assert.Equal(2, recordedSql.Count);
        Assert.All(recordedSql, sql =>
        {
            Assert.Contains("s.group_id IS NULL AND m.group_id IS NULL", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("s.group_id IN", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("ticket", sql, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("overview_json", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("details_json", sql, StringComparison.Ordinal);
            Assert.DoesNotContain("notes", sql, StringComparison.OrdinalIgnoreCase);
        });
    }

    private sealed class FakeDbCommand(
        DbConnection connection,
        Func<DbCommand, int>? onNonQuery,
        Func<DbCommand, object?>? onScalar,
        Func<DbCommand, DbDataReader>? onReader) : DbCommand
    {
        private readonly FakeDbParameterCollection _parameters = new();

        [AllowNull]
        public override string CommandText { get; set; } = string.Empty;
        public override int CommandTimeout { get; set; } = 30;
        public override CommandType CommandType { get; set; } = CommandType.Text;
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection? DbConnection { get; set; } = connection;
        protected override DbParameterCollection DbParameterCollection => _parameters;
        protected override DbTransaction? DbTransaction { get; set; }

        public override void Cancel() { }
        public override int ExecuteNonQuery() => onNonQuery?.Invoke(this) ?? 0;
        public override object? ExecuteScalar() => onScalar?.Invoke(this);
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => new FakeDbParameter();
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
            => onReader?.Invoke(this) ?? new FakeDbDataReader([]);
    }

    private sealed class FakeDbTransaction(DbConnection connection, IsolationLevel isolationLevel) : DbTransaction
    {
        public override IsolationLevel IsolationLevel => isolationLevel;
        protected override DbConnection DbConnection => connection;
        public override void Commit() { }
        public override void Rollback() { }
    }

    private sealed class FakeDbParameter : DbParameter
    {
        public override DbType DbType { get; set; }
        public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
        public override bool IsNullable { get; set; }
        [AllowNull]
        public override string ParameterName { get; set; } = string.Empty;
        public override int Size { get; set; }
        [AllowNull]
        public override string SourceColumn { get; set; } = string.Empty;
        public override bool SourceColumnNullMapping { get; set; }
        public override object? Value { get; set; }
        public override void ResetDbType() { }
    }

    private sealed class FakeDbParameterCollection : DbParameterCollection
    {
        private readonly List<DbParameter> _items = [];
        public override int Count => _items.Count;
        public override object SyncRoot => _items;
        public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (DbParameter p in values) _items.Add(p); }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains((DbParameter)value);
        public override bool Contains(string value) => _items.Any(p => p.ParameterName == value);
        public override void CopyTo(Array array, int index) => ((ICollection)_items).CopyTo(array, index);
        public override IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
        public override int IndexOf(string parameterName) => _items.FindIndex(p => p.ParameterName == parameterName);
        public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
        public override void Remove(object value) => _items.Remove((DbParameter)value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) { var idx = IndexOf(parameterName); if (idx >= 0) _items.RemoveAt(idx); }
        protected override DbParameter GetParameter(int index) => _items[index];
        protected override DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
        protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, DbParameter value) => _items[IndexOf(parameterName)] = value;
    }

    private sealed class FakeDbDataReader(IReadOnlyList<object?[]> rows) : DbDataReader
    {
        private int _index = -1;
        public override int FieldCount => rows.Count > 0 ? rows[0].Length : 0;
        public override bool HasRows => rows.Count > 0;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override int Depth => 0;
        public override object this[int ordinal] => rows[_index][ordinal] ?? DBNull.Value;
        public override object this[string name] => throw new NotSupportedException();
        public override bool Read() => ++_index < rows.Count;
        public override bool IsDBNull(int ordinal) => rows[_index][ordinal] is null or DBNull;
        public override string GetString(int ordinal) => (string)rows[_index][ordinal]!;
        public override bool GetBoolean(int ordinal) => (bool)rows[_index][ordinal]!;
        public override byte GetByte(int ordinal) => (byte)rows[_index][ordinal]!;
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => (char)rows[_index][ordinal]!;
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => GetFieldType(ordinal).Name;
        public override DateTime GetDateTime(int ordinal) => (DateTime)rows[_index][ordinal]!;
        public override decimal GetDecimal(int ordinal) => (decimal)rows[_index][ordinal]!;
        public override double GetDouble(int ordinal) => (double)rows[_index][ordinal]!;
        public override Type GetFieldType(int ordinal) => rows[_index][ordinal]?.GetType() ?? typeof(object);
        public override float GetFloat(int ordinal) => (float)rows[_index][ordinal]!;
        public override Guid GetGuid(int ordinal) => (Guid)rows[_index][ordinal]!;
        public override short GetInt16(int ordinal) => (short)rows[_index][ordinal]!;
        public override int GetInt32(int ordinal) => (int)rows[_index][ordinal]!;
        public override long GetInt64(int ordinal) => (long)rows[_index][ordinal]!;
        public override string GetName(int ordinal) => $"col{ordinal}";
        public override int GetOrdinal(string name) => throw new NotSupportedException();
        public override object GetValue(int ordinal) => rows[_index][ordinal] ?? DBNull.Value;
        public override int GetValues(object[] values) => throw new NotSupportedException();
        public override bool NextResult() => false;
        public override IEnumerator GetEnumerator() => throw new NotSupportedException();
    }
}
