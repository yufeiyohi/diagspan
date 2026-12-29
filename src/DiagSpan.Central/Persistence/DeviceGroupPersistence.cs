using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;

namespace DiagSpan.Central.Persistence;

public sealed record DeviceGroupRecord(
    string Id,
    string Name,
    IReadOnlyList<string> Cidrs,
    IReadOnlyList<string> AdGroupDns,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record PendingApprovalRouteRecord(
    string RequestId,
    string DeviceId,
    string GroupId,
    DateTimeOffset RoutedAtUtc);

public enum DeviceGroupMutationStatus
{
    Succeeded = 0,
    NotFound = 1,
    DuplicateName = 2,
    DuplicateCidr = 3,
    GroupNotEmpty = 4,
}

public sealed record DeviceGroupMutationResult(
    DeviceGroupMutationStatus Status,
    DeviceGroupRecord? Group = null);

public interface IDeviceGroupStore
{
    Task<IReadOnlyList<DeviceGroupRecord>> GetAllGroupsAsync(CancellationToken ct);
    Task<DeviceGroupRecord?> GetGroupByIdAsync(string groupId, CancellationToken ct);
    Task<IReadOnlySet<string>> GetAllowedGroupIdsForAdDnsAsync(IEnumerable<string> adGroupDns, CancellationToken ct);

    Task<DeviceGroupMutationResult> CreateGroupAsync(
        string name,
        string normalizedName,
        IReadOnlyList<string> canonicalCidrs,
        IReadOnlyList<(string Display, string Normalized)> canonicalAdDns,
        DateTimeOffset nowUtc,
        CancellationToken ct);

    Task<DeviceGroupMutationResult> UpdateGroupAsync(
        string groupId,
        string name,
        string normalizedName,
        IReadOnlyList<string> canonicalCidrs,
        IReadOnlyList<(string Display, string Normalized)> canonicalAdDns,
        DateTimeOffset nowUtc,
        CancellationToken ct);

    Task<DeviceGroupMutationStatus> DeleteGroupAsync(
        string groupId,
        IReadOnlySet<string> activePendingRequestIds,
        CancellationToken ct);

    Task<IReadOnlyDictionary<string, string>> GetAllDeviceMembershipsAsync(CancellationToken ct);
    Task<string?> GetDeviceGroupIdAsync(string deviceId, CancellationToken ct);
    Task<DeviceGroupMutationStatus> SetDeviceGroupAsync(string deviceId, string? groupId, DateTimeOffset nowUtc, CancellationToken ct);
    Task<(DeviceGroupMutationStatus Status, bool Changed)> MoveDeviceGroupAtomicallyAsync(
        string deviceId,
        string? targetGroupId,
        IReadOnlyCollection<string> affectedSessionIds,
        DateTimeOffset nowUtc,
        CancellationToken ct);
    Task RemoveDeviceMembershipAsync(string deviceId, CancellationToken ct);

    Task<IReadOnlyDictionary<string, PendingApprovalRouteRecord>> GetAllPendingRoutesAsync(CancellationToken ct);
    Task<PendingApprovalRouteRecord?> GetPendingRouteAsync(string requestId, CancellationToken ct);
    Task<DeviceGroupMutationStatus> SetPendingRouteAsync(string requestId, string deviceId, string? groupId, DateTimeOffset nowUtc, CancellationToken ct);
    Task RemovePendingRouteAsync(string requestId, CancellationToken ct);
    Task RemovePendingRoutesForDeviceAsync(string deviceId, CancellationToken ct);
    Task PruneObsoletePendingRoutesAsync(IReadOnlySet<string> activePendingRequestIds, CancellationToken ct);
}

public sealed class MySqlDeviceGroupStore : IDeviceGroupStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlDeviceGroupStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<IReadOnlyList<DeviceGroupRecord>> GetAllGroupsAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var baseGroups = new List<(string Id, string Name, DateTimeOffset CreatedAtUtc, DateTimeOffset UpdatedAtUtc)>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT id, name, created_at_utc, updated_at_utc
                FROM central_device_groups
                ORDER BY name_normalized ASC, id ASC;
                """;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                baseGroups.Add((
                    reader.GetString(0),
                    reader.GetString(1),
                    DateTimeOffset.Parse(reader.GetString(2), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
                    DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)));
            }
        }

        if (baseGroups.Count == 0)
        {
            return [];
        }

        var cidrsByGroup = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT group_id, cidr
                FROM central_device_group_cidrs
                ORDER BY group_id ASC, cidr ASC;
                """;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var gid = reader.GetString(0);
                if (!cidrsByGroup.TryGetValue(gid, out var list))
                {
                    list = [];
                    cidrsByGroup[gid] = list;
                }

                list.Add(reader.GetString(1));
            }
        }

        var dnsByGroup = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT group_id, ad_group_dn
                FROM central_device_group_ad_dns
                ORDER BY group_id ASC, ad_group_dn_normalized ASC;
                """;
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                var gid = reader.GetString(0);
                if (!dnsByGroup.TryGetValue(gid, out var list))
                {
                    list = [];
                    dnsByGroup[gid] = list;
                }

                list.Add(reader.GetString(1));
            }
        }

        return baseGroups
            .Select(g => new DeviceGroupRecord(
                Id: g.Id,
                Name: g.Name,
                Cidrs: cidrsByGroup.TryGetValue(g.Id, out var c) ? c : [],
                AdGroupDns: dnsByGroup.TryGetValue(g.Id, out var d) ? d : [],
                CreatedAtUtc: g.CreatedAtUtc,
                UpdatedAtUtc: g.UpdatedAtUtc))
            .ToList();
    }

    public async Task<DeviceGroupRecord?> GetGroupByIdAsync(string groupId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return null;
        }

        var trimmedId = groupId.Trim();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        string name;
        DateTimeOffset createdAt;
        DateTimeOffset updatedAt;

        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                SELECT name, created_at_utc, updated_at_utc
                FROM central_device_groups
                WHERE id = @id
                LIMIT 1;
                """;
            AddParam(cmd, "@id", trimmedId);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (!await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                return null;
            }

            name = reader.GetString(0);
            createdAt = DateTimeOffset.Parse(reader.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            updatedAt = DateTimeOffset.Parse(reader.GetString(2), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
        }

        var cidrs = new List<string>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT cidr FROM central_device_group_cidrs WHERE group_id = @id ORDER BY cidr ASC;";
            AddParam(cmd, "@id", trimmedId);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                cidrs.Add(reader.GetString(0));
            }
        }

        var dns = new List<string>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT ad_group_dn FROM central_device_group_ad_dns WHERE group_id = @id ORDER BY ad_group_dn_normalized ASC;";
            AddParam(cmd, "@id", trimmedId);
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                dns.Add(reader.GetString(0));
            }
        }

        return new DeviceGroupRecord(trimmedId, name, cidrs, dns, createdAt, updatedAt);
    }

    public async Task<IReadOnlySet<string>> GetAllowedGroupIdsForAdDnsAsync(
        IEnumerable<string> adGroupDns,
        CancellationToken ct)
    {
        var normalizedDns = adGroupDns
            .Where(static d => !string.IsNullOrWhiteSpace(d))
            .Select(static d => d.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var allowed = new HashSet<string>(StringComparer.Ordinal);
        if (normalizedDns.Count == 0)
        {
            return allowed;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        var paramNames = new List<string>(normalizedDns.Count);
        for (var i = 0; i < normalizedDns.Count; i++)
        {
            var pName = $"@dn{i}";
            paramNames.Add(pName);
            AddParam(cmd, pName, normalizedDns[i]);
        }

        cmd.CommandText = $"""
            SELECT DISTINCT group_id
            FROM central_device_group_ad_dns
            WHERE ad_group_dn_normalized COLLATE utf8mb4_bin IN ({string.Join(", ", paramNames)});
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            allowed.Add(reader.GetString(0));
        }

        return allowed;
    }

    public async Task<DeviceGroupMutationResult> CreateGroupAsync(
        string name,
        string normalizedName,
        IReadOnlyList<string> canonicalCidrs,
        IReadOnlyList<(string Display, string Normalized)> canonicalAdDns,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var groupId = $"grp-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        if (await NameExistsAsync(conn, tx, normalizedName, excludeGroupId: null, ct).ConfigureAwait(false))
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateName);
        }

        if (await AnyCidrExistsAsync(conn, tx, canonicalCidrs, excludeGroupId: null, ct).ConfigureAwait(false))
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateCidr);
        }

        await using (var insertGroup = conn.CreateCommand())
        {
            insertGroup.Transaction = tx;
            insertGroup.CommandText = """
                INSERT INTO central_device_groups (id, name, name_normalized, created_at_utc, updated_at_utc)
                VALUES (@id, @name, @nameNorm, @createdAt, @updatedAt);
                """;
            AddParam(insertGroup, "@id", groupId);
            AddParam(insertGroup, "@name", name);
            AddParam(insertGroup, "@nameNorm", normalizedName);
            AddParam(insertGroup, "@createdAt", isoNow);
            AddParam(insertGroup, "@updatedAt", isoNow);
            await insertGroup.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await InsertCidrsAsync(conn, tx, groupId, canonicalCidrs, ct).ConfigureAwait(false);
        await InsertAdDnsAsync(conn, tx, groupId, canonicalAdDns, ct).ConfigureAwait(false);

        await tx.CommitAsync(ct).ConfigureAwait(false);

        var record = new DeviceGroupRecord(
            Id: groupId,
            Name: name,
            Cidrs: canonicalCidrs.OrderBy(static c => c, StringComparer.Ordinal).ToList(),
            AdGroupDns: canonicalAdDns.OrderBy(static d => d.Normalized, StringComparer.Ordinal).Select(static d => d.Display).ToList(),
            CreatedAtUtc: nowUtc.ToUniversalTime(),
            UpdatedAtUtc: nowUtc.ToUniversalTime());
        return new DeviceGroupMutationResult(DeviceGroupMutationStatus.Succeeded, record);
    }

    public async Task<DeviceGroupMutationResult> UpdateGroupAsync(
        string groupId,
        string name,
        string normalizedName,
        IReadOnlyList<string> canonicalCidrs,
        IReadOnlyList<(string Display, string Normalized)> canonicalAdDns,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return new DeviceGroupMutationResult(DeviceGroupMutationStatus.NotFound);
        }

        var trimmedId = groupId.Trim();
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        var createdAtUtc = await GetCreatedAtUtcAsync(conn, tx, trimmedId, ct).ConfigureAwait(false);
        if (createdAtUtc is null)
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new DeviceGroupMutationResult(DeviceGroupMutationStatus.NotFound);
        }

        if (await NameExistsAsync(conn, tx, normalizedName, excludeGroupId: trimmedId, ct).ConfigureAwait(false))
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateName);
        }

        if (await AnyCidrExistsAsync(conn, tx, canonicalCidrs, excludeGroupId: trimmedId, ct).ConfigureAwait(false))
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return new DeviceGroupMutationResult(DeviceGroupMutationStatus.DuplicateCidr);
        }

        await using (var updateGroup = conn.CreateCommand())
        {
            updateGroup.Transaction = tx;
            updateGroup.CommandText = """
                UPDATE central_device_groups
                SET name = @name, name_normalized = @nameNorm, updated_at_utc = @updatedAt
                WHERE id = @id;
                """;
            AddParam(updateGroup, "@id", trimmedId);
            AddParam(updateGroup, "@name", name);
            AddParam(updateGroup, "@nameNorm", normalizedName);
            AddParam(updateGroup, "@updatedAt", isoNow);
            await updateGroup.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var clearCidrs = conn.CreateCommand())
        {
            clearCidrs.Transaction = tx;
            clearCidrs.CommandText = "DELETE FROM central_device_group_cidrs WHERE group_id = @id;";
            AddParam(clearCidrs, "@id", trimmedId);
            await clearCidrs.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var clearDns = conn.CreateCommand())
        {
            clearDns.Transaction = tx;
            clearDns.CommandText = "DELETE FROM central_device_group_ad_dns WHERE group_id = @id;";
            AddParam(clearDns, "@id", trimmedId);
            await clearDns.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await InsertCidrsAsync(conn, tx, trimmedId, canonicalCidrs, ct).ConfigureAwait(false);
        await InsertAdDnsAsync(conn, tx, trimmedId, canonicalAdDns, ct).ConfigureAwait(false);

        await tx.CommitAsync(ct).ConfigureAwait(false);

        var record = new DeviceGroupRecord(
            Id: trimmedId,
            Name: name,
            Cidrs: canonicalCidrs.OrderBy(static c => c, StringComparer.Ordinal).ToList(),
            AdGroupDns: canonicalAdDns.OrderBy(static d => d.Normalized, StringComparer.Ordinal).Select(static d => d.Display).ToList(),
            CreatedAtUtc: createdAtUtc.Value,
            UpdatedAtUtc: nowUtc.ToUniversalTime());
        return new DeviceGroupMutationResult(DeviceGroupMutationStatus.Succeeded, record);
    }

    public async Task<DeviceGroupMutationStatus> DeleteGroupAsync(
        string groupId,
        IReadOnlySet<string> activePendingRequestIds,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(groupId))
        {
            return DeviceGroupMutationStatus.NotFound;
        }

        var trimmedId = groupId.Trim();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        if (await GetCreatedAtUtcAsync(conn, tx, trimmedId, ct).ConfigureAwait(false) is null)
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return DeviceGroupMutationStatus.NotFound;
        }

        // Prune stale pending routes (expired/cancelled requests) referencing this group before emptiness check.
        var routedRequestIds = new List<string>();
        await using (var readRoutes = conn.CreateCommand())
        {
            readRoutes.Transaction = tx;
            readRoutes.CommandText = "SELECT request_id FROM central_pending_approval_routes WHERE group_id = @id;";
            AddParam(readRoutes, "@id", trimmedId);
            await using var reader = await readRoutes.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                routedRequestIds.Add(reader.GetString(0));
            }
        }

        var hasActivePending = false;
        foreach (var reqId in routedRequestIds)
        {
            if (activePendingRequestIds.Contains(reqId))
            {
                hasActivePending = true;
            }
            else
            {
                await using var delStale = conn.CreateCommand();
                delStale.Transaction = tx;
                delStale.CommandText = "DELETE FROM central_pending_approval_routes WHERE request_id = @reqId;";
                AddParam(delStale, "@reqId", reqId);
                await delStale.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
        }

        if (hasActivePending)
        {
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return DeviceGroupMutationStatus.GroupNotEmpty;
        }

        await using (var countMembers = conn.CreateCommand())
        {
            countMembers.Transaction = tx;
            countMembers.CommandText = "SELECT 1 FROM central_device_group_memberships WHERE group_id = @id LIMIT 1;";
            AddParam(countMembers, "@id", trimmedId);
            if (await countMembers.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null)
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                return DeviceGroupMutationStatus.GroupNotEmpty;
            }
        }

        await using (var delGroup = conn.CreateCommand())
        {
            delGroup.Transaction = tx;
            delGroup.CommandText = "DELETE FROM central_device_groups WHERE id = @id;";
            AddParam(delGroup, "@id", trimmedId);
            var affected = await delGroup.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            if (affected == 0)
            {
                await tx.RollbackAsync(ct).ConfigureAwait(false);
                return DeviceGroupMutationStatus.NotFound;
            }
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return DeviceGroupMutationStatus.Succeeded;
    }

    public async Task<IReadOnlyDictionary<string, string>> GetAllDeviceMembershipsAsync(CancellationToken ct)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT device_id, group_id FROM central_device_group_memberships;";
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            result[reader.GetString(0)] = reader.GetString(1);
        }

        return result;
    }

    public async Task<string?> GetDeviceGroupIdAsync(string deviceId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT group_id FROM central_device_group_memberships WHERE device_id = @deviceId LIMIT 1;";
        AddParam(cmd, "@deviceId", deviceId.Trim().ToLowerInvariant());
        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
    }

    public async Task<DeviceGroupMutationStatus> SetDeviceGroupAsync(
        string deviceId,
        string? groupId,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var normDevice = deviceId.Trim().ToLowerInvariant();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        if (groupId is null)
        {
            await using var del = conn.CreateCommand();
            del.Transaction = tx;
            del.CommandText = "DELETE FROM central_device_group_memberships WHERE device_id = @deviceId;";
            AddParam(del, "@deviceId", normDevice);
            await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return DeviceGroupMutationStatus.Succeeded;
        }

        var trimmedGroup = groupId.Trim();
        if (await GetCreatedAtUtcAsync(conn, tx, trimmedGroup, ct).ConfigureAwait(false) is null)
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return DeviceGroupMutationStatus.NotFound;
        }

        await using (var upsert = conn.CreateCommand())
        {
            upsert.Transaction = tx;
            upsert.CommandText = """
                INSERT INTO central_device_group_memberships (device_id, group_id, assigned_at_utc)
                VALUES (@deviceId, @groupId, @assignedAt)
                ON DUPLICATE KEY UPDATE
                    group_id = @groupId,
                    assigned_at_utc = @assignedAt;
                """;
            AddParam(upsert, "@deviceId", normDevice);
            AddParam(upsert, "@groupId", trimmedGroup);
            AddParam(upsert, "@assignedAt", nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return DeviceGroupMutationStatus.Succeeded;
    }

    public async Task<(DeviceGroupMutationStatus Status, bool Changed)> MoveDeviceGroupAtomicallyAsync(
        string deviceId,
        string? targetGroupId,
        IReadOnlyCollection<string> affectedSessionIds,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var normDevice = deviceId.Trim().ToLowerInvariant();
        var cleanTarget = targetGroupId?.Trim();

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        // Prevalidate target group exists BEFORE touching membership, ownership, or work.
        if (cleanTarget is not null
            && await GetCreatedAtUtcAsync(conn, tx, cleanTarget, ct).ConfigureAwait(false) is null)
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return (DeviceGroupMutationStatus.NotFound, false);
        }

        string? previousGroupId;
        await using (var readCurrent = conn.CreateCommand())
        {
            readCurrent.Transaction = tx;
            readCurrent.CommandText = "SELECT group_id FROM central_device_group_memberships WHERE device_id = @deviceId LIMIT 1;";
            AddParam(readCurrent, "@deviceId", normDevice);
            previousGroupId = await readCurrent.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
        }

        // No-op move: retain membership, session ownership, and session work untouched.
        if (string.Equals(previousGroupId, cleanTarget, StringComparison.Ordinal))
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return (DeviceGroupMutationStatus.Succeeded, false);
        }

        if (cleanTarget is null)
        {
            await using var delMembership = conn.CreateCommand();
            delMembership.Transaction = tx;
            delMembership.CommandText = "DELETE FROM central_device_group_memberships WHERE device_id = @deviceId;";
            AddParam(delMembership, "@deviceId", normDevice);
            await delMembership.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await using var upsertMembership = conn.CreateCommand();
            upsertMembership.Transaction = tx;
            upsertMembership.CommandText = """
                INSERT INTO central_device_group_memberships (device_id, group_id, assigned_at_utc)
                VALUES (@deviceId, @groupId, @assignedAt)
                ON DUPLICATE KEY UPDATE
                    group_id = @groupId,
                    assigned_at_utc = @assignedAt;
                """;
            AddParam(upsertMembership, "@deviceId", normDevice);
            AddParam(upsertMembership, "@groupId", cleanTarget);
            AddParam(upsertMembership, "@assignedAt", nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            await upsertMembership.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        var sessionIds = affectedSessionIds
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (sessionIds.Count > 0)
        {
            await DeleteBySessionIdsInTransactionAsync(conn, tx, "central_session_ownership", sessionIds, ct).ConfigureAwait(false);
            await DeleteBySessionIdsInTransactionAsync(conn, tx, "central_session_work", sessionIds, ct).ConfigureAwait(false);
        }

        // Permanently invalidate prior snapshots for the moved device in the same transaction without deleting unexpired rows.
        await using (var invSnaps = conn.CreateCommand())
        {
            invSnaps.Transaction = tx;
            invSnaps.CommandText = """
                UPDATE central_diagnostic_snapshots
                SET invalidated_at_utc = @invalidatedAt
                WHERE device_id = @deviceId
                  AND invalidated_at_utc IS NULL;
                """;
            AddParam(invSnaps, "@invalidatedAt", nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            AddParam(invSnaps, "@deviceId", normDevice);
            await invSnaps.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return (DeviceGroupMutationStatus.Succeeded, true);
    }

    private static async Task DeleteBySessionIdsInTransactionAsync(
        DbConnection conn,
        DbTransaction tx,
        string tableName,
        IReadOnlyList<string> sessionIds,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        var paramNames = new List<string>(sessionIds.Count);
        for (var i = 0; i < sessionIds.Count; i++)
        {
            var p = $"@sid{i}";
            paramNames.Add(p);
            AddParam(cmd, p, sessionIds[i]);
        }

        cmd.CommandText = $"DELETE FROM {tableName} WHERE session_id IN ({string.Join(", ", paramNames)});";
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task RemoveDeviceMembershipAsync(string deviceId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM central_device_group_memberships WHERE device_id = @deviceId;";
        AddParam(cmd, "@deviceId", deviceId.Trim().ToLowerInvariant());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyDictionary<string, PendingApprovalRouteRecord>> GetAllPendingRoutesAsync(CancellationToken ct)
    {
        var result = new Dictionary<string, PendingApprovalRouteRecord>(StringComparer.Ordinal);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT request_id, device_id, group_id, routed_at_utc FROM central_pending_approval_routes;";
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var rec = new PendingApprovalRouteRecord(
                RequestId: reader.GetString(0),
                DeviceId: reader.GetString(1),
                GroupId: reader.GetString(2),
                RoutedAtUtc: DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
            result[rec.RequestId] = rec;
        }

        return result;
    }

    public async Task<PendingApprovalRouteRecord?> GetPendingRouteAsync(string requestId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT request_id, device_id, group_id, routed_at_utc
            FROM central_pending_approval_routes
            WHERE request_id = @requestId
            LIMIT 1;
            """;
        AddParam(cmd, "@requestId", requestId.Trim());
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new PendingApprovalRouteRecord(
            RequestId: reader.GetString(0),
            DeviceId: reader.GetString(1),
            GroupId: reader.GetString(2),
            RoutedAtUtc: DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
    }

    public async Task<DeviceGroupMutationStatus> SetPendingRouteAsync(
        string requestId,
        string deviceId,
        string? groupId,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var trimmedReq = requestId.Trim();
        var normDevice = deviceId.Trim().ToLowerInvariant();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        if (groupId is null)
        {
            await using var del = conn.CreateCommand();
            del.Transaction = tx;
            del.CommandText = "DELETE FROM central_pending_approval_routes WHERE request_id = @requestId;";
            AddParam(del, "@requestId", trimmedReq);
            await del.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
            return DeviceGroupMutationStatus.Succeeded;
        }

        var trimmedGroup = groupId.Trim();
        if (await GetCreatedAtUtcAsync(conn, tx, trimmedGroup, ct).ConfigureAwait(false) is null)
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return DeviceGroupMutationStatus.NotFound;
        }

        await using (var upsert = conn.CreateCommand())
        {
            upsert.Transaction = tx;
            upsert.CommandText = """
                INSERT INTO central_pending_approval_routes (request_id, device_id, group_id, routed_at_utc)
                VALUES (@requestId, @deviceId, @groupId, @routedAt)
                ON DUPLICATE KEY UPDATE
                    device_id = @deviceId,
                    group_id = @groupId,
                    routed_at_utc = @routedAt;
                """;
            AddParam(upsert, "@requestId", trimmedReq);
            AddParam(upsert, "@deviceId", normDevice);
            AddParam(upsert, "@groupId", trimmedGroup);
            AddParam(upsert, "@routedAt", nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            await upsert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return DeviceGroupMutationStatus.Succeeded;
    }

    public async Task RemovePendingRouteAsync(string requestId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM central_pending_approval_routes WHERE request_id = @requestId;";
        AddParam(cmd, "@requestId", requestId.Trim());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task RemovePendingRoutesForDeviceAsync(string deviceId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM central_pending_approval_routes WHERE device_id = @deviceId;";
        AddParam(cmd, "@deviceId", deviceId.Trim().ToLowerInvariant());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task PruneObsoletePendingRoutesAsync(IReadOnlySet<string> activePendingRequestIds, CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        if (activePendingRequestIds.Count == 0)
        {
            cmd.CommandText = "DELETE FROM central_pending_approval_routes;";
        }
        else
        {
            var ids = activePendingRequestIds.ToList();
            var paramNames = new List<string>(ids.Count);
            for (var i = 0; i < ids.Count; i++)
            {
                var p = $"@active{i}";
                paramNames.Add(p);
                AddParam(cmd, p, ids[i]);
            }

            cmd.CommandText = $"DELETE FROM central_pending_approval_routes WHERE request_id NOT IN ({string.Join(", ", paramNames)});";
        }

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<DateTimeOffset?> GetCreatedAtUtcAsync(
        DbConnection conn,
        DbTransaction tx,
        string groupId,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "SELECT created_at_utc FROM central_device_groups WHERE id = @id LIMIT 1;";
        AddParam(cmd, "@id", groupId);
        var val = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
        return val is null
            ? null
            : DateTimeOffset.Parse(val, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
    }

    private static async Task<bool> NameExistsAsync(
        DbConnection conn,
        DbTransaction tx,
        string normalizedName,
        string? excludeGroupId,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        if (excludeGroupId is null)
        {
            cmd.CommandText = "SELECT 1 FROM central_device_groups WHERE name_normalized = @nameNorm LIMIT 1;";
            AddParam(cmd, "@nameNorm", normalizedName);
        }
        else
        {
            cmd.CommandText = "SELECT 1 FROM central_device_groups WHERE name_normalized = @nameNorm AND id <> @excludeId LIMIT 1;";
            AddParam(cmd, "@nameNorm", normalizedName);
            AddParam(cmd, "@excludeId", excludeGroupId);
        }

        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null;
    }

    private static async Task<bool> AnyCidrExistsAsync(
        DbConnection conn,
        DbTransaction tx,
        IReadOnlyList<string> canonicalCidrs,
        string? excludeGroupId,
        CancellationToken ct)
    {
        if (canonicalCidrs.Count == 0)
        {
            return false;
        }

        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        var paramNames = new List<string>(canonicalCidrs.Count);
        for (var i = 0; i < canonicalCidrs.Count; i++)
        {
            var p = $"@cidr{i}";
            paramNames.Add(p);
            AddParam(cmd, p, canonicalCidrs[i]);
        }

        if (excludeGroupId is null)
        {
            cmd.CommandText = $"SELECT 1 FROM central_device_group_cidrs WHERE cidr IN ({string.Join(", ", paramNames)}) LIMIT 1;";
        }
        else
        {
            cmd.CommandText = $"SELECT 1 FROM central_device_group_cidrs WHERE cidr IN ({string.Join(", ", paramNames)}) AND group_id <> @excludeId LIMIT 1;";
            AddParam(cmd, "@excludeId", excludeGroupId);
        }

        return await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false) is not null;
    }

    private static async Task InsertCidrsAsync(
        DbConnection conn,
        DbTransaction tx,
        string groupId,
        IReadOnlyList<string> cidrs,
        CancellationToken ct)
    {
        foreach (var cidr in cidrs)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "INSERT INTO central_device_group_cidrs (cidr, group_id) VALUES (@cidr, @groupId);";
            AddParam(cmd, "@cidr", cidr);
            AddParam(cmd, "@groupId", groupId);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task InsertAdDnsAsync(
        DbConnection conn,
        DbTransaction tx,
        string groupId,
        IReadOnlyList<(string Display, string Normalized)> adDns,
        CancellationToken ct)
    {
        foreach (var (display, normalized) in adDns)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO central_device_group_ad_dns (group_id, ad_group_dn_normalized, ad_group_dn)
                VALUES (@groupId, @dnNorm, @dnDisplay);
                """;
            AddParam(cmd, "@groupId", groupId);
            AddParam(cmd, "@dnNorm", normalized);
            AddParam(cmd, "@dnDisplay", display);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}
