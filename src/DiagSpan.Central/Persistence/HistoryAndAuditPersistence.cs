using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Security;
using DiagSpan.Core.Storage;

namespace DiagSpan.Central.Persistence;

public sealed record HistoryUserGrantRecord(
    string UserId,
    bool CanView,
    bool CanSave,
    DateTimeOffset? UpdatedAtUtc)
{
    public static HistoryUserGrantRecord DefaultFor(string userId) => new(userId, false, false, null);
}

public sealed record DiagnosticSnapshotRecord(
    string Id,
    string SessionId,
    string DeviceId,
    DateTimeOffset DeviceApprovedAtUtc,
    string ComputerName,
    string? GroupId,
    long Generation,
    DateTimeOffset CapturedAtUtc,
    string Reason,
    string Ticket,
    string Notes,
    int WorkRevision,
    DateTimeOffset? WorkUpdatedAtUtc,
    string? WorkUpdatedBy,
    bool HasDetails,
    string OverviewJson,
    string? DetailsJson,
    int PayloadBytes,
    DateTimeOffset OverviewExpiresAtUtc,
    DateTimeOffset? DetailsExpiresAtUtc,
    DateTimeOffset? InvalidatedAtUtc = null);

public sealed record HistoryPageQuery(
    DateTimeOffset NowUtc,
    StaffAccessScope Scope,
    bool IncludeTicket,
    string? DeviceIdFilter,
    string? SessionIdFilter,
    string? TicketContainsFilter,
    int Offset,
    int Limit);

public sealed record HistoryMetadataRow(
    string Id,
    string SessionId,
    string DeviceId,
    string ComputerName,
    string? GroupId,
    long Generation,
    DateTimeOffset CapturedAtUtc,
    string Reason,
    string? Ticket,
    bool HasDetails,
    DateTimeOffset? DetailsExpiresAtUtc);

public interface IHistoryStore
{
    Task<HistorySettingsDto> GetSettingsAsync(CancellationToken ct);
    Task UpdateSettingsAsync(HistorySettingsDto settings, DateTimeOffset nowUtc, CancellationToken ct);
    Task<DateTimeOffset?> GetLastCleanupAtUtcAsync(CancellationToken ct);
    Task SetLastCleanupAtUtcAsync(DateTimeOffset cleanedAtUtc, CancellationToken ct);

    Task<HistoryUserGrantRecord> GetUserGrantAsync(string userId, CancellationToken ct);
    Task<IReadOnlyDictionary<string, HistoryUserGrantRecord>> GetAllUserGrantsAsync(CancellationToken ct);
    Task UpdateUserGrantAsync(string userId, bool canView, bool canSave, DateTimeOffset nowUtc, CancellationToken ct);

    Task<DiagnosticSnapshotRecord> SaveSnapshotAsync(
        DiagnosticSnapshotRecord snapshot,
        bool replaceExistingForDevice,
        CancellationToken ct);
    Task<DiagnosticSnapshotRecord?> GetSnapshotByIdAsync(string snapshotId, CancellationToken ct);
    Task<(IReadOnlyList<HistoryMetadataRow> Items, int TotalCount)> QueryAuthorizedPageAsync(
        HistoryPageQuery query,
        CancellationToken ct);
    Task InvalidateForDeviceAsync(string deviceId, DateTimeOffset invalidatedAtUtc, CancellationToken ct);

    Task<(int SnapshotsDeleted, int DetailsCleared)> CleanupExpiredAsync(DateTimeOffset nowUtc, int batchSize, CancellationToken ct);
    Task<(int SnapshotCount, long SnapshotBytes, DateTimeOffset? LastCleanupAtUtc)> GetUsageAsync(CancellationToken ct);
}

public interface IAuditStore
{
    Task RecordAsync(
        DateTimeOffset atUtc,
        string source,
        string actor,
        string action,
        string? target,
        string outcome,
        CancellationToken ct);

    Task<(IReadOnlyList<AuditRowDto> Items, int TotalCount)> QueryAsync(
        string? sourceFilter,
        string? actionFilter,
        DateTimeOffset minWebSystemAtUtc,
        DateTimeOffset minMcpAtUtc,
        int offset,
        int limit,
        CancellationToken ct);

    Task<int> DeleteExpiredInBatchesAsync(
        DateTimeOffset webSystemCutoffUtc,
        DateTimeOffset mcpCutoffUtc,
        int batchSize,
        CancellationToken ct);

    Task<int> GetCountAsync(CancellationToken ct);
}

public sealed class MySqlHistoryStore : IHistoryStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlHistoryStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<HistorySettingsDto> GetSettingsAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT mode, overview_days, details_days, audit_days, mcp_days, cleanup_hour_utc
            FROM central_history_settings
            WHERE singleton_id = 1
            LIMIT 1;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return HistorySettingsDto.Default;
        }

        var mode = reader.GetString(0);
        return new HistorySettingsDto(
            Mode: HistoryModes.IsValid(mode) ? mode : HistoryModes.Off,
            OverviewDays: Convert.ToInt32(reader.GetValue(1), CultureInfo.InvariantCulture),
            DetailsDays: Convert.ToInt32(reader.GetValue(2), CultureInfo.InvariantCulture),
            AuditDays: Convert.ToInt32(reader.GetValue(3), CultureInfo.InvariantCulture),
            McpDays: Convert.ToInt32(reader.GetValue(4), CultureInfo.InvariantCulture),
            CleanupHourUtc: Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture));
    }

    public async Task UpdateSettingsAsync(HistorySettingsDto settings, DateTimeOffset nowUtc, CancellationToken ct)
    {
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_history_settings
                (singleton_id, mode, overview_days, details_days, audit_days, mcp_days, cleanup_hour_utc, last_cleanup_at_utc, updated_at_utc)
            VALUES
                (1, @mode, @overviewDays, @detailsDays, @auditDays, @mcpDays, @cleanupHour, NULL, @updatedAt)
            ON DUPLICATE KEY UPDATE
                mode = @mode,
                overview_days = @overviewDays,
                details_days = @detailsDays,
                audit_days = @auditDays,
                mcp_days = @mcpDays,
                cleanup_hour_utc = @cleanupHour,
                updated_at_utc = @updatedAt;
            """;
        AddParam(cmd, "@mode", settings.Mode);
        AddParam(cmd, "@overviewDays", settings.OverviewDays);
        AddParam(cmd, "@detailsDays", settings.DetailsDays);
        AddParam(cmd, "@auditDays", settings.AuditDays);
        AddParam(cmd, "@mcpDays", settings.McpDays);
        AddParam(cmd, "@cleanupHour", settings.CleanupHourUtc);
        AddParam(cmd, "@updatedAt", isoNow);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<DateTimeOffset?> GetLastCleanupAtUtcAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT last_cleanup_at_utc FROM central_history_settings WHERE singleton_id = 1 LIMIT 1;";
        var raw = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        if (raw is null or DBNull)
        {
            return null;
        }

        var s = Convert.ToString(raw, CultureInfo.InvariantCulture);
        return string.IsNullOrWhiteSpace(s)
            ? null
            : DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();
    }

    public async Task SetLastCleanupAtUtcAsync(DateTimeOffset cleanedAtUtc, CancellationToken ct)
    {
        var isoNow = cleanedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_history_settings
                (singleton_id, mode, overview_days, details_days, audit_days, mcp_days, cleanup_hour_utc, last_cleanup_at_utc, updated_at_utc)
            VALUES
                (1, @mode, @overviewDays, @detailsDays, @auditDays, @mcpDays, @cleanupHour, @cleanedAt, @cleanedAt)
            ON DUPLICATE KEY UPDATE
                last_cleanup_at_utc = @cleanedAt;
            """;
        AddParam(cmd, "@mode", HistorySettingsDto.Default.Mode);
        AddParam(cmd, "@overviewDays", HistorySettingsDto.Default.OverviewDays);
        AddParam(cmd, "@detailsDays", HistorySettingsDto.Default.DetailsDays);
        AddParam(cmd, "@auditDays", HistorySettingsDto.Default.AuditDays);
        AddParam(cmd, "@mcpDays", HistorySettingsDto.Default.McpDays);
        AddParam(cmd, "@cleanupHour", HistorySettingsDto.Default.CleanupHourUtc);
        AddParam(cmd, "@cleanedAt", isoNow);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<HistoryUserGrantRecord> GetUserGrantAsync(string userId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return HistoryUserGrantRecord.DefaultFor(string.Empty);
        }

        var trimmed = userId.Trim();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT user_id, can_view, can_save, updated_at_utc
            FROM central_history_user_grants
            WHERE user_id = @userId
            LIMIT 1;
            """;
        AddParam(cmd, "@userId", trimmed);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return HistoryUserGrantRecord.DefaultFor(trimmed);
        }

        return new HistoryUserGrantRecord(
            UserId: reader.GetString(0),
            CanView: Convert.ToInt32(reader.GetValue(1), CultureInfo.InvariantCulture) != 0,
            CanSave: Convert.ToInt32(reader.GetValue(2), CultureInfo.InvariantCulture) != 0,
            UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());
    }

    public async Task<IReadOnlyDictionary<string, HistoryUserGrantRecord>> GetAllUserGrantsAsync(CancellationToken ct)
    {
        var result = new Dictionary<string, HistoryUserGrantRecord>(StringComparer.Ordinal);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT user_id, can_view, can_save, updated_at_utc FROM central_history_user_grants;";

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var id = reader.GetString(0);
            result[id] = new HistoryUserGrantRecord(
                UserId: id,
                CanView: Convert.ToInt32(reader.GetValue(1), CultureInfo.InvariantCulture) != 0,
                CanSave: Convert.ToInt32(reader.GetValue(2), CultureInfo.InvariantCulture) != 0,
                UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());
        }

        return result;
    }

    public async Task UpdateUserGrantAsync(string userId, bool canView, bool canSave, DateTimeOffset nowUtc, CancellationToken ct)
    {
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_history_user_grants (user_id, can_view, can_save, updated_at_utc)
            VALUES (@userId, @canView, @canSave, @updatedAt)
            ON DUPLICATE KEY UPDATE
                can_view = @canView,
                can_save = @canSave,
                updated_at_utc = @updatedAt;
            """;
        AddParam(cmd, "@userId", userId.Trim());
        AddParam(cmd, "@canView", canView ? 1 : 0);
        AddParam(cmd, "@canSave", canSave ? 1 : 0);
        AddParam(cmd, "@updatedAt", isoNow);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<DiagnosticSnapshotRecord> SaveSnapshotAsync(
        DiagnosticSnapshotRecord snapshot,
        bool replaceExistingForDevice,
        CancellationToken ct)
    {
        var normDevice = snapshot.DeviceId.Trim().ToLowerInvariant();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);

        // True replacement occurs ONLY on explicit save in "latest" mode (invalidated historical rows age out via retention).
        if (replaceExistingForDevice)
        {
            await using var delCmd = conn.CreateCommand();
            delCmd.Transaction = tx;
            delCmd.CommandText = "DELETE FROM central_diagnostic_snapshots WHERE device_id = @deviceId AND invalidated_at_utc IS NULL;";
            AddParam(delCmd, "@deviceId", normDevice);
            await delCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using (var insCmd = conn.CreateCommand())
        {
            insCmd.Transaction = tx;
            insCmd.CommandText = """
                INSERT INTO central_diagnostic_snapshots (
                    id, session_id, device_id, device_approved_at_utc, computer_name, group_id,
                    generation, captured_at_utc, reason, ticket, notes, work_revision,
                    work_updated_at_utc, work_updated_by, has_details, overview_json, details_json,
                    payload_bytes, overview_expires_at_utc, details_expires_at_utc, invalidated_at_utc)
                VALUES (
                    @id, @sessionId, @deviceId, @deviceApprovedAt, @computerName, @groupId,
                    @generation, @capturedAt, @reason, @ticket, @notes, @workRevision,
                    @workUpdatedAt, @workUpdatedBy, @hasDetails, @overviewJson, @detailsJson,
                    @payloadBytes, @overviewExpiresAt, @detailsExpiresAt, NULL);
                """;
            AddParam(insCmd, "@id", snapshot.Id);
            AddParam(insCmd, "@sessionId", snapshot.SessionId);
            AddParam(insCmd, "@deviceId", normDevice);
            AddParam(insCmd, "@deviceApprovedAt", snapshot.DeviceApprovedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            AddParam(insCmd, "@computerName", snapshot.ComputerName);
            AddParam(insCmd, "@groupId", (object?)snapshot.GroupId ?? DBNull.Value);
            AddParam(insCmd, "@generation", snapshot.Generation);
            AddParam(insCmd, "@capturedAt", snapshot.CapturedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            AddParam(insCmd, "@reason", snapshot.Reason);
            AddParam(insCmd, "@ticket", snapshot.Ticket);
            AddParam(insCmd, "@notes", snapshot.Notes);
            AddParam(insCmd, "@workRevision", snapshot.WorkRevision);
            AddParam(insCmd, "@workUpdatedAt", snapshot.WorkUpdatedAtUtc.HasValue
                ? snapshot.WorkUpdatedAtUtc.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)
                : DBNull.Value);
            AddParam(insCmd, "@workUpdatedBy", (object?)snapshot.WorkUpdatedBy ?? DBNull.Value);
            AddParam(insCmd, "@hasDetails", snapshot.HasDetails ? 1 : 0);
            AddParam(insCmd, "@overviewJson", snapshot.OverviewJson);
            AddParam(insCmd, "@detailsJson", (object?)snapshot.DetailsJson ?? DBNull.Value);
            AddParam(insCmd, "@payloadBytes", snapshot.PayloadBytes);
            AddParam(insCmd, "@overviewExpiresAt", snapshot.OverviewExpiresAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            AddParam(insCmd, "@detailsExpiresAt", snapshot.DetailsExpiresAtUtc.HasValue
                ? snapshot.DetailsExpiresAtUtc.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)
                : DBNull.Value);
            await insCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);
        return snapshot with { DeviceId = normDevice, InvalidatedAtUtc = null };
    }

    public async Task<DiagnosticSnapshotRecord?> GetSnapshotByIdAsync(string snapshotId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, session_id, device_id, device_approved_at_utc, computer_name, group_id,
                   generation, captured_at_utc, reason, ticket, notes, work_revision,
                   work_updated_at_utc, work_updated_by, has_details, overview_json, details_json,
                   payload_bytes, overview_expires_at_utc, details_expires_at_utc, invalidated_at_utc
            FROM central_diagnostic_snapshots
            WHERE id = @id
            LIMIT 1;
            """;
        AddParam(cmd, "@id", snapshotId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadSnapshot(reader) : null;
    }

    /// <summary>
    /// Authorized, SQL-paged metadata-only listing: filters invalidation, expiration, trust approval
    /// epoch, current membership match, and allowed groups BEFORE COUNT(*) and LIMIT/OFFSET with zero N+1.
    /// Never selects notes, overview_json, or details_json (and omits ticket completely for MCP).
    /// </summary>
    public async Task<(IReadOnlyList<HistoryMetadataRow> Items, int TotalCount)> QueryAuthorizedPageAsync(
        HistoryPageQuery query,
        CancellationToken ct)
    {
        if (!query.Scope.HasAllDevicesScope && query.Scope.AllowedGroupIds.Count == 0)
        {
            return ([], 0);
        }

        var isoNow = query.NowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var orderedGroups = query.Scope.HasAllDevicesScope
            ? []
            : query.Scope.AllowedGroupIds.OrderBy(static g => g, StringComparer.Ordinal).ToList();

        var fromWhere = new StringBuilder("""
            FROM central_diagnostic_snapshots s
            INNER JOIN central_trusted_devices td
                ON td.client_key_id COLLATE utf8mb4_bin = s.device_id
                AND td.first_approved_at_utc = s.device_approved_at_utc
            LEFT JOIN central_device_group_memberships m
                ON m.device_id COLLATE utf8mb4_bin = s.device_id
            WHERE s.invalidated_at_utc IS NULL
              AND s.overview_expires_at_utc > @nowUtc
              AND ((s.group_id IS NULL AND m.group_id IS NULL) OR s.group_id = m.group_id)
            """);

        if (!query.Scope.HasAllDevicesScope)
        {
            var placeholders = new string[orderedGroups.Count];
            for (var i = 0; i < orderedGroups.Count; i++)
            {
                placeholders[i] = $"@g{i}";
            }

            fromWhere.Append($" AND s.group_id IN ({string.Join(", ", placeholders)})");
        }

        var hasDevice = !string.IsNullOrWhiteSpace(query.DeviceIdFilter);
        var hasSession = !string.IsNullOrWhiteSpace(query.SessionIdFilter);
        var hasTicket = query.IncludeTicket && !string.IsNullOrWhiteSpace(query.TicketContainsFilter);

        if (hasDevice) fromWhere.Append(" AND s.device_id = @deviceId");
        if (hasSession) fromWhere.Append(" AND s.session_id = @sessionId");
        if (hasTicket) fromWhere.Append(" AND LOWER(s.ticket) LIKE @ticketLike ESCAPE '\\\\'");

        void BindCommonParams(DbCommand cmd)
        {
            AddParam(cmd, "@nowUtc", isoNow);
            for (var i = 0; i < orderedGroups.Count; i++)
            {
                AddParam(cmd, $"@g{i}", orderedGroups[i]);
            }

            if (hasDevice) AddParam(cmd, "@deviceId", query.DeviceIdFilter!.Trim().ToLowerInvariant());
            if (hasSession) AddParam(cmd, "@sessionId", query.SessionIdFilter!.Trim());
            if (hasTicket)
            {
                var escaped = EscapeLike(query.TicketContainsFilter!.Trim().ToLowerInvariant());
                AddParam(cmd, "@ticketLike", $"%{escaped}%");
            }
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        int totalCount;
        await using (var countCmd = conn.CreateCommand())
        {
            countCmd.CommandText = $"SELECT COUNT(*) {fromWhere};";
            BindCommonParams(countCmd);
            totalCount = Convert.ToInt32(await countCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }

        if (totalCount == 0 || query.Offset >= totalCount)
        {
            return ([], totalCount);
        }

        var items = new List<HistoryMetadataRow>();
        await using (var pageCmd = conn.CreateCommand())
        {
            var selectCols = query.IncludeTicket
                ? "s.id, s.session_id, s.device_id, s.computer_name, s.group_id, s.generation, s.captured_at_utc, s.reason, s.ticket, s.has_details, s.details_expires_at_utc"
                : "s.id, s.session_id, s.device_id, s.computer_name, s.group_id, s.generation, s.captured_at_utc, s.reason, s.has_details, s.details_expires_at_utc";

            pageCmd.CommandText = $"""
                SELECT {selectCols}
                {fromWhere}
                ORDER BY s.captured_at_utc DESC, s.id ASC
                LIMIT @limit OFFSET @offset;
                """;
            BindCommonParams(pageCmd);
            AddParam(pageCmd, "@limit", query.Limit);
            AddParam(pageCmd, "@offset", query.Offset);

            await using var reader = await pageCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                if (query.IncludeTicket)
                {
                    items.Add(new HistoryMetadataRow(
                        Id: reader.GetString(0),
                        SessionId: reader.GetString(1),
                        DeviceId: reader.GetString(2),
                        ComputerName: reader.GetString(3),
                        GroupId: reader.IsDBNull(4) ? null : reader.GetString(4),
                        Generation: Convert.ToInt64(reader.GetValue(5), CultureInfo.InvariantCulture),
                        CapturedAtUtc: DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
                        Reason: reader.GetString(7),
                        Ticket: reader.GetString(8),
                        HasDetails: Convert.ToInt32(reader.GetValue(9), CultureInfo.InvariantCulture) != 0,
                        DetailsExpiresAtUtc: reader.IsDBNull(10)
                            ? null
                            : DateTimeOffset.Parse(reader.GetString(10), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime()));
                }
                else
                {
                    items.Add(new HistoryMetadataRow(
                        Id: reader.GetString(0),
                        SessionId: reader.GetString(1),
                        DeviceId: reader.GetString(2),
                        ComputerName: reader.GetString(3),
                        GroupId: reader.IsDBNull(4) ? null : reader.GetString(4),
                        Generation: Convert.ToInt64(reader.GetValue(5), CultureInfo.InvariantCulture),
                        CapturedAtUtc: DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
                        Reason: reader.GetString(7),
                        Ticket: null,
                        HasDetails: Convert.ToInt32(reader.GetValue(8), CultureInfo.InvariantCulture) != 0,
                        DetailsExpiresAtUtc: reader.IsDBNull(9)
                            ? null
                            : DateTimeOffset.Parse(reader.GetString(9), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime()));
                }
            }
        }

        return (items, totalCount);
    }

    /// <summary>
    /// Permanently marks snapshots for the device inaccessible without deleting unexpired rows;
    /// rows subsequently age out through scheduled/manual retention cleanup.
    /// </summary>
    public async Task InvalidateForDeviceAsync(string deviceId, DateTimeOffset invalidatedAtUtc, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE central_diagnostic_snapshots
            SET invalidated_at_utc = @invalidatedAt
            WHERE device_id = @deviceId
              AND invalidated_at_utc IS NULL;
            """;
        AddParam(cmd, "@invalidatedAt", invalidatedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        AddParam(cmd, "@deviceId", deviceId.Trim().ToLowerInvariant());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<(int SnapshotsDeleted, int DetailsCleared)> CleanupExpiredAsync(
        DateTimeOffset nowUtc,
        int batchSize,
        CancellationToken ct)
    {
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var batch = Math.Clamp(batchSize, 1, 10_000);

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var totalDeleted = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            await using var delCmd = conn.CreateCommand();
            delCmd.CommandText = """
                DELETE FROM central_diagnostic_snapshots
                WHERE overview_expires_at_utc <= @nowUtc
                LIMIT @batch;
                """;
            AddParam(delCmd, "@nowUtc", isoNow);
            AddParam(delCmd, "@batch", batch);
            var affected = await delCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            totalDeleted += affected;
            if (affected < batch)
            {
                break;
            }
        }

        var totalCleared = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            await using var clrCmd = conn.CreateCommand();
            clrCmd.CommandText = """
                UPDATE central_diagnostic_snapshots
                SET details_json = NULL,
                    has_details = 0,
                    details_expires_at_utc = NULL,
                    payload_bytes = OCTET_LENGTH(overview_json)
                WHERE details_json IS NOT NULL
                  AND details_expires_at_utc IS NOT NULL
                  AND details_expires_at_utc <= @nowUtc
                LIMIT @batch;
                """;
            AddParam(clrCmd, "@nowUtc", isoNow);
            AddParam(clrCmd, "@batch", batch);
            var affected = await clrCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            totalCleared += affected;
            if (affected < batch)
            {
                break;
            }
        }

        return (totalDeleted, totalCleared);
    }

    public async Task<(int SnapshotCount, long SnapshotBytes, DateTimeOffset? LastCleanupAtUtc)> GetUsageAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        int count = 0;
        long bytes = 0;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM central_diagnostic_snapshots;";
            await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                count = Convert.ToInt32(reader.GetValue(0), CultureInfo.InvariantCulture);
                bytes = Convert.ToInt64(reader.GetValue(1), CultureInfo.InvariantCulture);
            }
        }

        DateTimeOffset? lastCleanup = null;
        await using (var settingsCmd = conn.CreateCommand())
        {
            settingsCmd.CommandText = "SELECT last_cleanup_at_utc FROM central_history_settings WHERE singleton_id = 1 LIMIT 1;";
            var raw = await settingsCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            if (raw is not null and not DBNull)
            {
                var s = Convert.ToString(raw, CultureInfo.InvariantCulture);
                if (!string.IsNullOrWhiteSpace(s))
                {
                    lastCleanup = DateTimeOffset.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();
                }
            }
        }

        return (count, bytes, lastCleanup);
    }

    private static DiagnosticSnapshotRecord ReadSnapshot(DbDataReader reader) =>
        new(
            Id: reader.GetString(0),
            SessionId: reader.GetString(1),
            DeviceId: reader.GetString(2),
            DeviceApprovedAtUtc: DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            ComputerName: reader.GetString(4),
            GroupId: reader.IsDBNull(5) ? null : reader.GetString(5),
            Generation: Convert.ToInt64(reader.GetValue(6), CultureInfo.InvariantCulture),
            CapturedAtUtc: DateTimeOffset.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            Reason: reader.GetString(8),
            Ticket: reader.GetString(9),
            Notes: reader.GetString(10),
            WorkRevision: Convert.ToInt32(reader.GetValue(11), CultureInfo.InvariantCulture),
            WorkUpdatedAtUtc: reader.IsDBNull(12)
                ? null
                : DateTimeOffset.Parse(reader.GetString(12), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            WorkUpdatedBy: reader.IsDBNull(13) ? null : reader.GetString(13),
            HasDetails: Convert.ToInt32(reader.GetValue(14), CultureInfo.InvariantCulture) != 0,
            OverviewJson: reader.GetString(15),
            DetailsJson: reader.IsDBNull(16) ? null : reader.GetString(16),
            PayloadBytes: Convert.ToInt32(reader.GetValue(17), CultureInfo.InvariantCulture),
            OverviewExpiresAtUtc: DateTimeOffset.Parse(reader.GetString(18), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            DetailsExpiresAtUtc: reader.IsDBNull(19)
                ? null
                : DateTimeOffset.Parse(reader.GetString(19), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            InvalidatedAtUtc: reader.IsDBNull(20)
                ? null
                : DateTimeOffset.Parse(reader.GetString(20), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());

    private static string EscapeLike(string input) =>
        input.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal)
            .Replace("_", "\\_", StringComparison.Ordinal);

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class MySqlAuditStore : IAuditStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlAuditStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task RecordAsync(
        DateTimeOffset atUtc,
        string source,
        string actor,
        string action,
        string? target,
        string outcome,
        CancellationToken ct)
    {
        if (!AuditSources.IsValid(source) || !AuditActions.IsAllowlisted(action))
        {
            return;
        }

        var auditId = $"aud-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var cleanActor = AuditFieldSanitizer.SanitizeShort(actor, 128) ?? "unknown";
        var cleanTarget = AuditFieldSanitizer.SanitizeTarget(target);
        var cleanOutcome = AuditFieldSanitizer.SanitizeShort(outcome, 32) ?? "ok";

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_audit_log (audit_id, at_utc, source, actor, action, target, outcome)
            VALUES (@auditId, @atUtc, @source, @actor, @action, @target, @outcome);
            """;
        AddParam(cmd, "@auditId", auditId);
        AddParam(cmd, "@atUtc", atUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        AddParam(cmd, "@source", source);
        AddParam(cmd, "@actor", cleanActor);
        AddParam(cmd, "@action", action);
        AddParam(cmd, "@target", (object?)cleanTarget ?? DBNull.Value);
        AddParam(cmd, "@outcome", cleanOutcome);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<(IReadOnlyList<AuditRowDto> Items, int TotalCount)> QueryAsync(
        string? sourceFilter,
        string? actionFilter,
        DateTimeOffset minWebSystemAtUtc,
        DateTimeOffset minMcpAtUtc,
        int offset,
        int limit,
        CancellationToken ct)
    {
        var isoWebMin = minWebSystemAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var isoMcpMin = minMcpAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var where = new StringBuilder(
            " WHERE ((source = 'mcp' AND at_utc > @minMcpAtUtc) OR (source IN ('web', 'system') AND at_utc > @minWebAtUtc))");
        if (!string.IsNullOrWhiteSpace(sourceFilter))
        {
            where.Append(" AND source = @source");
        }

        if (!string.IsNullOrWhiteSpace(actionFilter))
        {
            where.Append(" AND action = @action");
        }

        int totalCount;
        await using (var countCmd = conn.CreateCommand())
        {
            countCmd.CommandText = $"SELECT COUNT(*) FROM central_audit_log{where};";
            AddParam(countCmd, "@minWebAtUtc", isoWebMin);
            AddParam(countCmd, "@minMcpAtUtc", isoMcpMin);
            if (!string.IsNullOrWhiteSpace(sourceFilter)) AddParam(countCmd, "@source", sourceFilter);
            if (!string.IsNullOrWhiteSpace(actionFilter)) AddParam(countCmd, "@action", actionFilter);
            totalCount = Convert.ToInt32(await countCmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }

        if (totalCount == 0 || offset >= totalCount)
        {
            return ([], totalCount);
        }

        var items = new List<AuditRowDto>();
        await using (var listCmd = conn.CreateCommand())
        {
            listCmd.CommandText = $"""
                SELECT audit_id, at_utc, source, actor, action, target, outcome
                FROM central_audit_log{where}
                ORDER BY at_utc DESC, id DESC
                LIMIT @limit OFFSET @offset;
                """;
            AddParam(listCmd, "@minWebAtUtc", isoWebMin);
            AddParam(listCmd, "@minMcpAtUtc", isoMcpMin);
            if (!string.IsNullOrWhiteSpace(sourceFilter)) AddParam(listCmd, "@source", sourceFilter);
            if (!string.IsNullOrWhiteSpace(actionFilter)) AddParam(listCmd, "@action", actionFilter);
            AddParam(listCmd, "@limit", limit);
            AddParam(listCmd, "@offset", offset);

            await using var reader = await listCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                items.Add(new AuditRowDto(
                    Id: reader.GetString(0),
                    AtUtc: DateTimeOffset.Parse(reader.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
                    Source: reader.GetString(2),
                    Actor: reader.GetString(3),
                    Action: reader.GetString(4),
                    Target: reader.IsDBNull(5) ? null : reader.GetString(5),
                    Outcome: reader.GetString(6)));
            }
        }

        return (items, totalCount);
    }

    public async Task<int> DeleteExpiredInBatchesAsync(
        DateTimeOffset webSystemCutoffUtc,
        DateTimeOffset mcpCutoffUtc,
        int batchSize,
        CancellationToken ct)
    {
        var isoWebCutoff = webSystemCutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var isoMcpCutoff = mcpCutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var batch = Math.Clamp(batchSize, 1, 10_000);

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var totalDeleted = 0;

        // Drain expired web/system audits in bounded batches.
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                DELETE FROM central_audit_log
                WHERE source IN ('web', 'system') AND at_utc <= @cutoff
                LIMIT @batch;
                """;
            AddParam(cmd, "@cutoff", isoWebCutoff);
            AddParam(cmd, "@batch", batch);
            var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            totalDeleted += affected;
            if (affected < batch)
            {
                break;
            }
        }

        // Drain expired MCP audits (governed by mcpDays) in bounded batches.
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                DELETE FROM central_audit_log
                WHERE source = 'mcp' AND at_utc <= @cutoff
                LIMIT @batch;
                """;
            AddParam(cmd, "@cutoff", isoMcpCutoff);
            AddParam(cmd, "@batch", batch);
            var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            totalDeleted += affected;
            if (affected < batch)
            {
                break;
            }
        }

        return totalDeleted;
    }

    public async Task<int> GetCountAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM central_audit_log;";
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class InMemoryHistoryStore : IHistoryStore
{
    private readonly object _sync = new();
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly Func<IReadOnlyDictionary<string, string>> _getMemberships;
    private HistorySettingsDto _settings = HistorySettingsDto.Default;
    private DateTimeOffset? _lastCleanupAtUtc;
    private readonly Dictionary<string, HistoryUserGrantRecord> _grants = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DiagnosticSnapshotRecord> _snapshots = new(StringComparer.Ordinal);

    public InMemoryHistoryStore(
        ITrustedDeviceStore trustedDeviceStore,
        Func<IReadOnlyDictionary<string, string>> getMemberships)
    {
        _trustedDeviceStore = trustedDeviceStore;
        _getMemberships = getMemberships;
    }

    public Task<HistorySettingsDto> GetSettingsAsync(CancellationToken ct)
    {
        lock (_sync) { return Task.FromResult(_settings); }
    }

    public Task UpdateSettingsAsync(HistorySettingsDto settings, DateTimeOffset nowUtc, CancellationToken ct)
    {
        lock (_sync) { _settings = settings; }
        return Task.CompletedTask;
    }

    public Task<DateTimeOffset?> GetLastCleanupAtUtcAsync(CancellationToken ct)
    {
        lock (_sync) { return Task.FromResult(_lastCleanupAtUtc); }
    }

    public Task SetLastCleanupAtUtcAsync(DateTimeOffset cleanedAtUtc, CancellationToken ct)
    {
        lock (_sync) { _lastCleanupAtUtc = cleanedAtUtc.ToUniversalTime(); }
        return Task.CompletedTask;
    }

    public Task<HistoryUserGrantRecord> GetUserGrantAsync(string userId, CancellationToken ct)
    {
        var key = userId?.Trim() ?? string.Empty;
        lock (_sync)
        {
            return Task.FromResult(_grants.TryGetValue(key, out var g) ? g : HistoryUserGrantRecord.DefaultFor(key));
        }
    }

    public Task<IReadOnlyDictionary<string, HistoryUserGrantRecord>> GetAllUserGrantsAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyDictionary<string, HistoryUserGrantRecord>>(
                new Dictionary<string, HistoryUserGrantRecord>(_grants, StringComparer.Ordinal));
        }
    }

    public Task UpdateUserGrantAsync(string userId, bool canView, bool canSave, DateTimeOffset nowUtc, CancellationToken ct)
    {
        var key = userId.Trim();
        lock (_sync)
        {
            _grants[key] = new HistoryUserGrantRecord(key, canView, canSave, nowUtc.ToUniversalTime());
        }

        return Task.CompletedTask;
    }

    public Task<DiagnosticSnapshotRecord> SaveSnapshotAsync(
        DiagnosticSnapshotRecord snapshot,
        bool replaceExistingForDevice,
        CancellationToken ct)
    {
        var normDevice = snapshot.DeviceId.Trim().ToLowerInvariant();
        var stored = snapshot with { DeviceId = normDevice, InvalidatedAtUtc = null };
        lock (_sync)
        {
            // True replacement occurs ONLY on explicit save in "latest" mode for non-invalidated rows.
            if (replaceExistingForDevice)
            {
                var toRemove = _snapshots.Values
                    .Where(s => string.Equals(s.DeviceId, normDevice, StringComparison.Ordinal) && s.InvalidatedAtUtc is null)
                    .Select(static s => s.Id)
                    .ToList();
                foreach (var id in toRemove)
                {
                    _snapshots.Remove(id);
                }
            }

            _snapshots[stored.Id] = stored;
        }

        return Task.FromResult(stored);
    }

    public Task<DiagnosticSnapshotRecord?> GetSnapshotByIdAsync(string snapshotId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(snapshotId))
        {
            return Task.FromResult<DiagnosticSnapshotRecord?>(null);
        }

        lock (_sync)
        {
            return Task.FromResult(_snapshots.TryGetValue(snapshotId.Trim(), out var snap) ? snap : null);
        }
    }

    public Task<(IReadOnlyList<HistoryMetadataRow> Items, int TotalCount)> QueryAuthorizedPageAsync(
        HistoryPageQuery query,
        CancellationToken ct)
    {
        if (!query.Scope.HasAllDevicesScope && query.Scope.AllowedGroupIds.Count == 0)
        {
            return Task.FromResult<(IReadOnlyList<HistoryMetadataRow>, int)>(([], 0));
        }

        var utcNow = query.NowUtc.ToUniversalTime();
        var normDev = string.IsNullOrWhiteSpace(query.DeviceIdFilter) ? null : query.DeviceIdFilter.Trim().ToLowerInvariant();
        var normSess = string.IsNullOrWhiteSpace(query.SessionIdFilter) ? null : query.SessionIdFilter.Trim();
        var normTicket = query.IncludeTicket && !string.IsNullOrWhiteSpace(query.TicketContainsFilter)
            ? query.TicketContainsFilter.Trim()
            : null;

        var trustedByKey = _trustedDeviceStore.GetAll()
            .ToDictionary(static d => d.ClientKeyId, StringComparer.Ordinal);
        var memberships = _getMemberships();

        lock (_sync)
        {
            var matched = new List<DiagnosticSnapshotRecord>();
            foreach (var s in _snapshots.Values)
            {
                if (s.InvalidatedAtUtc is not null || s.OverviewExpiresAtUtc <= utcNow)
                {
                    continue;
                }

                if (!trustedByKey.TryGetValue(s.DeviceId, out var trusted)
                    || trusted.FirstApprovedAtUtc.ToUniversalTime() != s.DeviceApprovedAtUtc.ToUniversalTime())
                {
                    continue;
                }

                var currentGroupId = memberships.TryGetValue(s.DeviceId, out var g) ? g : null;
                if (!string.Equals(currentGroupId, s.GroupId, StringComparison.Ordinal))
                {
                    continue;
                }

                if (!query.Scope.AllowsGroup(s.GroupId))
                {
                    continue;
                }

                if (normDev is not null && !string.Equals(s.DeviceId, normDev, StringComparison.Ordinal))
                {
                    continue;
                }

                if (normSess is not null && !string.Equals(s.SessionId, normSess, StringComparison.Ordinal))
                {
                    continue;
                }

                if (normTicket is not null && !s.Ticket.Contains(normTicket, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                matched.Add(s);
            }

            var totalCount = matched.Count;
            IReadOnlyList<HistoryMetadataRow> items = matched
                .OrderByDescending(static s => s.CapturedAtUtc)
                .ThenBy(static s => s.Id, StringComparer.Ordinal)
                .Skip(query.Offset)
                .Take(query.Limit)
                .Select(s => new HistoryMetadataRow(
                    Id: s.Id,
                    SessionId: s.SessionId,
                    DeviceId: s.DeviceId,
                    ComputerName: s.ComputerName,
                    GroupId: s.GroupId,
                    Generation: s.Generation,
                    CapturedAtUtc: s.CapturedAtUtc.ToUniversalTime(),
                    Reason: s.Reason,
                    Ticket: query.IncludeTicket ? s.Ticket : null,
                    HasDetails: s.HasDetails,
                    DetailsExpiresAtUtc: s.DetailsExpiresAtUtc))
                .ToList();

            return Task.FromResult((items, totalCount));
        }
    }

    public Task InvalidateForDeviceAsync(string deviceId, DateTimeOffset invalidatedAtUtc, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return Task.CompletedTask;
        }

        var normDev = deviceId.Trim().ToLowerInvariant();
        var utcInv = invalidatedAtUtc.ToUniversalTime();
        lock (_sync)
        {
            var ids = _snapshots.Values
                .Where(s => string.Equals(s.DeviceId, normDev, StringComparison.Ordinal) && s.InvalidatedAtUtc is null)
                .Select(static s => s.Id)
                .ToList();
            foreach (var id in ids)
            {
                _snapshots[id] = _snapshots[id] with { InvalidatedAtUtc = utcInv };
            }
        }

        return Task.CompletedTask;
    }

    public Task<(int SnapshotsDeleted, int DetailsCleared)> CleanupExpiredAsync(
        DateTimeOffset nowUtc,
        int batchSize,
        CancellationToken ct)
    {
        var utcNow = nowUtc.ToUniversalTime();
        var batch = Math.Clamp(batchSize, 1, 10_000);
        var totalDeleted = 0;
        var totalCleared = 0;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            int removedThisBatch;
            lock (_sync)
            {
                var expiredIds = _snapshots.Values
                    .Where(s => s.OverviewExpiresAtUtc <= utcNow)
                    .Take(batch)
                    .Select(static s => s.Id)
                    .ToList();
                foreach (var id in expiredIds)
                {
                    _snapshots.Remove(id);
                }

                removedThisBatch = expiredIds.Count;
            }

            totalDeleted += removedThisBatch;
            if (removedThisBatch < batch)
            {
                break;
            }
        }

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            int clearedThisBatch;
            lock (_sync)
            {
                var detailClearIds = _snapshots.Values
                    .Where(s => s.DetailsJson is not null && s.DetailsExpiresAtUtc is { } exp && exp <= utcNow)
                    .Take(batch)
                    .Select(static s => s.Id)
                    .ToList();
                foreach (var id in detailClearIds)
                {
                    var prev = _snapshots[id];
                    _snapshots[id] = prev with
                    {
                        HasDetails = false,
                        DetailsJson = null,
                        DetailsExpiresAtUtc = null,
                        PayloadBytes = Encoding.UTF8.GetByteCount(prev.OverviewJson),
                    };
                }

                clearedThisBatch = detailClearIds.Count;
            }

            totalCleared += clearedThisBatch;
            if (clearedThisBatch < batch)
            {
                break;
            }
        }

        return Task.FromResult((totalDeleted, totalCleared));
    }

    public Task<(int SnapshotCount, long SnapshotBytes, DateTimeOffset? LastCleanupAtUtc)> GetUsageAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            long totalBytes = 0;
            foreach (var s in _snapshots.Values)
            {
                totalBytes += s.PayloadBytes;
            }

            return Task.FromResult((_snapshots.Count, totalBytes, _lastCleanupAtUtc));
        }
    }
}

public sealed class InMemoryAuditStore : IAuditStore
{
    private readonly object _sync = new();
    private readonly List<(long Seq, AuditRowDto Row)> _rows = [];
    private long _nextSeq;

    public Task RecordAsync(
        DateTimeOffset atUtc,
        string source,
        string actor,
        string action,
        string? target,
        string outcome,
        CancellationToken ct)
    {
        if (!AuditSources.IsValid(source) || !AuditActions.IsAllowlisted(action))
        {
            return Task.CompletedTask;
        }

        var auditId = $"aud-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var row = new AuditRowDto(
            Id: auditId,
            AtUtc: atUtc.ToUniversalTime(),
            Source: source,
            Actor: AuditFieldSanitizer.SanitizeShort(actor, 128) ?? "unknown",
            Action: action,
            Target: AuditFieldSanitizer.SanitizeTarget(target),
            Outcome: AuditFieldSanitizer.SanitizeShort(outcome, 32) ?? "ok");

        lock (_sync)
        {
            _rows.Add((++_nextSeq, row));
        }

        return Task.CompletedTask;
    }

    public Task<(IReadOnlyList<AuditRowDto> Items, int TotalCount)> QueryAsync(
        string? sourceFilter,
        string? actionFilter,
        DateTimeOffset minWebSystemAtUtc,
        DateTimeOffset minMcpAtUtc,
        int offset,
        int limit,
        CancellationToken ct)
    {
        var utcWebMin = minWebSystemAtUtc.ToUniversalTime();
        var utcMcpMin = minMcpAtUtc.ToUniversalTime();

        lock (_sync)
        {
            IEnumerable<(long Seq, AuditRowDto Row)> q = _rows.Where(r =>
                string.Equals(r.Row.Source, AuditSources.Mcp, StringComparison.Ordinal)
                    ? r.Row.AtUtc > utcMcpMin
                    : r.Row.AtUtc > utcWebMin);

            if (!string.IsNullOrWhiteSpace(sourceFilter))
            {
                q = q.Where(r => string.Equals(r.Row.Source, sourceFilter, StringComparison.Ordinal));
            }

            if (!string.IsNullOrWhiteSpace(actionFilter))
            {
                q = q.Where(r => string.Equals(r.Row.Action, actionFilter, StringComparison.Ordinal));
            }

            var ordered = q
                .OrderByDescending(static r => r.Row.AtUtc)
                .ThenByDescending(static r => r.Seq)
                .Select(static r => r.Row)
                .ToList();

            var paged = ordered.Skip(offset).Take(limit).ToList();
            return Task.FromResult<(IReadOnlyList<AuditRowDto>, int)>((paged, ordered.Count));
        }
    }

    public Task<int> DeleteExpiredInBatchesAsync(
        DateTimeOffset webSystemCutoffUtc,
        DateTimeOffset mcpCutoffUtc,
        int batchSize,
        CancellationToken ct)
    {
        var utcWebCutoff = webSystemCutoffUtc.ToUniversalTime();
        var utcMcpCutoff = mcpCutoffUtc.ToUniversalTime();
        var batch = Math.Clamp(batchSize, 1, 10_000);
        var totalRemoved = 0;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var removedThisBatch = 0;
            lock (_sync)
            {
                for (var i = _rows.Count - 1; i >= 0 && removedThisBatch < batch; i--)
                {
                    var row = _rows[i].Row;
                    var isExpired = string.Equals(row.Source, AuditSources.Mcp, StringComparison.Ordinal)
                        ? row.AtUtc <= utcMcpCutoff
                        : row.AtUtc <= utcWebCutoff;
                    if (isExpired)
                    {
                        _rows.RemoveAt(i);
                        removedThisBatch++;
                    }
                }
            }

            totalRemoved += removedThisBatch;
            if (removedThisBatch < batch)
            {
                break;
            }
        }

        return Task.FromResult(totalRemoved);
    }

    public Task<int> GetCountAsync(CancellationToken ct)
    {
        lock (_sync) { return Task.FromResult(_rows.Count); }
    }
}

public static class AuditFieldSanitizer
{
    public static string? SanitizeShort(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var sb = new StringBuilder(Math.Min(raw.Length, maxLen));
        foreach (var ch in raw.Trim())
        {
            if (sb.Length >= maxLen)
            {
                break;
            }

            if (!char.IsControl(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.Length > 0 ? sb.ToString() : null;
    }

    /// <summary>
    /// Allows strictly bounded opaque server-owned identifiers ([A-Za-z0-9_-], <=64 chars).
    /// Rejects URLs, paths, query args, dots, whitespace, LDAP DNs, and arbitrary payloads.
    /// </summary>
    public static string? SanitizeTarget(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        if (trimmed.Length > 64)
        {
            return null;
        }

        foreach (var ch in trimmed)
        {
            if (!(char.IsLetterOrDigit(ch) || ch is '-' or '_'))
            {
                return null;
            }
        }

        return trimmed;
    }
}
