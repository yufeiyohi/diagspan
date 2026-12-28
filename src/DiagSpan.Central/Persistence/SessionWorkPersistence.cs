using System.Data.Common;
using System.Globalization;
using DiagSpan.Central.Diagnostics;

namespace DiagSpan.Central.Persistence;

public interface ISessionWorkStore
{
    Task<SessionWorkDto> GetAsync(string sessionId, CancellationToken ct);
    Task<(bool Succeeded, SessionWorkDto? Work)> TrySaveAsync(
        string sessionId,
        string ticket,
        string notes,
        int expectedRevision,
        string updatedBy,
        DateTimeOffset nowUtc,
        CancellationToken ct);
    Task RemoveForSessionsAsync(IEnumerable<string> sessionIds, CancellationToken ct);
    Task<int> DeleteOrphanedOlderThanAsync(DateTimeOffset cutoffUtc, IReadOnlySet<string> protectedSessionIds, CancellationToken ct, int batchSize = 500);
}

public sealed class MySqlSessionWorkStore : ISessionWorkStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlSessionWorkStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<SessionWorkDto> GetAsync(string sessionId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return SessionWorkDto.Empty;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT ticket, notes, revision, updated_at_utc, updated_by
            FROM central_session_work
            WHERE session_id = @sessionId
            LIMIT 1;
            """;
        AddParam(cmd, "@sessionId", sessionId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return SessionWorkDto.Empty;
        }

        return new SessionWorkDto(
            Ticket: reader.GetString(0),
            Notes: reader.GetString(1),
            Revision: reader.GetInt32(2),
            UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            UpdatedBy: reader.GetString(4));
    }

    public async Task<(bool Succeeded, SessionWorkDto? Work)> TrySaveAsync(
        string sessionId,
        string ticket,
        string notes,
        int expectedRevision,
        string updatedBy,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentNullException.ThrowIfNull(ticket);
        ArgumentNullException.ThrowIfNull(notes);
        ArgumentException.ThrowIfNullOrWhiteSpace(updatedBy);

        if (expectedRevision < 0)
        {
            return (false, null);
        }

        var trimmedId = sessionId.Trim();
        var utc = nowUtc.ToUniversalTime();
        var isoNow = utc.ToString("O", CultureInfo.InvariantCulture);
        var cleanBy = updatedBy.Trim();

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        int nextRevision;
        if (expectedRevision == 0)
        {
            nextRevision = 1;
            cmd.CommandText = """
                INSERT IGNORE INTO central_session_work
                    (session_id, ticket, notes, revision, updated_at_utc, updated_by)
                VALUES
                    (@sessionId, @ticket, @notes, 1, @updatedAtUtc, @updatedBy);
                """;
            AddParam(cmd, "@sessionId", trimmedId);
            AddParam(cmd, "@ticket", ticket);
            AddParam(cmd, "@notes", notes);
            AddParam(cmd, "@updatedAtUtc", isoNow);
            AddParam(cmd, "@updatedBy", cleanBy);
        }
        else
        {
            nextRevision = expectedRevision + 1;
            cmd.CommandText = """
                UPDATE central_session_work
                SET
                    ticket = @ticket,
                    notes = @notes,
                    revision = revision + 1,
                    updated_at_utc = @updatedAtUtc,
                    updated_by = @updatedBy
                WHERE session_id = @sessionId
                  AND revision = @expectedRevision;
                """;
            AddParam(cmd, "@sessionId", trimmedId);
            AddParam(cmd, "@ticket", ticket);
            AddParam(cmd, "@notes", notes);
            AddParam(cmd, "@updatedAtUtc", isoNow);
            AddParam(cmd, "@updatedBy", cleanBy);
            AddParam(cmd, "@expectedRevision", expectedRevision);
        }

        var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (affected != 1)
        {
            return (false, null);
        }

        return (true, new SessionWorkDto(ticket, notes, nextRevision, utc, cleanBy));
    }

    public async Task RemoveForSessionsAsync(IEnumerable<string> sessionIds, CancellationToken ct)
    {
        var ids = sessionIds
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (ids.Count == 0)
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        var paramNames = new List<string>(ids.Count);
        for (var i = 0; i < ids.Count; i++)
        {
            var p = $"@sid{i}";
            paramNames.Add(p);
            AddParam(cmd, p, ids[i]);
        }

        cmd.CommandText = $"DELETE FROM central_session_work WHERE session_id IN ({string.Join(", ", paramNames)});";
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> DeleteOrphanedOlderThanAsync(
        DateTimeOffset cutoffUtc,
        IReadOnlySet<string> protectedSessionIds,
        CancellationToken ct,
        int batchSize = 500)
    {
        var isoCutoff = cutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var batch = Math.Clamp(batchSize, 1, 10_000);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var protectedList = protectedSessionIds
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var totalDeleted = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            await using var cmd = conn.CreateCommand();
            if (protectedList.Count == 0)
            {
                cmd.CommandText = "DELETE FROM central_session_work WHERE updated_at_utc <= @cutoff LIMIT @batch;";
                AddParam(cmd, "@cutoff", isoCutoff);
                AddParam(cmd, "@batch", batch);
            }
            else
            {
                var placeholders = new string[protectedList.Count];
                for (var i = 0; i < protectedList.Count; i++)
                {
                    var paramName = $"@p{i}";
                    placeholders[i] = paramName;
                    AddParam(cmd, paramName, protectedList[i]);
                }

                cmd.CommandText = $"DELETE FROM central_session_work WHERE updated_at_utc <= @cutoff AND session_id NOT IN ({string.Join(", ", placeholders)}) LIMIT @batch;";
                AddParam(cmd, "@cutoff", isoCutoff);
                AddParam(cmd, "@batch", batch);
            }

            var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            totalDeleted += affected;
            if (affected < batch)
            {
                break;
            }
        }

        return totalDeleted;
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class InMemorySessionWorkStore : ISessionWorkStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, SessionWorkDto> _work = new(StringComparer.Ordinal);

    public Task<SessionWorkDto> GetAsync(string sessionId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return Task.FromResult(SessionWorkDto.Empty);
        }

        lock (_sync)
        {
            return Task.FromResult(_work.TryGetValue(sessionId.Trim(), out var existing) ? existing : SessionWorkDto.Empty);
        }
    }

    public Task<(bool Succeeded, SessionWorkDto? Work)> TrySaveAsync(
        string sessionId,
        string ticket,
        string notes,
        int expectedRevision,
        string updatedBy,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || expectedRevision < 0)
        {
            return Task.FromResult<(bool, SessionWorkDto?)>((false, null));
        }

        var trimmedId = sessionId.Trim();
        var utc = nowUtc.ToUniversalTime();
        var cleanBy = updatedBy.Trim();

        lock (_sync)
        {
            var currentRev = _work.TryGetValue(trimmedId, out var existing) ? existing.Revision : 0;
            if (currentRev != expectedRevision)
            {
                return Task.FromResult<(bool, SessionWorkDto?)>((false, null));
            }

            var updated = new SessionWorkDto(ticket, notes, currentRev + 1, utc, cleanBy);
            _work[trimmedId] = updated;
            return Task.FromResult<(bool, SessionWorkDto?)>((true, updated));
        }
    }

    public Task RemoveForSessionsAsync(IEnumerable<string> sessionIds, CancellationToken ct)
    {
        lock (_sync)
        {
            foreach (var id in sessionIds)
            {
                if (!string.IsNullOrWhiteSpace(id))
                {
                    _work.Remove(id.Trim());
                }
            }
        }

        return Task.CompletedTask;
    }

    public Task<int> DeleteOrphanedOlderThanAsync(
        DateTimeOffset cutoffUtc,
        IReadOnlySet<string> protectedSessionIds,
        CancellationToken ct,
        int batchSize = 500)
    {
        var utcCutoff = cutoffUtc.ToUniversalTime();
        var batch = Math.Clamp(batchSize, 1, 10_000);
        var totalDeleted = 0;

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            int removedThisBatch;
            lock (_sync)
            {
                var toDelete = _work
                    .Where(kv => !protectedSessionIds.Contains(kv.Key)
                        && kv.Value.UpdatedAtUtc.HasValue
                        && kv.Value.UpdatedAtUtc.Value.ToUniversalTime() <= utcCutoff)
                    .Take(batch)
                    .Select(static kv => kv.Key)
                    .ToList();
                foreach (var id in toDelete)
                {
                    _work.Remove(id);
                }

                removedThisBatch = toDelete.Count;
            }

            totalDeleted += removedThisBatch;
            if (removedThisBatch < batch)
            {
                break;
            }
        }

        return Task.FromResult(totalDeleted);
    }
}
