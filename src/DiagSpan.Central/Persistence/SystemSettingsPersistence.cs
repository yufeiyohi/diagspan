using System.Data.Common;
using System.Globalization;
using DiagSpan.Central.SystemSettings;

namespace DiagSpan.Central.Persistence;

public sealed record PersistedSystemSettingsRecord(
    int Revision,
    string? RuntimeJson,
    string? DeviceJson,
    string? LdapJson,
    string LdapBindPasswordMode,
    string? LdapBindPasswordProtected,
    DateTimeOffset UpdatedAtUtc,
    string UpdatedBy);

public sealed record PersistedSystemSettingsWrite(
    string? RuntimeJson,
    string? DeviceJson,
    string? LdapJson,
    string LdapBindPasswordMode,
    string? LdapBindPasswordProtected,
    DateTimeOffset UpdatedAtUtc,
    string UpdatedBy);

public sealed record SystemSettingsSaveResult(
    bool Succeeded,
    int NewRevision);

public interface ISystemSettingsStore
{
    Task<PersistedSystemSettingsRecord?> GetAsync(CancellationToken ct);

    Task<SystemSettingsSaveResult> TrySaveAsync(
        int expectedRevision,
        PersistedSystemSettingsWrite write,
        CancellationToken ct);
}

public sealed class MySqlSystemSettingsStore : ISystemSettingsStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlSystemSettingsStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<PersistedSystemSettingsRecord?> GetAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT revision, runtime_json, device_json, ldap_json,
                   ldap_bind_password_mode, ldap_bind_password_protected,
                   updated_at_utc, updated_by
            FROM central_system_settings
            WHERE singleton_id = 1
            LIMIT 1;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return new PersistedSystemSettingsRecord(
            Revision: Convert.ToInt32(reader.GetValue(0), CultureInfo.InvariantCulture),
            RuntimeJson: reader.IsDBNull(1) ? null : reader.GetString(1),
            DeviceJson: reader.IsDBNull(2) ? null : reader.GetString(2),
            LdapJson: reader.IsDBNull(3) ? null : reader.GetString(3),
            LdapBindPasswordMode: reader.GetString(4),
            LdapBindPasswordProtected: reader.IsDBNull(5) ? null : reader.GetString(5),
            UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            UpdatedBy: reader.GetString(7));
    }

    public async Task<SystemSettingsSaveResult> TrySaveAsync(
        int expectedRevision,
        PersistedSystemSettingsWrite write,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(write);
        if (expectedRevision < 0 || !LdapBindPasswordModes.IsValid(write.LdapBindPasswordMode))
        {
            return new SystemSettingsSaveResult(false, 0);
        }

        var isoNow = write.UpdatedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var cleanBy = string.IsNullOrWhiteSpace(write.UpdatedBy) ? "unknown" : write.UpdatedBy.Trim();
        if (cleanBy.Length > 128)
        {
            cleanBy = cleanBy[..128];
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        int nextRevision;
        if (expectedRevision == 0)
        {
            nextRevision = 1;
            cmd.CommandText = """
                INSERT IGNORE INTO central_system_settings
                    (singleton_id, revision, runtime_json, device_json, ldap_json,
                     ldap_bind_password_mode, ldap_bind_password_protected, updated_at_utc, updated_by)
                VALUES
                    (1, 1, @runtimeJson, @deviceJson, @ldapJson,
                     @ldapBindPasswordMode, @ldapBindPasswordProtected, @updatedAtUtc, @updatedBy);
                """;
        }
        else
        {
            nextRevision = expectedRevision + 1;
            cmd.CommandText = """
                UPDATE central_system_settings
                SET
                    revision = revision + 1,
                    runtime_json = @runtimeJson,
                    device_json = @deviceJson,
                    ldap_json = @ldapJson,
                    ldap_bind_password_mode = @ldapBindPasswordMode,
                    ldap_bind_password_protected = @ldapBindPasswordProtected,
                    updated_at_utc = @updatedAtUtc,
                    updated_by = @updatedBy
                WHERE singleton_id = 1
                  AND revision = @expectedRevision;
                """;
            AddParam(cmd, "@expectedRevision", expectedRevision);
        }

        AddParam(cmd, "@runtimeJson", (object?)write.RuntimeJson ?? DBNull.Value);
        AddParam(cmd, "@deviceJson", (object?)write.DeviceJson ?? DBNull.Value);
        AddParam(cmd, "@ldapJson", (object?)write.LdapJson ?? DBNull.Value);
        AddParam(cmd, "@ldapBindPasswordMode", write.LdapBindPasswordMode);
        AddParam(cmd, "@ldapBindPasswordProtected", (object?)write.LdapBindPasswordProtected ?? DBNull.Value);
        AddParam(cmd, "@updatedAtUtc", isoNow);
        AddParam(cmd, "@updatedBy", cleanBy);

        var affected = await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return affected == 1
            ? new SystemSettingsSaveResult(true, nextRevision)
            : new SystemSettingsSaveResult(false, 0);
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class InMemorySystemSettingsStore : ISystemSettingsStore
{
    private readonly object _sync = new();
    private PersistedSystemSettingsRecord? _record;

    public Task<PersistedSystemSettingsRecord?> GetAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult(_record);
        }
    }

    public Task<SystemSettingsSaveResult> TrySaveAsync(
        int expectedRevision,
        PersistedSystemSettingsWrite write,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(write);
        if (expectedRevision < 0 || !LdapBindPasswordModes.IsValid(write.LdapBindPasswordMode))
        {
            return Task.FromResult(new SystemSettingsSaveResult(false, 0));
        }

        var utc = write.UpdatedAtUtc.ToUniversalTime();
        var cleanBy = string.IsNullOrWhiteSpace(write.UpdatedBy) ? "unknown" : write.UpdatedBy.Trim();

        lock (_sync)
        {
            var currentRev = _record?.Revision ?? 0;
            if (currentRev != expectedRevision)
            {
                return Task.FromResult(new SystemSettingsSaveResult(false, 0));
            }

            var nextRev = currentRev + 1;
            _record = new PersistedSystemSettingsRecord(
                Revision: nextRev,
                RuntimeJson: write.RuntimeJson,
                DeviceJson: write.DeviceJson,
                LdapJson: write.LdapJson,
                LdapBindPasswordMode: write.LdapBindPasswordMode,
                LdapBindPasswordProtected: write.LdapBindPasswordProtected,
                UpdatedAtUtc: utc,
                UpdatedBy: cleanBy);
            return Task.FromResult(new SystemSettingsSaveResult(true, nextRev));
        }
    }

    public void SeedForTesting(PersistedSystemSettingsRecord? record)
    {
        lock (_sync)
        {
            _record = record;
        }
    }
}
