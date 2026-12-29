using System.Data.Common;
using System.Globalization;
using DiagSpan.Central.Models;
using DiagSpan.Core.Storage;
using MySqlConnector;

namespace DiagSpan.Central.Persistence;

public interface IDbConnectionFactory
{
    DbConnection CreateConnection();
    Task<bool> CanConnectAsync(CancellationToken ct);
}

public interface ICentralHealthProbe
{
    Task<bool> IsHealthyAsync(CancellationToken ct);
}

public interface ICentralSchemaInitializer
{
    Task InitializeAsync(CancellationToken ct);
}

public interface IUserPreferenceStore
{
    Task<string?> GetLayoutAsync(string provider, string userKey, CancellationToken ct);
    Task SaveLayoutAsync(string provider, string userKey, string layout, DateTimeOffset updatedAtUtc, CancellationToken ct);
}

public sealed record SessionOwnershipRecord(
    string SessionId,
    string OwnerProvider,
    string OwnerUserKey,
    string OwnerUsername,
    DateTimeOffset ClaimedAtUtc);

public enum ClaimSessionResult
{
    Claimed = 0,
    AlreadyOwnedBySelf = 1,
    OwnedByAnother = 2,
}

public enum ReleaseSessionResult
{
    Released = 0,
    NotOwned = 1,
    ForbiddenNotOwner = 2,
}

public interface ISessionOwnershipStore
{
    Task<SessionOwnershipRecord?> GetOwnerAsync(string sessionId, CancellationToken ct);
    Task<IReadOnlyDictionary<string, SessionOwnershipRecord>> GetOwnersAsync(IEnumerable<string> sessionIds, CancellationToken ct);
    Task<ClaimSessionResult> TryClaimAsync(string sessionId, AuthenticatedUser user, DateTimeOffset nowUtc, CancellationToken ct);
    Task<ReleaseSessionResult> TryReleaseAsync(string sessionId, AuthenticatedUser user, bool allowForceRelease, CancellationToken ct);
    Task RemoveForSessionAsync(string sessionId, CancellationToken ct);
    Task RemoveForSessionsAsync(IEnumerable<string> sessionIds, CancellationToken ct);
}

public sealed class MySqlConnectionFactory : IDbConnectionFactory, ICentralHealthProbe
{
    private readonly string _connectionString;
    private readonly Func<string, DbConnection> _factory;

    public MySqlConnectionFactory(string connectionString, Func<string, DbConnection>? factory = null)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("MySQL connection string (Central:Storage:ConnectionString) is required.");
        }

        _connectionString = connectionString.Trim();
        _factory = factory ?? (static cs => new MySqlConnection(cs));
    }

    public DbConnection CreateConnection() => _factory(_connectionString);

    public async Task<bool> CanConnectAsync(CancellationToken ct)
    {
        try
        {
            await using var conn = CreateConnection();
            await conn.OpenAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT 1;";
            var result = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            return result is not null;
        }
        catch
        {
            return false;
        }
    }

    public Task<bool> IsHealthyAsync(CancellationToken ct) => CanConnectAsync(ct);
}

public sealed class MySqlSchemaInitializer : ICentralSchemaInitializer
{
    internal static readonly IReadOnlyList<string> IdempotentDdlStatements =
    [
        """
        CREATE TABLE IF NOT EXISTS central_user_preferences (
            provider VARCHAR(32) NOT NULL,
            user_key VARCHAR(255) NOT NULL,
            layout VARCHAR(16) NOT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (provider, user_key)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_trusted_devices (
            client_key_id VARCHAR(128) NOT NULL,
            computer_name VARCHAR(255) NOT NULL,
            last_ip VARCHAR(128) NOT NULL,
            client_version VARCHAR(64) NOT NULL,
            first_approved_at_utc VARCHAR(64) NOT NULL,
            last_seen_at_utc VARCHAR(64) NOT NULL,
            friendly_name VARCHAR(255) NULL,
            PRIMARY KEY (client_key_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_session_ownership (
            session_id VARCHAR(128) NOT NULL,
            owner_provider VARCHAR(32) NOT NULL,
            owner_user_key VARCHAR(255) NOT NULL,
            owner_username VARCHAR(255) NOT NULL,
            claimed_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (session_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_device_groups (
            id VARCHAR(64) NOT NULL,
            name VARCHAR(128) NOT NULL,
            name_normalized VARCHAR(128) NOT NULL,
            created_at_utc VARCHAR(64) NOT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uq_central_device_groups_name (name_normalized)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_device_group_cidrs (
            cidr VARCHAR(64) NOT NULL,
            group_id VARCHAR(64) NOT NULL,
            PRIMARY KEY (cidr),
            KEY idx_central_device_group_cidrs_group (group_id),
            CONSTRAINT fk_group_cidrs_group FOREIGN KEY (group_id)
                REFERENCES central_device_groups(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_device_group_ad_dns (
            group_id VARCHAR(64) NOT NULL,
            ad_group_dn_normalized VARCHAR(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            ad_group_dn VARCHAR(512) NOT NULL,
            PRIMARY KEY (group_id, ad_group_dn_normalized),
            KEY idx_central_device_group_ad_dns_dn (ad_group_dn_normalized),
            CONSTRAINT fk_group_ad_dns_group FOREIGN KEY (group_id)
                REFERENCES central_device_groups(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_device_group_memberships (
            device_id VARCHAR(128) NOT NULL,
            group_id VARCHAR(64) NOT NULL,
            assigned_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (device_id),
            KEY idx_central_device_group_memberships_group (group_id),
            CONSTRAINT fk_device_membership_group FOREIGN KEY (group_id)
                REFERENCES central_device_groups(id) ON DELETE RESTRICT
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_pending_approval_routes (
            request_id VARCHAR(128) NOT NULL,
            device_id VARCHAR(128) NOT NULL,
            group_id VARCHAR(64) NOT NULL,
            routed_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (request_id),
            KEY idx_central_pending_routes_group (group_id),
            KEY idx_central_pending_routes_device (device_id),
            CONSTRAINT fk_pending_route_group FOREIGN KEY (group_id)
                REFERENCES central_device_groups(id) ON DELETE RESTRICT
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_session_work (
            session_id VARCHAR(128) NOT NULL,
            ticket VARCHAR(80) NOT NULL,
            notes TEXT NOT NULL,
            revision INT NOT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            updated_by VARCHAR(255) NOT NULL,
            PRIMARY KEY (session_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_mcp_settings (
            singleton_id INT NOT NULL,
            enabled TINYINT(1) NOT NULL,
            requests_per_minute INT NOT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (singleton_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_mcp_users (
            user_id VARCHAR(64) NOT NULL,
            provider VARCHAR(32) NOT NULL,
            user_key VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            username VARCHAR(255) NOT NULL,
            enabled TINYINT(1) NOT NULL,
            allow_history TINYINT(1) NOT NULL,
            created_at_utc VARCHAR(64) NOT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (user_id),
            UNIQUE KEY uq_central_mcp_users_identity (provider, user_key)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_mcp_tokens (
            id VARCHAR(64) NOT NULL,
            user_id VARCHAR(64) NOT NULL,
            name VARCHAR(64) NOT NULL,
            secret_sha256 VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            scopes VARCHAR(128) NOT NULL,
            created_at_utc VARCHAR(64) NOT NULL,
            expires_at_utc VARCHAR(64) NOT NULL,
            last_used_at_utc VARCHAR(64) NULL,
            revoked_at_utc VARCHAR(64) NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uq_central_mcp_tokens_digest (secret_sha256),
            KEY idx_central_mcp_tokens_user (user_id),
            CONSTRAINT fk_mcp_tokens_user FOREIGN KEY (user_id)
                REFERENCES central_mcp_users(user_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_mcp_calls (
            id BIGINT NOT NULL AUTO_INCREMENT,
            at_utc VARCHAR(64) NOT NULL,
            username VARCHAR(255) NOT NULL,
            token_id VARCHAR(64) NOT NULL,
            tool VARCHAR(64) NOT NULL,
            outcome VARCHAR(32) NOT NULL,
            PRIMARY KEY (id),
            KEY idx_central_mcp_calls_id_desc (id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_history_settings (
            singleton_id TINYINT NOT NULL,
            mode VARCHAR(16) NOT NULL,
            overview_days INT NOT NULL,
            details_days INT NOT NULL,
            audit_days INT NOT NULL,
            mcp_days INT NOT NULL,
            cleanup_hour_utc TINYINT NOT NULL,
            last_cleanup_at_utc VARCHAR(64) NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (singleton_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_history_user_grants (
            user_id VARCHAR(64) NOT NULL,
            can_view TINYINT(1) NOT NULL,
            can_save TINYINT(1) NOT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            PRIMARY KEY (user_id),
            CONSTRAINT fk_history_grants_user FOREIGN KEY (user_id)
                REFERENCES central_mcp_users(user_id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_diagnostic_snapshots (
            id VARCHAR(64) NOT NULL,
            session_id VARCHAR(128) NOT NULL,
            device_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
            device_approved_at_utc VARCHAR(64) NOT NULL,
            computer_name VARCHAR(255) NOT NULL,
            group_id VARCHAR(64) NULL,
            generation BIGINT NOT NULL,
            captured_at_utc VARCHAR(64) NOT NULL,
            reason VARCHAR(32) NOT NULL,
            ticket VARCHAR(80) NOT NULL,
            notes TEXT NOT NULL,
            work_revision INT NOT NULL,
            work_updated_at_utc VARCHAR(64) NULL,
            work_updated_by VARCHAR(128) NULL,
            has_details TINYINT(1) NOT NULL,
            overview_json MEDIUMTEXT NOT NULL,
            details_json MEDIUMTEXT NULL,
            payload_bytes INT NOT NULL,
            overview_expires_at_utc VARCHAR(64) NOT NULL,
            details_expires_at_utc VARCHAR(64) NULL,
            invalidated_at_utc VARCHAR(64) NULL,
            PRIMARY KEY (id),
            KEY idx_central_snapshots_device_captured (device_id, captured_at_utc),
            KEY idx_central_snapshots_session (session_id),
            KEY idx_central_snapshots_overview_exp (overview_expires_at_utc),
            KEY idx_central_snapshots_details_exp (details_expires_at_utc),
            KEY idx_central_snapshots_invalidated (invalidated_at_utc)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_audit_log (
            id BIGINT NOT NULL AUTO_INCREMENT,
            audit_id VARCHAR(64) NOT NULL,
            at_utc VARCHAR(64) NOT NULL,
            source VARCHAR(16) NOT NULL,
            actor VARCHAR(128) NOT NULL,
            action VARCHAR(64) NOT NULL,
            target VARCHAR(128) NULL,
            outcome VARCHAR(32) NOT NULL,
            PRIMARY KEY (id),
            UNIQUE KEY uq_central_audit_id (audit_id),
            KEY idx_central_audit_at_utc (at_utc),
            KEY idx_central_audit_source_action (source, action)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
        """
        CREATE TABLE IF NOT EXISTS central_system_settings (
            singleton_id TINYINT NOT NULL,
            revision INT NOT NULL,
            runtime_json TEXT NULL,
            device_json TEXT NULL,
            ldap_json MEDIUMTEXT NULL,
            ldap_bind_password_mode VARCHAR(32) NOT NULL,
            ldap_bind_password_protected MEDIUMTEXT NULL,
            updated_at_utc VARCHAR(64) NOT NULL,
            updated_by VARCHAR(128) NOT NULL,
            PRIMARY KEY (singleton_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
        """,
    ];

    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlSchemaInitializer(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task InitializeAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        foreach (var ddl in IdempotentDdlStatements)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = ddl;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }
}

public sealed class CentralStartupStorageService : IHostedService
{
    private readonly IServiceProvider _serviceProvider;
    private readonly IHostEnvironment _environment;
    private readonly Microsoft.Extensions.Options.IOptions<DiagSpan.Central.Configuration.CentralOptions> _options;

    public CentralStartupStorageService(
        IServiceProvider serviceProvider,
        IHostEnvironment environment,
        Microsoft.Extensions.Options.IOptions<DiagSpan.Central.Configuration.CentralOptions> options)
    {
        _serviceProvider = serviceProvider;
        _environment = environment;
        _options = options;
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var storage = _options.Value.Storage;
        if (!(_environment.IsEnvironment("Testing") && storage.UseInMemoryForTesting))
        {
            // Force connection string validation immediately on startup (fail closed when missing).
            _ = _serviceProvider.GetRequiredService<IDbConnectionFactory>();

            if (storage.InitializeSchemaOnStartup)
            {
                var initializer = _serviceProvider.GetRequiredService<ICentralSchemaInitializer>();
                await initializer.InitializeAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        // Load persisted system setting overrides after schema initialization and before device server startup.
        var systemSettings = _serviceProvider.GetService<DiagSpan.Central.SystemSettings.SystemSettingsService>();
        if (systemSettings is not null)
        {
            await systemSettings.LoadFromStoreOnStartupAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

public sealed class MySqlUserPreferenceStore : IUserPreferenceStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlUserPreferenceStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<string?> GetLayoutAsync(string provider, string userKey, CancellationToken ct)
    {
        var normProvider = NormalizeKey(provider, nameof(provider));
        var normUserKey = NormalizeKey(userKey, nameof(userKey));

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT layout
            FROM central_user_preferences
            WHERE provider = @provider AND user_key = @userKey
            LIMIT 1;
            """;
        AddParam(cmd, "@provider", normProvider);
        AddParam(cmd, "@userKey", normUserKey);

        var scalar = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        var layout = scalar as string;
        return CentralLayouts.IsValid(layout) ? layout : null;
    }

    public async Task SaveLayoutAsync(
        string provider,
        string userKey,
        string layout,
        DateTimeOffset updatedAtUtc,
        CancellationToken ct)
    {
        var normProvider = NormalizeKey(provider, nameof(provider));
        var normUserKey = NormalizeKey(userKey, nameof(userKey));
        if (!CentralLayouts.IsValid(layout))
        {
            throw new ArgumentException("Invalid layout value.", nameof(layout));
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_user_preferences (provider, user_key, layout, updated_at_utc)
            VALUES (@provider, @userKey, @layout, @updatedAtUtc)
            ON DUPLICATE KEY UPDATE
                layout = @layout,
                updated_at_utc = @updatedAtUtc;
            """;
        AddParam(cmd, "@provider", normProvider);
        AddParam(cmd, "@userKey", normUserKey);
        AddParam(cmd, "@layout", layout);
        AddParam(cmd, "@updatedAtUtc", updatedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static string NormalizeKey(string value, string paramName)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException("Key component is required.", paramName);
        }

        return value.Trim().ToLowerInvariant();
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class MySqlTrustedDeviceStore : ITrustedDeviceStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlTrustedDeviceStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public TrustedDeviceRecord? GetByKeyId(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return null;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT client_key_id, computer_name, last_ip, client_version, first_approved_at_utc, last_seen_at_utc, friendly_name
            FROM central_trusted_devices
            WHERE client_key_id = @keyId
            LIMIT 1;
            """;
        AddParam(cmd, "@keyId", normalized);

        using var reader = cmd.ExecuteReader();
        return reader.Read() ? ReadRecord(reader) : null;
    }

    public IReadOnlyList<TrustedDeviceRecord> GetAll()
    {
        var list = new List<TrustedDeviceRecord>();
        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT client_key_id, computer_name, last_ip, client_version, first_approved_at_utc, last_seen_at_utc, friendly_name
            FROM central_trusted_devices
            ORDER BY last_seen_at_utc DESC, client_key_id ASC;
            """;

        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            list.Add(ReadRecord(reader));
        }

        return list;
    }

    public bool IsTrusted(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM central_trusted_devices WHERE client_key_id = @keyId LIMIT 1;";
        AddParam(cmd, "@keyId", normalized);
        return cmd.ExecuteScalar() is not null;
    }

    public TrustedDeviceRecord UpsertApprovedDevice(
        string clientKeyId,
        string computerName,
        string lastIp,
        string clientVersion,
        DateTimeOffset approvedAtUtc)
    {
        var normalized = NormalizeKeyId(clientKeyId);
        var safeName = string.IsNullOrWhiteSpace(computerName)
            ? normalized[..Math.Min(12, normalized.Length)]
            : computerName.Trim();
        var safeIp = string.IsNullOrWhiteSpace(lastIp) ? "unknown" : lastIp.Trim();
        var safeVersion = string.IsNullOrWhiteSpace(clientVersion) ? "0.0.0" : clientVersion.Trim();
        var isoTime = approvedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_trusted_devices
                (client_key_id, computer_name, last_ip, client_version, first_approved_at_utc, last_seen_at_utc, friendly_name)
            VALUES
                (@keyId, @computerName, @lastIp, @clientVersion, @approvedAt, @lastSeenAt, NULL)
            ON DUPLICATE KEY UPDATE
                computer_name = @computerName,
                last_ip = @lastIp,
                client_version = @clientVersion,
                last_seen_at_utc = @lastSeenAt;
            """;
        AddParam(cmd, "@keyId", normalized);
        AddParam(cmd, "@computerName", safeName);
        AddParam(cmd, "@lastIp", safeIp);
        AddParam(cmd, "@clientVersion", safeVersion);
        AddParam(cmd, "@approvedAt", isoTime);
        AddParam(cmd, "@lastSeenAt", isoTime);
        cmd.ExecuteNonQuery();

        return GetByKeyId(normalized)
            ?? throw new InvalidOperationException("Failed to load upserted trusted device.");
    }

    public bool UpdateDeviceMetadata(
        string clientKeyId,
        string? computerName,
        string? lastIp,
        string? clientVersion,
        DateTimeOffset lastSeenAtUtc)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        var isoSeen = lastSeenAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE central_trusted_devices
            SET
                computer_name = COALESCE(@computerName, computer_name),
                last_ip = COALESCE(@lastIp, last_ip),
                client_version = COALESCE(@clientVersion, client_version),
                last_seen_at_utc = @lastSeenAt
            WHERE client_key_id = @keyId;
            """;
        AddParam(cmd, "@keyId", normalized);
        AddParam(cmd, "@computerName", string.IsNullOrWhiteSpace(computerName) ? DBNull.Value : computerName.Trim());
        AddParam(cmd, "@lastIp", string.IsNullOrWhiteSpace(lastIp) ? DBNull.Value : lastIp.Trim());
        AddParam(cmd, "@clientVersion", string.IsNullOrWhiteSpace(clientVersion) ? DBNull.Value : clientVersion.Trim());
        AddParam(cmd, "@lastSeenAt", isoSeen);

        return cmd.ExecuteNonQuery() > 0;
    }

    public bool UpdateFriendlyName(string clientKeyId, string? friendlyName)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        var cleanNote = string.IsNullOrWhiteSpace(friendlyName) ? null : friendlyName.Trim();

        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE central_trusted_devices
            SET friendly_name = @friendlyName
            WHERE client_key_id = @keyId;
            """;
        AddParam(cmd, "@keyId", normalized);
        AddParam(cmd, "@friendlyName", cleanNote is null ? DBNull.Value : cleanNote);

        return cmd.ExecuteNonQuery() > 0;
    }

    public bool Delete(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        using var conn = _connectionFactory.CreateConnection();
        conn.Open();

        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM central_trusted_devices WHERE client_key_id = @keyId;";
        AddParam(cmd, "@keyId", normalized);
        return cmd.ExecuteNonQuery() > 0;
    }

    public void Dispose()
    {
    }

    private static TrustedDeviceRecord ReadRecord(DbDataReader reader) =>
        new(
            ClientKeyId: reader.GetString(0),
            ComputerName: reader.GetString(1),
            LastIp: reader.GetString(2),
            ClientVersion: reader.GetString(3),
            FirstApprovedAtUtc: DateTimeOffset.Parse(reader.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
            LastSeenAtUtc: DateTimeOffset.Parse(reader.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
            FriendlyName: reader.IsDBNull(6) ? null : reader.GetString(6));

    private static string NormalizeKeyId(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            throw new ArgumentException("ClientKeyId is required.", nameof(clientKeyId));
        }

        return clientKeyId.Trim().ToLowerInvariant();
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class MySqlSessionOwnershipStore : ISessionOwnershipStore
{
    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlSessionOwnershipStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<SessionOwnershipRecord?> GetOwnerAsync(string sessionId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        return await GetOwnerInternalAsync(conn, sessionId.Trim(), ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyDictionary<string, SessionOwnershipRecord>> GetOwnersAsync(
        IEnumerable<string> sessionIds,
        CancellationToken ct)
    {
        var ids = sessionIds
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var result = new Dictionary<string, SessionOwnershipRecord>(StringComparer.Ordinal);
        if (ids.Count == 0)
        {
            return result;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        var paramNames = new List<string>(ids.Count);
        for (var i = 0; i < ids.Count; i++)
        {
            var pName = $"@sid{i}";
            paramNames.Add(pName);
            AddParam(cmd, pName, ids[i]);
        }

        cmd.CommandText = $"""
            SELECT session_id, owner_provider, owner_user_key, owner_username, claimed_at_utc
            FROM central_session_ownership
            WHERE session_id IN ({string.Join(", ", paramNames)});
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var rec = ReadRecord(reader);
            result[rec.SessionId] = rec;
        }

        return result;
    }

    public async Task<ClaimSessionResult> TryClaimAsync(
        string sessionId,
        AuthenticatedUser user,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentNullException.ThrowIfNull(user);

        var trimmedId = sessionId.Trim();
        var provider = user.Provider.Trim().ToLowerInvariant();
        var userKey = user.UserKey.Trim().ToLowerInvariant();

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var insertCmd = conn.CreateCommand();
        insertCmd.CommandText = """
            INSERT IGNORE INTO central_session_ownership
                (session_id, owner_provider, owner_user_key, owner_username, claimed_at_utc)
            VALUES
                (@sessionId, @provider, @userKey, @username, @claimedAtUtc);
            """;
        AddParam(insertCmd, "@sessionId", trimmedId);
        AddParam(insertCmd, "@provider", provider);
        AddParam(insertCmd, "@userKey", userKey);
        AddParam(insertCmd, "@username", user.Username.Trim());
        AddParam(insertCmd, "@claimedAtUtc", nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));

        var affected = await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (affected == 1)
        {
            return ClaimSessionResult.Claimed;
        }

        var existing = await GetOwnerInternalAsync(conn, trimmedId, ct).ConfigureAwait(false);
        if (existing is not null
            && string.Equals(existing.OwnerProvider, provider, StringComparison.Ordinal)
            && string.Equals(existing.OwnerUserKey, userKey, StringComparison.Ordinal))
        {
            return ClaimSessionResult.AlreadyOwnedBySelf;
        }

        return ClaimSessionResult.OwnedByAnother;
    }

    public async Task<ReleaseSessionResult> TryReleaseAsync(
        string sessionId,
        AuthenticatedUser user,
        bool allowForceRelease,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentNullException.ThrowIfNull(user);

        var trimmedId = sessionId.Trim();
        var provider = user.Provider.Trim().ToLowerInvariant();
        var userKey = user.UserKey.Trim().ToLowerInvariant();

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var deleteCmd = conn.CreateCommand();
        if (allowForceRelease)
        {
            deleteCmd.CommandText = "DELETE FROM central_session_ownership WHERE session_id = @sessionId;";
            AddParam(deleteCmd, "@sessionId", trimmedId);
        }
        else
        {
            deleteCmd.CommandText = """
                DELETE FROM central_session_ownership
                WHERE session_id = @sessionId
                  AND owner_provider = @provider
                  AND owner_user_key = @userKey;
                """;
            AddParam(deleteCmd, "@sessionId", trimmedId);
            AddParam(deleteCmd, "@provider", provider);
            AddParam(deleteCmd, "@userKey", userKey);
        }

        var affected = await deleteCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        if (affected > 0)
        {
            return ReleaseSessionResult.Released;
        }

        if (!allowForceRelease)
        {
            var existing = await GetOwnerInternalAsync(conn, trimmedId, ct).ConfigureAwait(false);
            if (existing is not null)
            {
                return ReleaseSessionResult.ForbiddenNotOwner;
            }
        }

        return ReleaseSessionResult.NotOwned;
    }

    public async Task RemoveForSessionAsync(string sessionId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM central_session_ownership WHERE session_id = @sessionId;";
        AddParam(cmd, "@sessionId", sessionId.Trim());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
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

        cmd.CommandText = $"DELETE FROM central_session_ownership WHERE session_id IN ({string.Join(", ", paramNames)});";
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    private static async Task<SessionOwnershipRecord?> GetOwnerInternalAsync(
        DbConnection conn,
        string sessionId,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT session_id, owner_provider, owner_user_key, owner_username, claimed_at_utc
            FROM central_session_ownership
            WHERE session_id = @sessionId
            LIMIT 1;
            """;
        AddParam(cmd, "@sessionId", sessionId);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadRecord(reader) : null;
    }

    private static SessionOwnershipRecord ReadRecord(DbDataReader reader) =>
        new(
            SessionId: reader.GetString(0),
            OwnerProvider: reader.GetString(1),
            OwnerUserKey: reader.GetString(2),
            OwnerUsername: reader.GetString(3),
            ClaimedAtUtc: DateTimeOffset.Parse(reader.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}
