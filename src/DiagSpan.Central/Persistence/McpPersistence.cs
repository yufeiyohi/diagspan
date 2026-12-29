using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using DiagSpan.Central.Mcp;

namespace DiagSpan.Central.Persistence;

public sealed record McpSettingsRecord(
    bool Enabled,
    int RequestsPerMinute,
    DateTimeOffset? UpdatedAtUtc)
{
    public const int DefaultRequestsPerMinute = 60;
    public const int MinRequestsPerMinute = 1;
    public const int MaxRequestsPerMinute = 600;

    public static readonly McpSettingsRecord Default = new(false, DefaultRequestsPerMinute, null);
}

public sealed record McpUserRecord(
    string UserId,
    string Provider,
    string UserKey,
    string Username,
    bool Enabled,
    bool AllowHistory,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record McpTokenRecord(
    string Id,
    string UserId,
    string Name,
    string SecretSha256Hex,
    IReadOnlyList<string> Scopes,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? LastUsedAtUtc,
    DateTimeOffset? RevokedAtUtc);

public sealed record McpTokenLookupResult(
    McpTokenRecord Token,
    McpUserRecord User);

public enum McpTokenRevokeStatus
{
    Revoked = 0,
    NotFound = 1,
    ForbiddenNotOwner = 2,
}

public interface IMcpStore
{
    Task<McpSettingsRecord> GetSettingsAsync(CancellationToken ct);
    Task UpdateSettingsAsync(bool enabled, int requestsPerMinute, DateTimeOffset nowUtc, CancellationToken ct);

    Task<McpUserRecord> EnsureUserAsync(string provider, string userKey, string username, DateTimeOffset nowUtc, CancellationToken ct);
    Task<McpUserRecord?> GetUserByIdentityAsync(string provider, string userKey, CancellationToken ct);
    Task<IReadOnlyList<McpUserRecord>> GetAllUsersAsync(CancellationToken ct);
    Task<bool> UpdateUserPolicyAsync(string userId, bool enabled, bool allowHistory, DateTimeOffset nowUtc, CancellationToken ct);

    Task<McpTokenRecord> CreateTokenAsync(
        string userId,
        string name,
        string secretSha256Hex,
        IReadOnlyList<string> scopes,
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc,
        CancellationToken ct);

    Task<IReadOnlyList<McpTokenDto>> GetTokensForUserAsync(string userId, CancellationToken ct);
    Task<IReadOnlyList<McpTokenDto>> GetAllTokensAsync(CancellationToken ct);
    Task<McpTokenLookupResult?> FindTokenBySecretSha256Async(string secretSha256Hex, CancellationToken ct);
    Task<McpTokenLookupResult?> FindTokenByIdAsync(string tokenId, CancellationToken ct);
    Task<McpTokenRevokeStatus> RevokeTokenAsync(string tokenId, string? requiredOwnerUserId, DateTimeOffset revokedAtUtc, CancellationToken ct);
    Task TouchTokenLastUsedAsync(string tokenId, DateTimeOffset usedAtUtc, CancellationToken ct);

    Task RecordCallAsync(DateTimeOffset atUtc, string username, string tokenId, string tool, string outcome, CancellationToken ct);
    Task<IReadOnlyList<McpCallLogDto>> GetRecentCallsAsync(CancellationToken ct, DateTimeOffset? minAtUtc = null);
    Task<int> DeleteCallsOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken ct, int batchSize = 500);
}

public sealed class MySqlMcpStore : IMcpStore
{
    public const int MaxRecentCalls = 200;

    private readonly IDbConnectionFactory _connectionFactory;

    public MySqlMcpStore(IDbConnectionFactory connectionFactory)
    {
        _connectionFactory = connectionFactory;
    }

    public async Task<McpSettingsRecord> GetSettingsAsync(CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT enabled, requests_per_minute, updated_at_utc
            FROM central_mcp_settings
            WHERE singleton_id = 1
            LIMIT 1;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return McpSettingsRecord.Default;
        }

        return new McpSettingsRecord(
            Enabled: Convert.ToInt32(reader.GetValue(0), CultureInfo.InvariantCulture) != 0,
            RequestsPerMinute: Math.Clamp(
                Convert.ToInt32(reader.GetValue(1), CultureInfo.InvariantCulture),
                McpSettingsRecord.MinRequestsPerMinute,
                McpSettingsRecord.MaxRequestsPerMinute),
            UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(2), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());
    }

    public async Task UpdateSettingsAsync(bool enabled, int requestsPerMinute, DateTimeOffset nowUtc, CancellationToken ct)
    {
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_mcp_settings (singleton_id, enabled, requests_per_minute, updated_at_utc)
            VALUES (1, @enabled, @rpm, @updatedAt)
            ON DUPLICATE KEY UPDATE
                enabled = @enabled,
                requests_per_minute = @rpm,
                updated_at_utc = @updatedAt;
            """;
        AddParam(cmd, "@enabled", enabled ? 1 : 0);
        AddParam(cmd, "@rpm", requestsPerMinute);
        AddParam(cmd, "@updatedAt", isoNow);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<McpUserRecord> EnsureUserAsync(
        string provider,
        string userKey,
        string username,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var normProvider = provider.Trim().ToLowerInvariant();
        var normKey = userKey.Trim().ToLowerInvariant();
        var cleanUsername = username.Trim();
        var isoNow = nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var candidateId = $"usr-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                INSERT INTO central_mcp_users
                    (user_id, provider, user_key, username, enabled, allow_history, created_at_utc, updated_at_utc)
                VALUES
                    (@userId, @provider, @userKey, @username, 1, 0, @now, @now)
                ON DUPLICATE KEY UPDATE
                    username = @username,
                    updated_at_utc = @now;
                """;
            AddParam(cmd, "@userId", candidateId);
            AddParam(cmd, "@provider", normProvider);
            AddParam(cmd, "@userKey", normKey);
            AddParam(cmd, "@username", cleanUsername);
            AddParam(cmd, "@now", isoNow);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        return await GetUserByIdentityInternalAsync(conn, normProvider, normKey, ct).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Failed to load ensured MCP user.");
    }

    public async Task<McpUserRecord?> GetUserByIdentityAsync(string provider, string userKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(provider) || string.IsNullOrWhiteSpace(userKey))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);
        return await GetUserByIdentityInternalAsync(conn, provider.Trim().ToLowerInvariant(), userKey.Trim().ToLowerInvariant(), ct)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<McpUserRecord>> GetAllUsersAsync(CancellationToken ct)
    {
        var result = new List<McpUserRecord>();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT user_id, provider, user_key, username, enabled, allow_history, created_at_utc, updated_at_utc
            FROM central_mcp_users
            ORDER BY username ASC, user_id ASC;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            result.Add(ReadUser(reader));
        }

        return result;
    }

    public async Task<bool> UpdateUserPolicyAsync(
        string userId,
        bool enabled,
        bool allowHistory,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return false;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE central_mcp_users
            SET enabled = @enabled, allow_history = @allowHistory, updated_at_utc = @now
            WHERE user_id = @userId;
            """;
        AddParam(cmd, "@enabled", enabled ? 1 : 0);
        AddParam(cmd, "@allowHistory", allowHistory ? 1 : 0);
        AddParam(cmd, "@now", nowUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        AddParam(cmd, "@userId", userId.Trim());
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false) > 0;
    }

    public async Task<McpTokenRecord> CreateTokenAsync(
        string userId,
        string name,
        string secretSha256Hex,
        IReadOnlyList<string> scopes,
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc,
        CancellationToken ct)
    {
        var tokenId = $"tok-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var created = createdAtUtc.ToUniversalTime();
        var expires = expiresAtUtc.ToUniversalTime();
        var normScopes = McpTokenScopes.Deserialize(McpTokenScopes.Serialize(scopes));

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO central_mcp_tokens
                (id, user_id, name, secret_sha256, scopes, created_at_utc, expires_at_utc, last_used_at_utc, revoked_at_utc)
            VALUES
                (@id, @userId, @name, @digest, @scopes, @createdAt, @expiresAt, NULL, NULL);
            """;
        AddParam(cmd, "@id", tokenId);
        AddParam(cmd, "@userId", userId.Trim());
        AddParam(cmd, "@name", name.Trim());
        AddParam(cmd, "@digest", secretSha256Hex.Trim().ToLowerInvariant());
        AddParam(cmd, "@scopes", McpTokenScopes.Serialize(normScopes));
        AddParam(cmd, "@createdAt", created.ToString("O", CultureInfo.InvariantCulture));
        AddParam(cmd, "@expiresAt", expires.ToString("O", CultureInfo.InvariantCulture));
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);

        return new McpTokenRecord(
            Id: tokenId,
            UserId: userId.Trim(),
            Name: name.Trim(),
            SecretSha256Hex: secretSha256Hex.Trim().ToLowerInvariant(),
            Scopes: normScopes,
            CreatedAtUtc: created,
            ExpiresAtUtc: expires,
            LastUsedAtUtc: null,
            RevokedAtUtc: null);
    }

    public async Task<IReadOnlyList<McpTokenDto>> GetTokensForUserAsync(string userId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return [];
        }

        var result = new List<McpTokenDto>();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT t.id, t.name, t.user_id, u.username, u.provider, t.scopes,
                   t.created_at_utc, t.expires_at_utc, t.last_used_at_utc, t.revoked_at_utc
            FROM central_mcp_tokens t
            INNER JOIN central_mcp_users u ON u.user_id = t.user_id
            WHERE t.user_id = @userId
            ORDER BY t.created_at_utc DESC, t.id ASC;
            """;
        AddParam(cmd, "@userId", userId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            result.Add(ReadTokenDto(reader));
        }

        return result;
    }

    public async Task<IReadOnlyList<McpTokenDto>> GetAllTokensAsync(CancellationToken ct)
    {
        var result = new List<McpTokenDto>();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT t.id, t.name, t.user_id, u.username, u.provider, t.scopes,
                   t.created_at_utc, t.expires_at_utc, t.last_used_at_utc, t.revoked_at_utc
            FROM central_mcp_tokens t
            INNER JOIN central_mcp_users u ON u.user_id = t.user_id
            ORDER BY t.created_at_utc DESC, t.id ASC;
            """;

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            result.Add(ReadTokenDto(reader));
        }

        return result;
    }

    public async Task<McpTokenLookupResult?> FindTokenBySecretSha256Async(string secretSha256Hex, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(secretSha256Hex))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT t.id, t.user_id, t.name, t.secret_sha256, t.scopes,
                   t.created_at_utc, t.expires_at_utc, t.last_used_at_utc, t.revoked_at_utc,
                   u.provider, u.user_key, u.username, u.enabled, u.allow_history, u.created_at_utc, u.updated_at_utc
            FROM central_mcp_tokens t
            INNER JOIN central_mcp_users u ON u.user_id = t.user_id
            WHERE t.secret_sha256 COLLATE utf8mb4_bin = @digest
            LIMIT 1;
            """;
        AddParam(cmd, "@digest", secretSha256Hex.Trim().ToLowerInvariant());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadTokenLookup(reader) : null;
    }

    public async Task<McpTokenLookupResult?> FindTokenByIdAsync(string tokenId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
        {
            return null;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT t.id, t.user_id, t.name, t.secret_sha256, t.scopes,
                   t.created_at_utc, t.expires_at_utc, t.last_used_at_utc, t.revoked_at_utc,
                   u.provider, u.user_key, u.username, u.enabled, u.allow_history, u.created_at_utc, u.updated_at_utc
            FROM central_mcp_tokens t
            INNER JOIN central_mcp_users u ON u.user_id = t.user_id
            WHERE t.id = @tokenId
            LIMIT 1;
            """;
        AddParam(cmd, "@tokenId", tokenId.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadTokenLookup(reader) : null;
    }

    public async Task<McpTokenRevokeStatus> RevokeTokenAsync(
        string tokenId,
        string? requiredOwnerUserId,
        DateTimeOffset revokedAtUtc,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
        {
            return McpTokenRevokeStatus.NotFound;
        }

        var trimmedId = tokenId.Trim();
        var isoRevoked = revokedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        string? ownerUserId;
        await using (var checkCmd = conn.CreateCommand())
        {
            checkCmd.CommandText = "SELECT user_id FROM central_mcp_tokens WHERE id = @id LIMIT 1;";
            AddParam(checkCmd, "@id", trimmedId);
            ownerUserId = await checkCmd.ExecuteScalarAsync(ct).ConfigureAwait(false) as string;
        }

        if (ownerUserId is null)
        {
            return McpTokenRevokeStatus.NotFound;
        }

        if (requiredOwnerUserId is not null
            && !string.Equals(ownerUserId, requiredOwnerUserId.Trim(), StringComparison.Ordinal))
        {
            return McpTokenRevokeStatus.ForbiddenNotOwner;
        }

        await using var updCmd = conn.CreateCommand();
        updCmd.CommandText = """
            UPDATE central_mcp_tokens
            SET revoked_at_utc = COALESCE(revoked_at_utc, @revokedAt)
            WHERE id = @id;
            """;
        AddParam(updCmd, "@revokedAt", isoRevoked);
        AddParam(updCmd, "@id", trimmedId);
        await updCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return McpTokenRevokeStatus.Revoked;
    }

    public async Task TouchTokenLastUsedAsync(string tokenId, DateTimeOffset usedAtUtc, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
        {
            return;
        }

        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE central_mcp_tokens SET last_used_at_utc = @usedAt WHERE id = @id;";
        AddParam(cmd, "@usedAt", usedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        AddParam(cmd, "@id", tokenId.Trim());
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task RecordCallAsync(
        DateTimeOffset atUtc,
        string username,
        string tokenId,
        string tool,
        string outcome,
        CancellationToken ct)
    {
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using (var insertCmd = conn.CreateCommand())
        {
            insertCmd.CommandText = """
                INSERT INTO central_mcp_calls (at_utc, username, token_id, tool, outcome)
                VALUES (@atUtc, @username, @tokenId, @tool, @outcome);
                """;
            AddParam(insertCmd, "@atUtc", atUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            AddParam(insertCmd, "@username", username.Trim());
            AddParam(insertCmd, "@tokenId", tokenId.Trim());
            AddParam(insertCmd, "@tool", tool.Trim());
            AddParam(insertCmd, "@outcome", outcome.Trim());
            await insertCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        // Keep only the most recent bounded call rows (no arguments or diagnostic data stored).
        await using var pruneCmd = conn.CreateCommand();
        pruneCmd.CommandText = """
            DELETE FROM central_mcp_calls
            WHERE id NOT IN (
                SELECT id FROM (
                    SELECT id FROM central_mcp_calls ORDER BY id DESC LIMIT @keepLimit
                ) AS recent_calls
            );
            """;
        AddParam(pruneCmd, "@keepLimit", MaxRecentCalls);
        await pruneCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<McpCallLogDto>> GetRecentCallsAsync(CancellationToken ct, DateTimeOffset? minAtUtc = null)
    {
        var result = new List<McpCallLogDto>();
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        if (minAtUtc.HasValue)
        {
            cmd.CommandText = """
                SELECT at_utc, username, token_id, tool, outcome
                FROM central_mcp_calls
                WHERE at_utc > @minAtUtc
                ORDER BY id DESC
                LIMIT @limit;
                """;
            AddParam(cmd, "@minAtUtc", minAtUtc.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            AddParam(cmd, "@limit", MaxRecentCalls);
        }
        else
        {
            cmd.CommandText = """
                SELECT at_utc, username, token_id, tool, outcome
                FROM central_mcp_calls
                ORDER BY id DESC
                LIMIT @limit;
                """;
            AddParam(cmd, "@limit", MaxRecentCalls);
        }

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var atUtc = DateTimeOffset.Parse(reader.GetString(0), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime();
            if (minAtUtc.HasValue && atUtc <= minAtUtc.Value.ToUniversalTime())
            {
                continue;
            }

            result.Add(new McpCallLogDto(
                AtUtc: atUtc,
                Username: reader.GetString(1),
                TokenId: reader.GetString(2),
                Tool: reader.GetString(3),
                Outcome: reader.GetString(4)));
        }

        return result;
    }

    public async Task<int> DeleteCallsOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken ct, int batchSize = 500)
    {
        var isoCutoff = cutoffUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        var batch = Math.Clamp(batchSize, 1, 10_000);
        await using var conn = _connectionFactory.CreateConnection();
        await conn.OpenAsync(ct).ConfigureAwait(false);

        var totalDeleted = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM central_mcp_calls WHERE at_utc <= @cutoff LIMIT @batch;";
            AddParam(cmd, "@cutoff", isoCutoff);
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

    private static async Task<McpUserRecord?> GetUserByIdentityInternalAsync(
        DbConnection conn,
        string normProvider,
        string normKey,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT user_id, provider, user_key, username, enabled, allow_history, created_at_utc, updated_at_utc
            FROM central_mcp_users
            WHERE provider = @provider AND user_key COLLATE utf8mb4_bin = @userKey
            LIMIT 1;
            """;
        AddParam(cmd, "@provider", normProvider);
        AddParam(cmd, "@userKey", normKey);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadUser(reader) : null;
    }

    private static McpUserRecord ReadUser(DbDataReader reader) =>
        new(
            UserId: reader.GetString(0),
            Provider: reader.GetString(1),
            UserKey: reader.GetString(2),
            Username: reader.GetString(3),
            Enabled: Convert.ToInt32(reader.GetValue(4), CultureInfo.InvariantCulture) != 0,
            AllowHistory: Convert.ToInt32(reader.GetValue(5), CultureInfo.InvariantCulture) != 0,
            CreatedAtUtc: DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());

    private static McpTokenDto ReadTokenDto(DbDataReader reader) =>
        new(
            Id: reader.GetString(0),
            Name: reader.GetString(1),
            UserId: reader.GetString(2),
            Username: reader.GetString(3),
            Provider: reader.GetString(4),
            Scopes: McpTokenScopes.Deserialize(reader.GetString(5)),
            CreatedAtUtc: DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            ExpiresAtUtc: DateTimeOffset.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            LastUsedAtUtc: reader.IsDBNull(8) ? null : DateTimeOffset.Parse(reader.GetString(8), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            RevokedAtUtc: reader.IsDBNull(9) ? null : DateTimeOffset.Parse(reader.GetString(9), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());

    private static McpTokenLookupResult ReadTokenLookup(DbDataReader reader)
    {
        var token = new McpTokenRecord(
            Id: reader.GetString(0),
            UserId: reader.GetString(1),
            Name: reader.GetString(2),
            SecretSha256Hex: reader.GetString(3),
            Scopes: McpTokenScopes.Deserialize(reader.GetString(4)),
            CreatedAtUtc: DateTimeOffset.Parse(reader.GetString(5), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            ExpiresAtUtc: DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            LastUsedAtUtc: reader.IsDBNull(7) ? null : DateTimeOffset.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            RevokedAtUtc: reader.IsDBNull(8) ? null : DateTimeOffset.Parse(reader.GetString(8), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());

        var user = new McpUserRecord(
            UserId: token.UserId,
            Provider: reader.GetString(9),
            UserKey: reader.GetString(10),
            Username: reader.GetString(11),
            Enabled: Convert.ToInt32(reader.GetValue(12), CultureInfo.InvariantCulture) != 0,
            AllowHistory: Convert.ToInt32(reader.GetValue(13), CultureInfo.InvariantCulture) != 0,
            CreatedAtUtc: DateTimeOffset.Parse(reader.GetString(14), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            UpdatedAtUtc: DateTimeOffset.Parse(reader.GetString(15), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime());

        return new McpTokenLookupResult(token, user);
    }

    private static void AddParam(DbCommand cmd, string name, object value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value;
        cmd.Parameters.Add(p);
    }
}

public sealed class InMemoryMcpStore : IMcpStore
{
    private readonly object _sync = new();
    private McpSettingsRecord _settings = McpSettingsRecord.Default;
    private readonly Dictionary<string, McpUserRecord> _usersById = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Provider, string UserKey), string> _userIdByIdentity = new();
    private readonly Dictionary<string, McpTokenRecord> _tokensById = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _tokenIdByDigest = new(StringComparer.Ordinal);
    private readonly LinkedList<McpCallLogDto> _recentCalls = new();

    public Task<McpSettingsRecord> GetSettingsAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult(_settings);
        }
    }

    public Task UpdateSettingsAsync(bool enabled, int requestsPerMinute, DateTimeOffset nowUtc, CancellationToken ct)
    {
        lock (_sync)
        {
            _settings = new McpSettingsRecord(enabled, requestsPerMinute, nowUtc.ToUniversalTime());
        }

        return Task.CompletedTask;
    }

    public Task<McpUserRecord> EnsureUserAsync(
        string provider,
        string userKey,
        string username,
        DateTimeOffset nowUtc,
        CancellationToken ct)
    {
        var normProvider = provider.Trim().ToLowerInvariant();
        var normKey = userKey.Trim().ToLowerInvariant();
        var cleanUsername = username.Trim();
        var utc = nowUtc.ToUniversalTime();

        lock (_sync)
        {
            if (_userIdByIdentity.TryGetValue((normProvider, normKey), out var existingId)
                && _usersById.TryGetValue(existingId, out var existing))
            {
                var updated = existing with { Username = cleanUsername, UpdatedAtUtc = utc };
                _usersById[existingId] = updated;
                return Task.FromResult(updated);
            }

            var newId = $"usr-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
            var created = new McpUserRecord(
                UserId: newId,
                Provider: normProvider,
                UserKey: normKey,
                Username: cleanUsername,
                Enabled: true,
                AllowHistory: false,
                CreatedAtUtc: utc,
                UpdatedAtUtc: utc);
            _usersById[newId] = created;
            _userIdByIdentity[(normProvider, normKey)] = newId;
            return Task.FromResult(created);
        }
    }

    public Task<McpUserRecord?> GetUserByIdentityAsync(string provider, string userKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(provider) || string.IsNullOrWhiteSpace(userKey))
        {
            return Task.FromResult<McpUserRecord?>(null);
        }

        var key = (provider.Trim().ToLowerInvariant(), userKey.Trim().ToLowerInvariant());
        lock (_sync)
        {
            return Task.FromResult(
                _userIdByIdentity.TryGetValue(key, out var id) && _usersById.TryGetValue(id, out var user)
                    ? user
                    : null);
        }
    }

    public Task<IReadOnlyList<McpUserRecord>> GetAllUsersAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<McpUserRecord>>(
                _usersById.Values
                    .OrderBy(static u => u.Username, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(static u => u.UserId, StringComparer.Ordinal)
                    .ToList());
        }
    }

    public Task<bool> UpdateUserPolicyAsync(string userId, bool enabled, bool allowHistory, DateTimeOffset nowUtc, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return Task.FromResult(false);
        }

        lock (_sync)
        {
            if (!_usersById.TryGetValue(userId.Trim(), out var existing))
            {
                return Task.FromResult(false);
            }

            _usersById[existing.UserId] = existing with
            {
                Enabled = enabled,
                AllowHistory = allowHistory,
                UpdatedAtUtc = nowUtc.ToUniversalTime(),
            };
            return Task.FromResult(true);
        }
    }

    public Task<McpTokenRecord> CreateTokenAsync(
        string userId,
        string name,
        string secretSha256Hex,
        IReadOnlyList<string> scopes,
        DateTimeOffset createdAtUtc,
        DateTimeOffset expiresAtUtc,
        CancellationToken ct)
    {
        var tokenId = $"tok-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}";
        var digest = secretSha256Hex.Trim().ToLowerInvariant();
        var normScopes = McpTokenScopes.Deserialize(McpTokenScopes.Serialize(scopes));
        var rec = new McpTokenRecord(
            Id: tokenId,
            UserId: userId.Trim(),
            Name: name.Trim(),
            SecretSha256Hex: digest,
            Scopes: normScopes,
            CreatedAtUtc: createdAtUtc.ToUniversalTime(),
            ExpiresAtUtc: expiresAtUtc.ToUniversalTime(),
            LastUsedAtUtc: null,
            RevokedAtUtc: null);

        lock (_sync)
        {
            _tokensById[tokenId] = rec;
            _tokenIdByDigest[digest] = tokenId;
        }

        return Task.FromResult(rec);
    }

    public Task<IReadOnlyList<McpTokenDto>> GetTokensForUserAsync(string userId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return Task.FromResult<IReadOnlyList<McpTokenDto>>([]);
        }

        var trimmed = userId.Trim();
        lock (_sync)
        {
            if (!_usersById.TryGetValue(trimmed, out var user))
            {
                return Task.FromResult<IReadOnlyList<McpTokenDto>>([]);
            }

            return Task.FromResult<IReadOnlyList<McpTokenDto>>(
                _tokensById.Values
                    .Where(t => string.Equals(t.UserId, trimmed, StringComparison.Ordinal))
                    .OrderByDescending(static t => t.CreatedAtUtc)
                    .ThenBy(static t => t.Id, StringComparer.Ordinal)
                    .Select(t => ToDto(t, user))
                    .ToList());
        }
    }

    public Task<IReadOnlyList<McpTokenDto>> GetAllTokensAsync(CancellationToken ct)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<McpTokenDto>>(
                _tokensById.Values
                    .Where(t => _usersById.ContainsKey(t.UserId))
                    .OrderByDescending(static t => t.CreatedAtUtc)
                    .ThenBy(static t => t.Id, StringComparer.Ordinal)
                    .Select(t => ToDto(t, _usersById[t.UserId]))
                    .ToList());
        }
    }

    public Task<McpTokenLookupResult?> FindTokenBySecretSha256Async(string secretSha256Hex, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(secretSha256Hex))
        {
            return Task.FromResult<McpTokenLookupResult?>(null);
        }

        var digest = secretSha256Hex.Trim().ToLowerInvariant();
        lock (_sync)
        {
            if (_tokenIdByDigest.TryGetValue(digest, out var tokenId)
                && _tokensById.TryGetValue(tokenId, out var token)
                && _usersById.TryGetValue(token.UserId, out var user))
            {
                return Task.FromResult<McpTokenLookupResult?>(new McpTokenLookupResult(token, user));
            }

            return Task.FromResult<McpTokenLookupResult?>(null);
        }
    }

    public Task<McpTokenLookupResult?> FindTokenByIdAsync(string tokenId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
        {
            return Task.FromResult<McpTokenLookupResult?>(null);
        }

        lock (_sync)
        {
            if (_tokensById.TryGetValue(tokenId.Trim(), out var token)
                && _usersById.TryGetValue(token.UserId, out var user))
            {
                return Task.FromResult<McpTokenLookupResult?>(new McpTokenLookupResult(token, user));
            }

            return Task.FromResult<McpTokenLookupResult?>(null);
        }
    }

    public Task<McpTokenRevokeStatus> RevokeTokenAsync(
        string tokenId,
        string? requiredOwnerUserId,
        DateTimeOffset revokedAtUtc,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
        {
            return Task.FromResult(McpTokenRevokeStatus.NotFound);
        }

        lock (_sync)
        {
            if (!_tokensById.TryGetValue(tokenId.Trim(), out var token))
            {
                return Task.FromResult(McpTokenRevokeStatus.NotFound);
            }

            if (requiredOwnerUserId is not null
                && !string.Equals(token.UserId, requiredOwnerUserId.Trim(), StringComparison.Ordinal))
            {
                return Task.FromResult(McpTokenRevokeStatus.ForbiddenNotOwner);
            }

            if (token.RevokedAtUtc is null)
            {
                _tokensById[token.Id] = token with { RevokedAtUtc = revokedAtUtc.ToUniversalTime() };
            }

            return Task.FromResult(McpTokenRevokeStatus.Revoked);
        }
    }

    public Task TouchTokenLastUsedAsync(string tokenId, DateTimeOffset usedAtUtc, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(tokenId))
        {
            return Task.CompletedTask;
        }

        lock (_sync)
        {
            if (_tokensById.TryGetValue(tokenId.Trim(), out var token))
            {
                _tokensById[token.Id] = token with { LastUsedAtUtc = usedAtUtc.ToUniversalTime() };
            }
        }

        return Task.CompletedTask;
    }

    public Task RecordCallAsync(
        DateTimeOffset atUtc,
        string username,
        string tokenId,
        string tool,
        string outcome,
        CancellationToken ct)
    {
        lock (_sync)
        {
            _recentCalls.AddFirst(new McpCallLogDto(
                atUtc.ToUniversalTime(),
                username.Trim(),
                tokenId.Trim(),
                tool.Trim(),
                outcome.Trim()));
            while (_recentCalls.Count > MySqlMcpStore.MaxRecentCalls)
            {
                _recentCalls.RemoveLast();
            }
        }

        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<McpCallLogDto>> GetRecentCallsAsync(CancellationToken ct, DateTimeOffset? minAtUtc = null)
    {
        lock (_sync)
        {
            if (!minAtUtc.HasValue)
            {
                return Task.FromResult<IReadOnlyList<McpCallLogDto>>(_recentCalls.ToList());
            }

            var utcMin = minAtUtc.Value.ToUniversalTime();
            IReadOnlyList<McpCallLogDto> filtered = _recentCalls
                .Where(c => c.AtUtc > utcMin)
                .Take(MySqlMcpStore.MaxRecentCalls)
                .ToList();
            return Task.FromResult(filtered);
        }
    }

    public Task<int> DeleteCallsOlderThanAsync(DateTimeOffset cutoffUtc, CancellationToken ct, int batchSize = 500)
    {
        var utcCutoff = cutoffUtc.ToUniversalTime();
        var deleted = 0;
        lock (_sync)
        {
            var node = _recentCalls.First;
            while (node is not null)
            {
                ct.ThrowIfCancellationRequested();
                var next = node.Next;
                if (node.Value.AtUtc <= utcCutoff)
                {
                    _recentCalls.Remove(node);
                    deleted++;
                }

                node = next;
            }
        }

        return Task.FromResult(deleted);
    }

    private static McpTokenDto ToDto(McpTokenRecord t, McpUserRecord u) =>
        new(
            Id: t.Id,
            Name: t.Name,
            UserId: t.UserId,
            Username: u.Username,
            Provider: u.Provider,
            Scopes: t.Scopes,
            CreatedAtUtc: t.CreatedAtUtc,
            ExpiresAtUtc: t.ExpiresAtUtc,
            LastUsedAtUtc: t.LastUsedAtUtc,
            RevokedAtUtc: t.RevokedAtUtc);
}
