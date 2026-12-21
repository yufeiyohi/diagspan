using System.Globalization;
using Microsoft.Data.Sqlite;

namespace DiagSpan.Core.Storage;

public sealed record TrustedDeviceRecord(
    string ClientKeyId,
    string ComputerName,
    string LastIp,
    string ClientVersion,
    DateTimeOffset FirstApprovedAtUtc,
    DateTimeOffset LastSeenAtUtc,
    string? FriendlyName)
{
    public string DisplayName => !string.IsNullOrWhiteSpace(FriendlyName)
        ? FriendlyName
        : ComputerName;
}

public interface ITrustedDeviceStore : IDisposable
{
    TrustedDeviceRecord? GetByKeyId(string clientKeyId);
    IReadOnlyList<TrustedDeviceRecord> GetAll();
    bool IsTrusted(string clientKeyId);
    TrustedDeviceRecord UpsertApprovedDevice(
        string clientKeyId,
        string computerName,
        string lastIp,
        string clientVersion,
        DateTimeOffset approvedAtUtc);
    bool UpdateDeviceMetadata(
        string clientKeyId,
        string? computerName,
        string? lastIp,
        string? clientVersion,
        DateTimeOffset lastSeenAtUtc);
    bool UpdateFriendlyName(string clientKeyId, string? friendlyName);
    bool Delete(string clientKeyId);
}

public sealed class SqliteTrustedDeviceStore : ITrustedDeviceStore
{
    private readonly object _sync = new();
    private readonly SqliteConnection _connection;
    private bool _disposed;

    public SqliteTrustedDeviceStore(string databasePath)
        : this(databasePath, requireExisting: false)
    {
    }

    public SqliteTrustedDeviceStore(string databasePath, bool requireExisting)
    {
        if (string.IsNullOrWhiteSpace(databasePath))
        {
            throw new ArgumentException("Database path is required.", nameof(databasePath));
        }

        var isMemory = string.Equals(databasePath, ":memory:", StringComparison.Ordinal);
        if (requireExisting)
        {
            if (isMemory)
            {
                throw new ArgumentException("Existing database path cannot be in-memory.", nameof(databasePath));
            }

            if (Directory.Exists(databasePath))
            {
                throw new IOException("Database path is a directory.");
            }

            if (!File.Exists(databasePath))
            {
                throw new FileNotFoundException("Trusted devices database file was not found.", databasePath);
            }

            if (new FileInfo(databasePath).Length == 0)
            {
                throw new InvalidDataException("Trusted devices database file is empty.");
            }
        }
        else if (!isMemory)
        {
            var dir = Path.GetDirectoryName(databasePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = requireExisting ? SqliteOpenMode.ReadWrite : SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        };

        _connection = new SqliteConnection(builder.ToString());
        try
        {
            _connection.Open();
            if (requireExisting)
            {
                VerifyExistingSchema();
            }
            else
            {
                EnsureSchema();
            }
        }
        catch
        {
            _connection.Dispose();
            throw;
        }
    }

    public static SqliteTrustedDeviceStore CreateInMemory() => new(":memory:");

    public TrustedDeviceRecord? GetByKeyId(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return null;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        lock (_sync)
        {
            ThrowIfDisposed();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT ClientKeyId, ComputerName, LastIp, ClientVersion, FirstApprovedAtUtc, LastSeenAtUtc, FriendlyName
                FROM TrustedDevices
                WHERE ClientKeyId = $keyId;
                """;
            cmd.Parameters.AddWithValue("$keyId", normalized);

            using var reader = cmd.ExecuteReader();
            return reader.Read() ? ReadRecord(reader) : null;
        }
    }

    public IReadOnlyList<TrustedDeviceRecord> GetAll()
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            var list = new List<TrustedDeviceRecord>();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT ClientKeyId, ComputerName, LastIp, ClientVersion, FirstApprovedAtUtc, LastSeenAtUtc, FriendlyName
                FROM TrustedDevices
                ORDER BY LastSeenAtUtc DESC, ClientKeyId ASC;
                """;

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                list.Add(ReadRecord(reader));
            }

            return list;
        }
    }

    public bool IsTrusted(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        lock (_sync)
        {
            ThrowIfDisposed();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT 1 FROM TrustedDevices WHERE ClientKeyId = $keyId LIMIT 1;";
            cmd.Parameters.AddWithValue("$keyId", normalized);
            return cmd.ExecuteScalar() is not null;
        }
    }

    public TrustedDeviceRecord UpsertApprovedDevice(
        string clientKeyId,
        string computerName,
        string lastIp,
        string clientVersion,
        DateTimeOffset approvedAtUtc)
    {
        var normalized = NormalizeKeyId(clientKeyId);
        var safeName = string.IsNullOrWhiteSpace(computerName) ? normalized[..Math.Min(12, normalized.Length)] : computerName.Trim();
        var safeIp = string.IsNullOrWhiteSpace(lastIp) ? "unknown" : lastIp.Trim();
        var safeVersion = string.IsNullOrWhiteSpace(clientVersion) ? "0.0.0" : clientVersion.Trim();
        var isoTime = approvedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

        lock (_sync)
        {
            ThrowIfDisposed();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO TrustedDevices
                    (ClientKeyId, ComputerName, LastIp, ClientVersion, FirstApprovedAtUtc, LastSeenAtUtc, FriendlyName)
                VALUES
                    ($keyId, $computerName, $lastIp, $clientVersion, $approvedAt, $lastSeenAt, NULL)
                ON CONFLICT(ClientKeyId) DO UPDATE SET
                    ComputerName = excluded.ComputerName,
                    LastIp = excluded.LastIp,
                    ClientVersion = excluded.ClientVersion,
                    LastSeenAtUtc = excluded.LastSeenAtUtc;
                """;
            cmd.Parameters.AddWithValue("$keyId", normalized);
            cmd.Parameters.AddWithValue("$computerName", safeName);
            cmd.Parameters.AddWithValue("$lastIp", safeIp);
            cmd.Parameters.AddWithValue("$clientVersion", safeVersion);
            cmd.Parameters.AddWithValue("$approvedAt", isoTime);
            cmd.Parameters.AddWithValue("$lastSeenAt", isoTime);
            cmd.ExecuteNonQuery();

            return GetByKeyIdLocked(normalized)
                ?? throw new InvalidOperationException("Failed to load upserted trusted device.");
        }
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

        lock (_sync)
        {
            ThrowIfDisposed();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                UPDATE TrustedDevices
                SET
                    ComputerName = COALESCE($computerName, ComputerName),
                    LastIp = COALESCE($lastIp, LastIp),
                    ClientVersion = COALESCE($clientVersion, ClientVersion),
                    LastSeenAtUtc = $lastSeenAt
                WHERE ClientKeyId = $keyId;
                """;
            cmd.Parameters.AddWithValue("$keyId", normalized);
            cmd.Parameters.AddWithValue("$computerName", string.IsNullOrWhiteSpace(computerName) ? DBNull.Value : computerName.Trim());
            cmd.Parameters.AddWithValue("$lastIp", string.IsNullOrWhiteSpace(lastIp) ? DBNull.Value : lastIp.Trim());
            cmd.Parameters.AddWithValue("$clientVersion", string.IsNullOrWhiteSpace(clientVersion) ? DBNull.Value : clientVersion.Trim());
            cmd.Parameters.AddWithValue("$lastSeenAt", isoSeen);

            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public bool UpdateFriendlyName(string clientKeyId, string? friendlyName)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        var cleanNote = string.IsNullOrWhiteSpace(friendlyName) ? null : friendlyName.Trim();

        lock (_sync)
        {
            ThrowIfDisposed();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                UPDATE TrustedDevices
                SET FriendlyName = $friendlyName
                WHERE ClientKeyId = $keyId;
                """;
            cmd.Parameters.AddWithValue("$keyId", normalized);
            cmd.Parameters.AddWithValue("$friendlyName", cleanNote is null ? DBNull.Value : cleanNote);

            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public bool Delete(string clientKeyId)
    {
        if (string.IsNullOrWhiteSpace(clientKeyId))
        {
            return false;
        }

        var normalized = NormalizeKeyId(clientKeyId);
        lock (_sync)
        {
            ThrowIfDisposed();
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "DELETE FROM TrustedDevices WHERE ClientKeyId = $keyId;";
            cmd.Parameters.AddWithValue("$keyId", normalized);
            return cmd.ExecuteNonQuery() > 0;
        }
    }

    public void BackupTo(string destinationPath)
    {
        if (string.IsNullOrWhiteSpace(destinationPath))
        {
            throw new ArgumentException("Destination path is required.", nameof(destinationPath));
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            var destBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = destinationPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            using var destConn = new SqliteConnection(destBuilder.ToString());
            destConn.Open();
            _connection.BackupDatabase(destConn);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _connection.Dispose();
        }
    }

    private void VerifyExistingSchema()
    {
        using (var checkCmd = _connection.CreateCommand())
        {
            checkCmd.CommandText = "PRAGMA quick_check;";
            var checkResult = checkCmd.ExecuteScalar() as string;
            if (!string.Equals(checkResult, "ok", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Trusted devices database failed SQLite integrity check.");
            }
        }

        using var schemaCmd = _connection.CreateCommand();
        schemaCmd.CommandText = """
            SELECT ClientKeyId, ComputerName, LastIp, ClientVersion, FirstApprovedAtUtc, LastSeenAtUtc, FriendlyName
            FROM TrustedDevices
            LIMIT 0;
            """;
        using var reader = schemaCmd.ExecuteReader();
    }

    private void EnsureSchema()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS TrustedDevices (
                ClientKeyId TEXT PRIMARY KEY NOT NULL,
                ComputerName TEXT NOT NULL,
                LastIp TEXT NOT NULL,
                ClientVersion TEXT NOT NULL,
                FirstApprovedAtUtc TEXT NOT NULL,
                LastSeenAtUtc TEXT NOT NULL,
                FriendlyName TEXT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

    private TrustedDeviceRecord? GetByKeyIdLocked(string normalizedKeyId)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            SELECT ClientKeyId, ComputerName, LastIp, ClientVersion, FirstApprovedAtUtc, LastSeenAtUtc, FriendlyName
            FROM TrustedDevices
            WHERE ClientKeyId = $keyId;
            """;
        cmd.Parameters.AddWithValue("$keyId", normalizedKeyId);

        using var reader = cmd.ExecuteReader();
        return reader.Read() ? ReadRecord(reader) : null;
    }

    private static TrustedDeviceRecord ReadRecord(SqliteDataReader reader) =>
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

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
