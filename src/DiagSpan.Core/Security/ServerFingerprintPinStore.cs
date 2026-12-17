using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text.Json;

namespace DiagSpan.Core.Security;

public sealed class ServerFingerprintPinConflictException : InvalidOperationException
{
    public ServerFingerprintPinConflictException(string endpointKey)
        : base($"A different server fingerprint is already pinned for '{endpointKey}'. Explicit reset is required before saving a new fingerprint.")
    {
        EndpointKey = endpointKey;
    }

    public string EndpointKey { get; }
}

public sealed record ServerFingerprintChallenge(
    string Host,
    int Port,
    string EndpointKey,
    string FingerprintHex,
    string FormattedFingerprint);

public interface IServerFingerprintPinStore
{
    string? GetPinnedFingerprint(string host, int port);
    void SavePin(string host, int port, string spkiSha256Hex);
    bool ResetPin(string host, int port);
    IReadOnlyDictionary<string, string> GetAllPins();
}

public static class EndpointPinKey
{
    public static string Normalize(string host, int port)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new ArgumentException("Host is required.", nameof(host));
        }

        var trimmed = host.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
        {
            trimmed = trimmed[1..^1];
        }

        if (IPAddress.TryParse(trimmed, out var ip))
        {
            var normalizedIp = ip.ToString();
            return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"[{normalizedIp}]:{port}"
                : $"{normalizedIp}:{port}";
        }

        return $"{trimmed.ToLowerInvariant()}:{port}";
    }

    public static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        if (trimmed.Length != 64)
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            var isHex = (ch is >= '0' and <= '9')
                || (ch is >= 'a' and <= 'f')
                || (ch is >= 'A' and <= 'F');
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }
}

public sealed class InMemoryServerFingerprintPinStore : IServerFingerprintPinStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, string> _pins = new(StringComparer.Ordinal);

    public string? GetPinnedFingerprint(string host, int port)
    {
        var key = EndpointPinKey.Normalize(host, port);
        lock (_sync)
        {
            return _pins.TryGetValue(key, out var fp) ? fp : null;
        }
    }

    public void SavePin(string host, int port, string spkiSha256Hex)
    {
        if (!EndpointPinKey.IsValidSha256Hex(spkiSha256Hex))
        {
            throw new ArgumentException("Fingerprint must be a 64-character SHA-256 hex string.", nameof(spkiSha256Hex));
        }

        var key = EndpointPinKey.Normalize(host, port);
        lock (_sync)
        {
            _pins[key] = spkiSha256Hex.Trim().ToLowerInvariant();
        }
    }

    public bool ResetPin(string host, int port)
    {
        var key = EndpointPinKey.Normalize(host, port);
        lock (_sync)
        {
            return _pins.Remove(key);
        }
    }

    public IReadOnlyDictionary<string, string> GetAllPins()
    {
        lock (_sync)
        {
            return new Dictionary<string, string>(_pins, StringComparer.Ordinal);
        }
    }
}

public sealed class FileServerFingerprintPinStore : IServerFingerprintPinStore
{
    public static readonly TimeSpan DefaultLockTimeout = TimeSpan.FromSeconds(5);

    private static readonly ConcurrentDictionary<string, SemaphoreSlim> ProcessLocks = new(StringComparer.Ordinal);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        AllowDuplicateProperties = false,
    };

    private readonly string _filePath;
    private readonly string _lockFilePath;
    private readonly SemaphoreSlim _processLock;
    private readonly TimeSpan _lockTimeout;

    public FileServerFingerprintPinStore(string filePath)
        : this(filePath, DefaultLockTimeout)
    {
    }

    public FileServerFingerprintPinStore(string filePath, TimeSpan lockTimeout)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("File path is required.", nameof(filePath));
        }

        if (lockTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(lockTimeout), "Lock timeout must be positive.");
        }

        _filePath = Path.GetFullPath(filePath);
        _lockFilePath = $"{_filePath}.lock";
        _lockTimeout = lockTimeout;

        var lockKey = OperatingSystem.IsWindows()
            ? _lockFilePath.ToUpperInvariant()
            : _lockFilePath;
        _processLock = ProcessLocks.GetOrAdd(lockKey, static _ => new SemaphoreSlim(1, 1));

        // Fail fast on construction if the existing store file is already corrupted or unreadable.
        _ = ExecuteWithFileLock(() => LoadFromDiskStrict(_filePath));
    }

    public string? GetPinnedFingerprint(string host, int port)
    {
        var key = EndpointPinKey.Normalize(host, port);
        return ExecuteWithFileLock(() =>
        {
            var currentPins = LoadFromDiskStrict(_filePath);
            return currentPins.TryGetValue(key, out var fp) ? fp : null;
        });
    }

    public void SavePin(string host, int port, string spkiSha256Hex)
    {
        if (!EndpointPinKey.IsValidSha256Hex(spkiSha256Hex))
        {
            throw new ArgumentException("Fingerprint must be a 64-character SHA-256 hex string.", nameof(spkiSha256Hex));
        }

        var key = EndpointPinKey.Normalize(host, port);
        var normalizedFp = spkiSha256Hex.Trim().ToLowerInvariant();

        ExecuteWithFileLock(() =>
        {
            var currentPins = LoadFromDiskStrict(_filePath);
            if (currentPins.TryGetValue(key, out var existingFp))
            {
                if (string.Equals(existingFp, normalizedFp, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                throw new ServerFingerprintPinConflictException(key);
            }

            currentPins[key] = normalizedFp;
            PersistAtomicLocked(currentPins);
            return true;
        });
    }

    public bool ResetPin(string host, int port)
    {
        var key = EndpointPinKey.Normalize(host, port);
        return ExecuteWithFileLock(() =>
        {
            var currentPins = LoadFromDiskStrict(_filePath);
            if (!currentPins.Remove(key))
            {
                return false;
            }

            PersistAtomicLocked(currentPins);
            return true;
        });
    }

    public IReadOnlyDictionary<string, string> GetAllPins()
    {
        return ExecuteWithFileLock(() => LoadFromDiskStrict(_filePath));
    }

    private T ExecuteWithFileLock<T>(Func<T> action)
    {
        var startTimestamp = Stopwatch.GetTimestamp();
        if (!_processLock.Wait(_lockTimeout))
        {
            throw new TimeoutException("Timed out waiting for server fingerprint pin store lock.");
        }

        try
        {
            if (Directory.Exists(_filePath))
            {
                throw new IOException("Server fingerprint pin store path is a directory.");
            }

            if (Directory.Exists(_lockFilePath))
            {
                throw new IOException("Server fingerprint pin store lock path is a directory.");
            }

            var parentDir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            // Use a stable companion .lock file opened exclusively with FileShare.None (never deleted)
            // so mutual exclusion spans processes and parallel Windows login sessions for the same account.
            using var lockStream = AcquireExclusiveLockFile(startTimestamp);
            return action();
        }
        finally
        {
            _processLock.Release();
        }
    }

    private FileStream AcquireExclusiveLockFile(long startTimestamp)
    {
        while (true)
        {
            try
            {
                return new FileStream(
                    _lockFilePath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None);
            }
            catch (IOException ex) when (IsLockSharingConflict(ex))
            {
                var remaining = _lockTimeout - Stopwatch.GetElapsedTime(startTimestamp);
                if (remaining <= TimeSpan.Zero)
                {
                    throw new TimeoutException("Timed out waiting for cross-process server fingerprint pin store lock.", ex);
                }

                var delayMs = (int)Math.Clamp(remaining.TotalMilliseconds, 1, 15);
                Thread.Sleep(delayMs);
            }
        }
    }

    private static bool IsLockSharingConflict(IOException ex)
    {
        const int Win32SharingViolation = unchecked((int)0x80070020); // ERROR_SHARING_VIOLATION (32)
        const int Win32LockViolation = unchecked((int)0x80070021);    // ERROR_LOCK_VIOLATION (33)

        if (OperatingSystem.IsWindows())
        {
            return ex.HResult is Win32SharingViolation or Win32LockViolation;
        }

        if (OperatingSystem.IsLinux())
        {
            const int LinuxEAgain = 11; // EAGAIN / EWOULDBLOCK from flock(LOCK_EX | LOCK_NB)
            return ex.HResult == LinuxEAgain;
        }

        if (OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
        {
            const int BsdEAgain = 35; // EAGAIN / EWOULDBLOCK on macOS / FreeBSD
            return ex.HResult == BsdEAgain;
        }

        return ex.HResult is Win32SharingViolation or Win32LockViolation;
    }

    private void PersistAtomicLocked(Dictionary<string, string> candidatePins)
    {
        if (Directory.Exists(_filePath))
        {
            throw new IOException("Server fingerprint pin store path is a directory.");
        }

        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tempPath = $"{_filePath}.tmp.{Guid.NewGuid():N}";
        try
        {
            var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(candidatePins, JsonOptions);
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(jsonBytes);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, _filePath, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
            }

            throw;
        }
    }

    private static Dictionary<string, string> LoadFromDiskStrict(string path)
    {
        if (Directory.Exists(path))
        {
            throw new IOException("Server fingerprint pin store path is a directory.");
        }

        var parentDir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        string rawJson;
        try
        {
            rawJson = File.ReadAllText(path);
        }
        catch (FileNotFoundException)
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        Dictionary<string, string>? loaded;
        try
        {
            loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(rawJson, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Server fingerprint pin store is corrupted.", ex);
        }

        if (loaded is null)
        {
            throw new InvalidDataException("Server fingerprint pin store cannot be null.");
        }

        var validated = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in loaded)
        {
            if (string.IsNullOrWhiteSpace(k) || !EndpointPinKey.IsValidSha256Hex(v))
            {
                throw new InvalidDataException("Server fingerprint pin store contains invalid entries.");
            }

            var trimmedKey = k.Trim();
            var normalizedVal = v.Trim().ToLowerInvariant();
            if (validated.TryGetValue(trimmedKey, out var existingVal)
                && !string.Equals(existingVal, normalizedVal, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Server fingerprint pin store contains conflicting duplicate entries.");
            }

            validated[trimmedKey] = normalizedVal;
        }

        return validated;
    }
}
