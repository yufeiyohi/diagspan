using System.Net;
using System.Text.Json;

namespace DiagSpan.Core.Security;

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
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly object _sync = new();
    private readonly string _filePath;
    private Dictionary<string, string> _pins;

    public FileServerFingerprintPinStore(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("File path is required.", nameof(filePath));
        }

        _filePath = filePath;
        _pins = LoadFromDiskStrict(filePath);
    }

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
        var normalizedFp = spkiSha256Hex.Trim().ToLowerInvariant();

        lock (_sync)
        {
            var nextPins = new Dictionary<string, string>(_pins, StringComparer.Ordinal)
            {
                [key] = normalizedFp,
            };

            PersistAtomicLocked(nextPins);
            _pins = nextPins;
        }
    }

    public bool ResetPin(string host, int port)
    {
        var key = EndpointPinKey.Normalize(host, port);
        lock (_sync)
        {
            if (!_pins.ContainsKey(key))
            {
                return false;
            }

            var nextPins = new Dictionary<string, string>(_pins, StringComparer.Ordinal);
            nextPins.Remove(key);

            PersistAtomicLocked(nextPins);
            _pins = nextPins;
            return true;
        }
    }

    public IReadOnlyDictionary<string, string> GetAllPins()
    {
        lock (_sync)
        {
            return new Dictionary<string, string>(_pins, StringComparer.Ordinal);
        }
    }

    private void PersistAtomicLocked(Dictionary<string, string> candidatePins)
    {
        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tempPath = $"{_filePath}.tmp.{Guid.NewGuid():N}";
        try
        {
            var json = JsonSerializer.Serialize(candidatePins, JsonOptions);
            File.WriteAllText(tempPath, json);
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
        if (!File.Exists(path))
        {
            return new Dictionary<string, string>(StringComparer.Ordinal);
        }

        string rawJson;
        rawJson = File.ReadAllText(path);

        Dictionary<string, string>? loaded;
        try
        {
            loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(rawJson);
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

            validated[k.Trim()] = v.Trim().ToLowerInvariant();
        }

        return validated;
    }
}
