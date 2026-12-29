using System.Globalization;
using DiagSpan.Core.Security;

namespace DiagSpan.Central.LoadTest;

public sealed record LoadTestConfig(
    int Port,
    int ClientCount,
    string ServerSpkiPinHex)
{
    public const string TargetHost = "localhost";
    public const string ClientVersion = "0.2.0";
    public const int MinClientCount = 1;
    public const int MaxClientCount = 50;
    public const int MaxConcurrentHandshakes = 5;
    public static readonly TimeSpan MaxRunDuration = TimeSpan.FromMinutes(12);
}

public static class CliParser
{
    public static bool TryParse(string[] args, out LoadTestConfig? config, out string error)
    {
        config = null;
        error = string.Empty;

        if (args.Length != 3)
        {
            error = "Expected exactly 3 arguments: <port> <count 1..50> <sha256-server-spki-pin>.";
            return false;
        }

        if (!int.TryParse(args[0], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            || port < 1
            || port > 65535)
        {
            error = "Port must be an integer between 1 and 65535.";
            return false;
        }

        if (!int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var count)
            || count < LoadTestConfig.MinClientCount
            || count > LoadTestConfig.MaxClientCount)
        {
            error = $"Count must be an integer between {LoadTestConfig.MinClientCount} and {LoadTestConfig.MaxClientCount}.";
            return false;
        }

        if (!TryNormalizeSpkiPin(args[2], out var normalizedPin))
        {
            error = "Server SPKI pin must be a 64-character SHA-256 hex string (or 32 colon-separated hex byte pairs).";
            return false;
        }

        config = new LoadTestConfig(port, count, normalizedPin);
        return true;
    }

    private static bool TryNormalizeSpkiPin(string raw, out string normalizedHex)
    {
        normalizedHex = string.Empty;
        if (string.IsNullOrEmpty(raw) || raw != raw.Trim())
        {
            return false;
        }

        if (raw.Length == 64 && EndpointPinKey.IsValidSha256Hex(raw))
        {
            normalizedHex = raw.ToLowerInvariant();
            return true;
        }

        // Accept standard XX:XX:...:XX display format (32 byte pairs separated by 31 colons = 95 chars)
        if (raw.Length == 95)
        {
            Span<char> hex = stackalloc char[64];
            var outIdx = 0;
            for (var i = 0; i < raw.Length; i++)
            {
                var ch = raw[i];
                if (i % 3 == 2)
                {
                    if (ch != ':')
                    {
                        return false;
                    }
                }
                else
                {
                    hex[outIdx++] = ch;
                }
            }

            var candidate = new string(hex);
            if (EndpointPinKey.IsValidSha256Hex(candidate))
            {
                normalizedHex = candidate.ToLowerInvariant();
                return true;
            }
        }

        return false;
    }
}
