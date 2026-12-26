using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace DiagSpan.Mcp;

internal sealed class McpCursorCodec : IDisposable
{
    private const int KeyLength = 32;
    private const int TagLength = 16;
    private const int MaxCursorLength = 256;

    private readonly byte[] _key;
    private int _disposed;

    public McpCursorCodec()
    {
        _key = new byte[KeyLength];
        RandomNumberGenerator.Fill(_key);
    }

    public static string ComputeFingerprintHex(string canonicalInput)
    {
        var bytes = Encoding.UTF8.GetBytes(canonicalInput);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(bytes, hash);
        return Convert.ToHexStringLower(hash[..16]);
    }

    public string Encode(int offset, string fingerprintHex)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(McpCursorCodec));
        }

        var payloadText = string.Create(CultureInfo.InvariantCulture, $"{offset}.{fingerprintHex}");
        var payloadBytes = Encoding.UTF8.GetBytes(payloadText);

        Span<byte> fullTag = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(_key, payloadBytes, fullTag);

        var payloadB64 = Base64Url.EncodeToString(payloadBytes);
        var tagB64 = Base64Url.EncodeToString(fullTag[..TagLength]);
        return $"{payloadB64}.{tagB64}";
    }

    public bool TryDecode(string? cursor, string expectedFingerprintHex, int totalItems, out int offset)
    {
        offset = 0;
        if (Volatile.Read(ref _disposed) != 0
            || string.IsNullOrEmpty(cursor)
            || cursor.Length > MaxCursorLength)
        {
            return false;
        }

        var dotIndex = cursor.IndexOf('.');
        if (dotIndex <= 0 || dotIndex >= cursor.Length - 1 || cursor.IndexOf('.', dotIndex + 1) >= 0)
        {
            return false;
        }

        byte[] payloadBytes;
        byte[] actualTag;
        try
        {
            payloadBytes = Base64Url.DecodeFromChars(cursor.AsSpan(0, dotIndex));
            actualTag = Base64Url.DecodeFromChars(cursor.AsSpan(dotIndex + 1));
        }
        catch
        {
            return false;
        }

        if (actualTag.Length != TagLength)
        {
            return false;
        }

        Span<byte> expectedFullTag = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(_key, payloadBytes, expectedFullTag);
        if (!CryptographicOperations.FixedTimeEquals(expectedFullTag[..TagLength], actualTag))
        {
            return false;
        }

        string payloadText;
        try
        {
            payloadText = Encoding.UTF8.GetString(payloadBytes);
        }
        catch
        {
            return false;
        }

        var innerDot = payloadText.IndexOf('.');
        if (innerDot <= 0 || innerDot >= payloadText.Length - 1)
        {
            return false;
        }

        var offsetSpan = payloadText.AsSpan(0, innerDot);
        var fpSpan = payloadText.AsSpan(innerDot + 1);
        if (!fpSpan.Equals(expectedFingerprintHex.AsSpan(), StringComparison.Ordinal))
        {
            return false;
        }

        if (!int.TryParse(offsetSpan, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedOffset))
        {
            return false;
        }

        if (parsedOffset <= 0 || parsedOffset >= totalItems)
        {
            return false;
        }

        offset = parsedOffset;
        return true;
    }

    public string EncodeAnchored(int offset, int originalTotalCount, string anchorFingerprintHex)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(McpCursorCodec));
        }

        var payloadText = string.Create(
            CultureInfo.InvariantCulture,
            $"v2.{offset}.{originalTotalCount}.{anchorFingerprintHex}");
        var payloadBytes = Encoding.UTF8.GetBytes(payloadText);

        Span<byte> fullTag = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(_key, payloadBytes, fullTag);

        var payloadB64 = Base64Url.EncodeToString(payloadBytes);
        var tagB64 = Base64Url.EncodeToString(fullTag[..TagLength]);
        return $"{payloadB64}.{tagB64}";
    }

    public bool TryDecodeAnchored(
        string? cursor,
        out int offset,
        out int originalTotalCount,
        out string anchorFingerprintHex)
    {
        offset = 0;
        originalTotalCount = 0;
        anchorFingerprintHex = string.Empty;

        if (Volatile.Read(ref _disposed) != 0
            || string.IsNullOrEmpty(cursor)
            || cursor.Length > MaxCursorLength)
        {
            return false;
        }

        var dotIndex = cursor.IndexOf('.');
        if (dotIndex <= 0 || dotIndex >= cursor.Length - 1 || cursor.IndexOf('.', dotIndex + 1) >= 0)
        {
            return false;
        }

        byte[] payloadBytes;
        byte[] actualTag;
        try
        {
            payloadBytes = Base64Url.DecodeFromChars(cursor.AsSpan(0, dotIndex));
            actualTag = Base64Url.DecodeFromChars(cursor.AsSpan(dotIndex + 1));
        }
        catch
        {
            return false;
        }

        if (actualTag.Length != TagLength)
        {
            return false;
        }

        Span<byte> expectedFullTag = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(_key, payloadBytes, expectedFullTag);
        if (!CryptographicOperations.FixedTimeEquals(expectedFullTag[..TagLength], actualTag))
        {
            return false;
        }

        string payloadText;
        try
        {
            payloadText = Encoding.UTF8.GetString(payloadBytes);
        }
        catch
        {
            return false;
        }

        var parts = payloadText.Split('.');
        if (parts.Length != 4 || !string.Equals(parts[0], "v2", StringComparison.Ordinal))
        {
            return false;
        }

        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedOffset)
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var parsedTotal))
        {
            return false;
        }

        if (parsedOffset <= 0 || parsedTotal <= 0 || parsedOffset >= parsedTotal)
        {
            return false;
        }

        var fp = parts[3];
        if (fp.Length != 32)
        {
            return false;
        }

        offset = parsedOffset;
        originalTotalCount = parsedTotal;
        anchorFingerprintHex = fp;
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            CryptographicOperations.ZeroMemory(_key);
        }
    }
}
