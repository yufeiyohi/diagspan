using System.Net;
using System.Net.Sockets;

namespace DiagSpan.Mcp;

public static class PeerAllowlist
{
    public const int MaxEntries = 32;
    public const int MaxInputLength = 1024;
    public const int MinPrefixLength = 24;
    public const int MaxPrefixLength = 32;

    public static bool IsValid(string? text, IPAddress localAddress)
        => TryParse(text, localAddress, out _);

    internal static bool TryParse(string? text, IPAddress? localAddress, out PeerAllowlistMatcher? matcher)
    {
        matcher = null;

        if (string.IsNullOrEmpty(text)
            || text.Length > MaxInputLength
            || !TryGetRfc1918Ipv4UInt32(localAddress, out var localIpv4))
        {
            return false;
        }

        // Strict ASCII character allowlist: digits, '.', '/', ',', and ASCII space only.
        // Rejects control characters, tabs, CR/LF, Unicode whitespace, fullwidth digits/commas, etc.
        foreach (var ch in text)
        {
            if (!((ch >= '0' && ch <= '9') || ch is '.' or '/' or ',' or ' '))
            {
                return false;
            }
        }

        var span = text.AsSpan();
        var rules = new List<PeerIpv4Rule>();
        var start = 0;

        while (true)
        {
            var commaIndex = span[start..].IndexOf(',');
            var segment = commaIndex < 0
                ? span[start..]
                : span.Slice(start, commaIndex);

            if (!TryParseEntry(segment, localIpv4, out var rule))
            {
                return false;
            }

            if (rules.Count >= MaxEntries)
            {
                return false;
            }

            rules.Add(rule);

            if (commaIndex < 0)
            {
                break;
            }

            start += commaIndex + 1;
        }

        if (rules.Count == 0)
        {
            return false;
        }

        matcher = new PeerAllowlistMatcher(rules.ToArray());
        return true;
    }

    internal static bool TryGetIpv4UInt32(IPAddress? address, out uint ipv4)
    {
        ipv4 = 0;
        if (address is null
            || address.AddressFamily != AddressFamily.InterNetwork
            || address.IsIPv4MappedToIPv6)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out var written) || written != 4)
        {
            return false;
        }

        ipv4 = ((uint)bytes[0] << 24)
            | ((uint)bytes[1] << 16)
            | ((uint)bytes[2] << 8)
            | bytes[3];
        return true;
    }

    private static bool TryParseEntry(ReadOnlySpan<char> rawSegment, uint localIpv4, out PeerIpv4Rule rule)
    {
        rule = default;

        // Allow optional ASCII spaces around commas only.
        var token = rawSegment.Trim(' ');
        if (token.IsEmpty || token.IndexOf(' ') >= 0)
        {
            return false;
        }

        var slashIndex = token.IndexOf('/');
        ReadOnlySpan<char> ipPart;
        int prefixLength;

        if (slashIndex < 0)
        {
            ipPart = token;
            prefixLength = MaxPrefixLength;
        }
        else
        {
            ipPart = token[..slashIndex];
            var prefixPart = token[(slashIndex + 1)..];
            if (prefixPart.IndexOf('/') >= 0 || !TryParsePrefixLength(prefixPart, out prefixLength))
            {
                return false;
            }
        }

        if (!TryParseCanonicalIpv4(ipPart, out var address))
        {
            return false;
        }

        var mask = prefixLength == MaxPrefixLength
            ? 0xFFFF_FFFFu
            : 0xFFFF_FFFFu << (32 - prefixLength);

        // Enforce canonical network address (no host bits set).
        if ((address & ~mask) != 0)
        {
            return false;
        }

        // Enforce strict RFC1918 bounds across the full subnet range.
        var broadcast = address | ~mask;
        if (!IsRfc1918(address) || !IsRfc1918(broadcast))
        {
            return false;
        }

        // Never allow the local listening IP inside the peer allowlist.
        if ((localIpv4 & mask) == address)
        {
            return false;
        }

        rule = new PeerIpv4Rule(address, mask);
        return true;
    }

    private static bool TryParsePrefixLength(ReadOnlySpan<char> text, out int prefixLength)
    {
        prefixLength = 0;
        if (text.Length != 2)
        {
            return false;
        }

        var d0 = text[0] - '0';
        var d1 = text[1] - '0';
        if ((uint)d0 > 9 || (uint)d1 > 9 || d0 == 0)
        {
            return false;
        }

        var value = (d0 * 10) + d1;
        if (value is < MinPrefixLength or > MaxPrefixLength)
        {
            return false;
        }

        prefixLength = value;
        return true;
    }

    private static bool TryParseCanonicalIpv4(ReadOnlySpan<char> text, out uint address)
    {
        address = 0;
        if (text.Length is < 7 or > 15)
        {
            return false;
        }

        uint result = 0;
        var pos = 0;

        for (var octetIndex = 0; octetIndex < 4; octetIndex++)
        {
            if (pos >= text.Length)
            {
                return false;
            }

            var dotOffset = text[pos..].IndexOf('.');
            ReadOnlySpan<char> octetSpan;
            if (octetIndex < 3)
            {
                if (dotOffset <= 0)
                {
                    return false;
                }

                octetSpan = text.Slice(pos, dotOffset);
                pos += dotOffset + 1;
            }
            else
            {
                if (dotOffset >= 0)
                {
                    return false;
                }

                octetSpan = text[pos..];
                pos = text.Length;
            }

            if (!TryParseCanonicalOctet(octetSpan, out var octet))
            {
                return false;
            }

            result = (result << 8) | octet;
        }

        address = result;
        return true;
    }

    private static bool TryParseCanonicalOctet(ReadOnlySpan<char> span, out byte value)
    {
        value = 0;
        if (span.Length is < 1 or > 3)
        {
            return false;
        }

        // Reject leading zeros (e.g. "00", "01", "010") to prevent octal ambiguity.
        if (span.Length > 1 && span[0] == '0')
        {
            return false;
        }

        var parsed = 0;
        for (var i = 0; i < span.Length; i++)
        {
            var digit = span[i] - '0';
            if ((uint)digit > 9)
            {
                return false;
            }

            parsed = (parsed * 10) + digit;
        }

        if (parsed > 255)
        {
            return false;
        }

        value = (byte)parsed;
        return true;
    }

    private static bool TryGetRfc1918Ipv4UInt32(IPAddress? address, out uint ipv4)
    {
        if (!TryGetIpv4UInt32(address, out ipv4))
        {
            return false;
        }

        return IsRfc1918(ipv4);
    }

    private static bool IsRfc1918(uint ipv4)
    {
        var b0 = (byte)(ipv4 >> 24);
        var b1 = (byte)(ipv4 >> 16);

        // 10.0.0.0/8
        if (b0 == 10)
        {
            return true;
        }

        // 172.16.0.0/12
        if (b0 == 172 && b1 is >= 16 and <= 31)
        {
            return true;
        }

        // 192.168.0.0/16
        return b0 == 192 && b1 == 168;
    }
}

internal readonly record struct PeerIpv4Rule(uint Network, uint Mask)
{
    public bool Matches(uint address) => (address & Mask) == Network;
}

internal sealed class PeerAllowlistMatcher
{
    private readonly PeerIpv4Rule[] _rules;

    public PeerAllowlistMatcher(PeerIpv4Rule[] rules)
    {
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
    }

    public bool Contains(IPAddress? remoteAddress)
    {
        if (!PeerAllowlist.TryGetIpv4UInt32(remoteAddress, out var remoteIpv4))
        {
            return false;
        }

        for (var i = 0; i < _rules.Length; i++)
        {
            if (_rules[i].Matches(remoteIpv4))
            {
                return true;
            }
        }

        return false;
    }
}
