using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using DiagSpan.Central.Persistence;

namespace DiagSpan.Central.Groups;

public static partial class DeviceGroupValidator
{
    public const int MaxGroupNameLength = 128;
    public const int MaxCidrsPerGroup = 256;
    public const int MaxAdDnsPerGroup = 256;
    public const int MaxAdDnLength = 512;

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9-]{0,63}$|^[0-9]+(\\.[0-9]+)+$", RegexOptions.CultureInvariant)]
    private static partial Regex DnAttributeTypeRegex();

    public static bool TryValidateName(
        string? rawName,
        out string displayName,
        out string normalizedName,
        out string error)
    {
        displayName = string.Empty;
        normalizedName = string.Empty;

        if (string.IsNullOrWhiteSpace(rawName))
        {
            error = "Group name is required.";
            return false;
        }

        var trimmed = rawName.Trim();
        if (trimmed.Length > MaxGroupNameLength || trimmed.Any(char.IsControl))
        {
            error = $"Group name must be 1-{MaxGroupNameLength} printable characters.";
            return false;
        }

        displayName = trimmed;
        normalizedName = trimmed.ToLowerInvariant();
        error = string.Empty;
        return true;
    }

    public static bool TryValidateCidrs(
        IReadOnlyList<string>? rawCidrs,
        out IReadOnlyList<string> canonicalCidrs,
        out string error)
    {
        canonicalCidrs = [];
        if (rawCidrs is null || rawCidrs.Count == 0)
        {
            error = string.Empty;
            return true;
        }

        if (rawCidrs.Count > MaxCidrsPerGroup)
        {
            error = $"At most {MaxCidrsPerGroup} CIDRs are permitted per device group.";
            return false;
        }

        var result = new List<string>(rawCidrs.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var raw in rawCidrs)
        {
            if (!TryNormalizeCidr(raw, out var canonical))
            {
                error = "All CIDRs must be valid canonical IPv4 or IPv6 network prefixes (e.g., 10.10.0.0/16 or 2001:db8::/48).";
                return false;
            }

            if (!seen.Add(canonical))
            {
                error = "Duplicate CIDR entry in request.";
                return false;
            }

            result.Add(canonical);
        }

        canonicalCidrs = result;
        error = string.Empty;
        return true;
    }

    public static bool TryNormalizeCidr(string? rawCidr, out string canonicalCidr)
    {
        canonicalCidr = string.Empty;
        if (string.IsNullOrWhiteSpace(rawCidr))
        {
            return false;
        }

        var trimmed = rawCidr.Trim();
        if (trimmed.Length > 64 || !trimmed.Contains('/', StringComparison.Ordinal))
        {
            return false;
        }

        var slashIdx = trimmed.IndexOf('/');
        if (slashIdx <= 0 || slashIdx != trimmed.LastIndexOf('/'))
        {
            return false;
        }

        if (!IPAddress.TryParse(trimmed[..slashIdx], out var rawIp))
        {
            return false;
        }

        if (!System.Net.IPNetwork.TryParse(trimmed, out var network))
        {
            return false;
        }

        // Reject non-canonical CIDRs with non-zero host bits (e.g., 10.10.0.1/16).
        if (!network.BaseAddress.Equals(rawIp))
        {
            return false;
        }

        // Canonicalize IPv4-mapped IPv6 prefixes (::ffff:a.b.c.d/96..128) to IPv4 prefixes so
        // uniqueness and longest-prefix matching treat mapped and native IPv4 uniformly.
        if (network.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6
            && network.BaseAddress.IsIPv4MappedToIPv6
            && network.PrefixLength >= 96)
        {
            var ipv4 = network.BaseAddress.MapToIPv4();
            var ipv4Prefix = network.PrefixLength - 96;
            network = new System.Net.IPNetwork(ipv4, ipv4Prefix);
        }

        canonicalCidr = network.ToString();
        return true;
    }

    public static bool TryValidateAdGroupDns(
        IReadOnlyList<string>? rawDns,
        out IReadOnlyList<(string Display, string Normalized)> canonicalDns,
        out string error)
    {
        canonicalDns = [];
        if (rawDns is null || rawDns.Count == 0)
        {
            error = string.Empty;
            return true;
        }

        if (rawDns.Count > MaxAdDnsPerGroup)
        {
            error = $"At most {MaxAdDnsPerGroup} AD group DNs are permitted per device group.";
            return false;
        }

        var list = new List<(string Display, string Normalized)>(rawDns.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var raw in rawDns)
        {
            if (!TryValidateSingleDn(raw, out var display, out var normalized))
            {
                error = "All AD group DNs must be valid distinguished names (e.g., CN=Team,OU=Groups,DC=example,DC=com).";
                return false;
            }

            if (seen.Add(normalized))
            {
                list.Add((display, normalized));
            }
        }

        canonicalDns = list;
        error = string.Empty;
        return true;
    }

    public static bool TryValidateSingleDn(string? rawDn, out string display, out string normalized)
    {
        display = string.Empty;
        normalized = string.Empty;

        if (string.IsNullOrWhiteSpace(rawDn))
        {
            return false;
        }

        var trimmed = rawDn.Trim();
        if (trimmed.Length > MaxAdDnLength || trimmed.Any(char.IsControl))
        {
            return false;
        }

        var segments = SplitUnescapedCommas(trimmed);
        if (segments.Count == 0)
        {
            return false;
        }

        foreach (var segment in segments)
        {
            var rdn = segment.Trim();
            var eqIdx = rdn.IndexOf('=');
            if (eqIdx <= 0 || eqIdx == rdn.Length - 1)
            {
                return false;
            }

            var attrType = rdn[..eqIdx].Trim();
            var attrValue = rdn[(eqIdx + 1)..].Trim();
            if (attrValue.Length == 0 || !DnAttributeTypeRegex().IsMatch(attrType))
            {
                return false;
            }
        }

        display = trimmed;
        normalized = trimmed.ToLowerInvariant();
        return true;
    }

    private static List<string> SplitUnescapedCommas(string dn)
    {
        var parts = new List<string>();
        var start = 0;
        var escaped = false;

        for (var i = 0; i < dn.Length; i++)
        {
            var ch = dn[i];
            if (escaped)
            {
                escaped = false;
                continue;
            }

            if (ch == '\\')
            {
                escaped = true;
                continue;
            }

            if (ch == ',')
            {
                parts.Add(dn[start..i]);
                start = i + 1;
            }
        }

        if (escaped)
        {
            // Trailing unescaped backslash is invalid DN syntax.
            return [];
        }

        parts.Add(dn[start..]);
        return parts;
    }
}

public sealed class CidrRecommendationIndex
{
    private readonly List<(string GroupId, System.Net.IPNetwork Network)> _entries;

    private CidrRecommendationIndex(List<(string GroupId, System.Net.IPNetwork Network)> entries)
    {
        _entries = entries;
    }

    public static CidrRecommendationIndex Build(
        IEnumerable<DeviceGroupRecord> groups,
        IReadOnlySet<string>? allowedGroupIds = null)
    {
        var entries = new List<(string GroupId, System.Net.IPNetwork Network)>();
        foreach (var group in groups)
        {
            if (allowedGroupIds is not null && !allowedGroupIds.Contains(group.Id))
            {
                continue;
            }

            foreach (var cidr in group.Cidrs)
            {
                if (DeviceGroupValidator.TryNormalizeCidr(cidr, out var canonical)
                    && System.Net.IPNetwork.TryParse(canonical, out var network))
                {
                    entries.Add((group.Id, network));
                }
            }
        }

        return new CidrRecommendationIndex(entries);
    }

    public string? MatchLongestPrefix(string? rawIpAddress)
    {
        if (string.IsNullOrWhiteSpace(rawIpAddress) || _entries.Count == 0)
        {
            return null;
        }

        var cleaned = rawIpAddress.Trim();
        var zoneIdx = cleaned.IndexOf('%');
        if (zoneIdx > 0)
        {
            cleaned = cleaned[..zoneIdx];
        }

        if (!IPAddress.TryParse(cleaned, out var address))
        {
            return null;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        string? bestGroupId = null;
        var bestPrefixLength = -1;

        foreach (var (groupId, network) in _entries)
        {
            if (network.BaseAddress.AddressFamily != address.AddressFamily)
            {
                continue;
            }

            if (network.PrefixLength > bestPrefixLength && network.Contains(address))
            {
                bestPrefixLength = network.PrefixLength;
                bestGroupId = groupId;
            }
        }

        return bestGroupId;
    }
}
