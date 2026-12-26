using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace DiagSpan.Mcp;

internal static class McpEndpointValidator
{
    private const string RequiredPath = "/mcp";

    public static bool TryValidateAndCanonicalize(string? endpoint, out Uri? canonicalUri, out string canonicalUrl, bool allowLanHttp = false)
    {
        canonicalUri = null;
        canonicalUrl = string.Empty;

        if (string.IsNullOrEmpty(endpoint) || HasForbiddenChars(endpoint))
        {
            return false;
        }

        // Strict raw-string structure: <http|https>://<authority>/mcp with no userinfo or path trickery.
        var schemeSep = endpoint.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep <= 0)
        {
            return false;
        }

        var authorityStart = schemeSep + 3;
        var pathStart = endpoint.IndexOf('/', authorityStart);
        if (pathStart <= authorityStart
            || !endpoint.AsSpan(pathStart).SequenceEqual(RequiredPath)
            || endpoint.AsSpan(authorityStart, pathStart - authorityStart).Contains('@'))
        {
            return false;
        }

        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Query)
            || !string.IsNullOrEmpty(uri.Fragment)
            || !string.Equals(uri.AbsolutePath, RequiredPath, StringComparison.Ordinal)
            || uri.Port is < 1 or > 65535)
        {
            return false;
        }

        if (!TryValidateHost(uri, out var canonicalHost, out var isLoopbackIp, out var isLocalhost, out var isRfc1918Ip))
        {
            return false;
        }

        // Security policy:
        // - http: loopback only (127.x.y.z, [::1], localhost)
        // - https: loopback IP or explicit RFC1918 IPv4 literal only
        var allowed = uri.Scheme == Uri.UriSchemeHttp
            ? (isLoopbackIp || isLocalhost || (allowLanHttp && isRfc1918Ip))
            : (isLoopbackIp || isRfc1918Ip);

        if (!allowed)
        {
            return false;
        }

        // Reject non-canonical IP/port syntax (e.g. 127.1, 0177.0.0.1, 2130706433, [0::1], :080)
        // by comparing the raw authority against the canonical host and optional canonical port.
        var rawAuthority = endpoint.AsSpan(authorityStart, pathStart - authorityStart);
        var expectedWithPort = string.Create(CultureInfo.InvariantCulture, $"{canonicalHost}:{uri.Port}");
        var hasExplicitPort = rawAuthority.Equals(expectedWithPort, StringComparison.OrdinalIgnoreCase);

        if (!hasExplicitPort && !rawAuthority.Equals(canonicalHost, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        canonicalUrl = hasExplicitPort
            ? string.Create(CultureInfo.InvariantCulture, $"{uri.Scheme}://{canonicalHost}:{uri.Port}{RequiredPath}")
            : $"{uri.Scheme}://{canonicalHost}{RequiredPath}";
        canonicalUri = new Uri(canonicalUrl, UriKind.Absolute);
        return true;
    }

    private static bool HasForbiddenChars(string endpoint)
    {
        foreach (var ch in endpoint)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch is '?' or '#' or '\\')
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryValidateHost(
        Uri uri,
        out string canonicalHost,
        out bool isLoopbackIp,
        out bool isLocalhost,
        out bool isRfc1918Ip)
    {
        canonicalHost = string.Empty;
        isLoopbackIp = false;
        isLocalhost = false;
        isRfc1918Ip = false;

        if (uri.HostNameType == UriHostNameType.Dns)
        {
            if (string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                canonicalHost = "localhost";
                isLocalhost = true;
                return true;
            }

            return false;
        }

        if (uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6))
        {
            return false;
        }

        var ipText = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host.Trim('[', ']') : uri.Host;
        if (!IPAddress.TryParse(ipText, out var ip) || ip.IsIPv4MappedToIPv6)
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (!IPAddress.IsLoopback(ip))
            {
                return false;
            }

            canonicalHost = "[::1]";
            isLoopbackIp = true;
            return true;
        }

        Span<byte> octets = stackalloc byte[4];
        if (!ip.TryWriteBytes(octets, out var written) || written != 4)
        {
            return false;
        }

        isLoopbackIp = octets[0] == 127;
        isRfc1918Ip = octets[0] == 10
            || (octets[0] == 172 && octets[1] is >= 16 and <= 31)
            || (octets[0] == 192 && octets[1] == 168);

        if (!isLoopbackIp && !isRfc1918Ip)
        {
            return false;
        }

        canonicalHost = ip.ToString();
        return true;
    }
}
