using System.Formats.Asn1;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Primitives;

[assembly: InternalsVisibleTo("DiagSpan.Core.Tests")]

namespace DiagSpan.Mcp;

public sealed class McpNetworkPolicy
{
    private const string SubjectAlternativeNameOid = "2.5.29.17";
    private const string EnhancedKeyUsageOid = "2.5.29.37";
    private const string ServerAuthEkuOid = "1.3.6.1.5.5.7.3.1";
    private const int PersistentTokenHexLength = 64;

    private readonly PeerAllowlistMatcher? _peerAllowlist;

    private McpNetworkPolicy(
        IPAddress listenAddress,
        bool isLoopback,
        bool useTls,
        IPAddress? allowedRemoteAddress,
        PeerAllowlistMatcher? peerAllowlist = null)
    {
        ListenAddress = listenAddress;
        IsLoopback = isLoopback;
        UseTls = useTls;
        AllowedRemoteAddress = allowedRemoteAddress;
        _peerAllowlist = peerAllowlist;
    }

    public IPAddress ListenAddress { get; }
    public bool IsLoopback { get; }
    public bool UseTls { get; }
    public IPAddress? AllowedRemoteAddress { get; }

    public static bool IsAllowedLoopbackAddress(IPAddress? address)
    {
        if (address is null || address.IsIPv4MappedToIPv6)
        {
            return false;
        }

        return (address.AddressFamily == AddressFamily.InterNetwork && address.Equals(IPAddress.Loopback))
            || (address.AddressFamily == AddressFamily.InterNetworkV6 && address.Equals(IPAddress.IPv6Loopback));
    }

    public static bool IsRfc1918Ipv4(IPAddress? address)
    {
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

        // 10.0.0.0/8
        if (bytes[0] == 10)
        {
            return true;
        }

        // 172.16.0.0/12
        if (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
        {
            return true;
        }

        // 192.168.0.0/16
        return bytes[0] == 192 && bytes[1] == 168;
    }

    public static bool IsValidPersistentToken(string? token)
    {
        if (token is null || token.Length != PersistentTokenHexLength)
        {
            return false;
        }

        for (var i = 0; i < token.Length; i++)
        {
            var c = token[i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
            {
                return false;
            }
        }

        return true;
    }

    public static IReadOnlyCollection<IPAddress> GetLocalAssignedIpv4Addresses()
    {
        try
        {
            var assigned = new List<IPAddress>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                IPInterfaceProperties ipProps;
                try
                {
                    ipProps = nic.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                foreach (var unicast in ipProps.UnicastAddresses)
                {
                    var addr = unicast.Address;
                    if (addr.AddressFamily == AddressFamily.InterNetwork && !addr.IsIPv4MappedToIPv6)
                    {
                        assigned.Add(addr);
                    }
                }
            }

            return assigned;
        }
        catch
        {
            return Array.Empty<IPAddress>();
        }
    }

    public static McpNetworkPolicy ValidateAndCreate(
        McpHostOptions options,
        TimeProvider? timeProvider = null,
        Func<IReadOnlyCollection<IPAddress>>? localAddressesProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        var listenAddress = options.ListenAddress
            ?? throw new ArgumentException("ListenAddress is required.", nameof(options));
        var utcNow = (timeProvider ?? TimeProvider.System).GetUtcNow();

        if (options.AllowLanHttp && (IsAllowedLoopbackAddress(listenAddress)
            || options.ServerCertificate is not null || options.PersistentTokenProvider is not null))
        {
            throw new ArgumentException("LAN HTTP requires a private listener and a temporary token, without a certificate.", nameof(options));
        }

        if (IsAllowedLoopbackAddress(listenAddress))
        {
            if (options.AllowedRemoteAddress is not null)
            {
                throw new ArgumentException(
                    "AllowedRemoteAddress cannot be configured when listening on a loopback address.",
                    nameof(options));
            }

            if (options.AllowedPeerIpv4 is not null)
            {
                throw new ArgumentException(
                    "AllowedPeerIpv4 cannot be configured when listening on a loopback address.",
                    nameof(options));
            }

            if (options.ServerCertificate is not null)
            {
                ValidateServerCertificate(options.ServerCertificate, listenAddress, utcNow);
            }

            return new McpNetworkPolicy(
                listenAddress,
                isLoopback: true,
                useTls: options.ServerCertificate is not null,
                allowedRemoteAddress: null);
        }

        // Cross-machine mode: strictly assigned local RFC1918 IPv4 + TLS unless explicitly opted into LAN HTTP + RFC1918 source allowlist.
        if (!IsRfc1918Ipv4(listenAddress))
        {
            throw new ArgumentException(
                "ListenAddress must be 127.0.0.1, ::1, or a locally assigned RFC1918 IPv4 address.",
                nameof(options));
        }

        IReadOnlyCollection<IPAddress>? localAddresses;
        try
        {
            localAddresses = (localAddressesProvider ?? GetLocalAssignedIpv4Addresses)();
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                "Unable to verify locally assigned network interfaces for non-loopback MCP listening.",
                ex);
        }

        var isLocallyAssigned = localAddresses is not null
            && localAddresses.Any(addr =>
                addr is not null
                && addr.AddressFamily == AddressFamily.InterNetwork
                && !addr.IsIPv4MappedToIPv6
                && addr.Equals(listenAddress));

        if (!isLocallyAssigned)
        {
            throw new ArgumentException(
                "Non-loopback ListenAddress must be an RFC1918 IPv4 address currently assigned to a local network interface.",
                nameof(options));
        }

        var hasAllowedRemote = options.AllowedRemoteAddress is not null;
        var hasAllowedPeerIpv4 = options.AllowedPeerIpv4 is not null;
        if (hasAllowedRemote && hasAllowedPeerIpv4)
        {
            throw new ArgumentException(
                "AllowedRemoteAddress and AllowedPeerIpv4 are mutually exclusive.",
                nameof(options));
        }

        if (!hasAllowedRemote && !hasAllowedPeerIpv4)
        {
            throw new ArgumentException(
                "Non-loopback MCP listening requires an explicit RFC1918 IPv4 AllowedRemoteAddress or a valid AllowedPeerIpv4 allowlist.",
                nameof(options));
        }

        IPAddress? allowedRemote = null;
        PeerAllowlistMatcher? peerAllowlist = null;

        if (hasAllowedRemote)
        {
            allowedRemote = options.AllowedRemoteAddress;
            if (allowedRemote is null || !IsRfc1918Ipv4(allowedRemote))
            {
                throw new ArgumentException(
                    "Non-loopback MCP listening requires an explicit RFC1918 IPv4 AllowedRemoteAddress.",
                    nameof(options));
            }

            if (allowedRemote.Equals(listenAddress))
            {
                throw new ArgumentException(
                    "AllowedRemoteAddress cannot be the same as ListenAddress.",
                    nameof(options));
            }
        }
        else if (!PeerAllowlist.TryParse(options.AllowedPeerIpv4, listenAddress, out peerAllowlist)
            || peerAllowlist is null)
        {
            throw new ArgumentException(
                "AllowedPeerIpv4 must be a valid comma-separated list of RFC1918 IPv4 addresses or /24-/32 subnets that does not include ListenAddress.",
                nameof(options));
        }

        if (!options.AllowLanHttp && options.ServerCertificate is null)
        {
            throw new ArgumentException(
                "Non-loopback MCP listening requires a valid HTTPS ServerCertificate.",
                nameof(options));
        }

        if (!options.AllowLanHttp)
        {
            ValidateServerCertificate(options.ServerCertificate!, listenAddress, utcNow);
        }

        return new McpNetworkPolicy(
            listenAddress,
            isLoopback: false,
            useTls: !options.AllowLanHttp,
            allowedRemoteAddress: allowedRemote,
            peerAllowlist: peerAllowlist);
    }

    public static void ValidateServerCertificate(
        X509Certificate2 certificate,
        IPAddress listenAddress,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(listenAddress);

        bool hasPrivateKey;
        DateTimeOffset notBeforeUtc;
        DateTimeOffset notAfterUtc;
        X509ExtensionCollection extensions;
        try
        {
            hasPrivateKey = certificate.HasPrivateKey;
            notBeforeUtc = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            notAfterUtc = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            extensions = certificate.Extensions;
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException("ServerCertificate could not be inspected.", nameof(certificate), ex);
        }

        if (!hasPrivateKey)
        {
            throw new ArgumentException("ServerCertificate must include a private key.", nameof(certificate));
        }

        if (notBeforeUtc >= notAfterUtc || utcNow < notBeforeUtc || utcNow > notAfterUtc)
        {
            throw new ArgumentException("ServerCertificate is outside its validity period.", nameof(certificate));
        }

        var hasEkuExtension = false;
        var hasServerAuthEku = false;
        var hasExactIpSan = false;

        foreach (var ext in extensions)
        {
            var oid = ext.Oid?.Value;
            if (string.Equals(oid, EnhancedKeyUsageOid, StringComparison.Ordinal))
            {
                hasEkuExtension = true;
                var eku = ext as X509EnhancedKeyUsageExtension
                    ?? new X509EnhancedKeyUsageExtension(ext, ext.Critical);
                foreach (var usageOid in eku.EnhancedKeyUsages)
                {
                    if (string.Equals(usageOid.Value, ServerAuthEkuOid, StringComparison.Ordinal))
                    {
                        hasServerAuthEku = true;
                        break;
                    }
                }
            }
            else if (string.Equals(oid, SubjectAlternativeNameOid, StringComparison.Ordinal))
            {
                try
                {
                    var san = ext as X509SubjectAlternativeNameExtension
                        ?? new X509SubjectAlternativeNameExtension(ext.RawData, ext.Critical);
                    foreach (var sanIp in san.EnumerateIPAddresses())
                    {
                        if (!sanIp.IsIPv4MappedToIPv6
                            && sanIp.AddressFamily == listenAddress.AddressFamily
                            && sanIp.Equals(listenAddress))
                        {
                            hasExactIpSan = true;
                            break;
                        }
                    }
                }
                catch (Exception ex) when (ex is CryptographicException or AsnContentException)
                {
                    throw new ArgumentException(
                        "ServerCertificate contains a malformed Subject Alternative Name extension.",
                        nameof(certificate),
                        ex);
                }
            }
        }

        if (hasEkuExtension && !hasServerAuthEku)
        {
            throw new ArgumentException(
                "ServerCertificate Enhanced Key Usage must include Server Authentication.",
                nameof(certificate));
        }

        if (!hasExactIpSan)
        {
            throw new ArgumentException(
                "ServerCertificate must contain an exact IP Subject Alternative Name matching ListenAddress.",
                nameof(certificate));
        }
    }

    public bool IsRemoteAddressAllowed(IPAddress? remoteAddress)
        => IsRemoteAddressAllowed(remoteAddress, StringValues.Empty);

    public bool IsRemoteAddressAllowed(IPAddress? remoteAddress, StringValues selfTestHeaders)
    {
        if (remoteAddress is null || remoteAddress.IsIPv4MappedToIPv6)
        {
            return false;
        }

        if (IsLoopback)
        {
            return remoteAddress.AddressFamily == ListenAddress.AddressFamily
                && remoteAddress.Equals(ListenAddress);
        }

        if (remoteAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        if (_peerAllowlist is not null)
        {
            if (_peerAllowlist.Contains(remoteAddress))
            {
                return true;
            }
        }
        else if (remoteAddress.Equals(AllowedRemoteAddress))
        {
            return true;
        }

        return remoteAddress.Equals(ListenAddress) && IsSelfTestRequest(remoteAddress, selfTestHeaders);
    }

    public bool RequiresSelfTestBodyRestriction(IPAddress? remoteAddress)
    {
        return !IsLoopback
            && remoteAddress is not null
            && !remoteAddress.IsIPv4MappedToIPv6
            && remoteAddress.AddressFamily == ListenAddress.AddressFamily
            && remoteAddress.Equals(ListenAddress);
    }

    public bool IsSelfTestRequest(IPAddress? remoteAddress, StringValues selfTestHeaders)
    {
        if (remoteAddress is null
            || remoteAddress.IsIPv4MappedToIPv6
            || remoteAddress.AddressFamily != ListenAddress.AddressFamily
            || !remoteAddress.Equals(ListenAddress))
        {
            return false;
        }

        return selfTestHeaders.Count == 1
            && string.Equals(selfTestHeaders[0], McpSelfTest.SelfTestHeaderValue, StringComparison.Ordinal);
    }

    public bool IsHostHeaderAllowed(string? hostHeader, int boundPort)
    {
        if (boundPort <= 0 || string.IsNullOrEmpty(hostHeader))
        {
            return false;
        }

        var expectedIpHost = FormatHostPort(ListenAddress, boundPort);
        if (string.Equals(hostHeader, expectedIpHost, StringComparison.Ordinal))
        {
            return true;
        }

        if (IsLoopback
            && string.Equals(hostHeader, $"localhost:{boundPort}", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var defaultPort = UseTls ? 443 : 80;
        if (boundPort == defaultPort)
        {
            var expectedPortlessHost = FormatHost(ListenAddress);
            if (string.Equals(hostHeader, expectedPortlessHost, StringComparison.Ordinal))
            {
                return true;
            }

            if (IsLoopback
                && string.Equals(hostHeader, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public string FormatEndpoint(int boundPort)
    {
        var scheme = UseTls ? Uri.UriSchemeHttps : Uri.UriSchemeHttp;
        return $"{scheme}://{FormatHostPort(ListenAddress, boundPort)}/mcp";
    }

    public static string FormatHostPort(IPAddress address, int port)
    {
        return $"{FormatHost(address)}:{port}";
    }

    private static string FormatHost(IPAddress address)
    {
        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{address}]"
            : address.ToString();
    }
}
