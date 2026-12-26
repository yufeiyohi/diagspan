using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Sessions;
using DiagSpan.Mcp;

namespace DiagSpan.Server.Services;

internal enum McpListenMode
{
    LoopbackIPv4 = 0,
    LoopbackIPv6 = 1,
    LanRemoteHttps = 2,
    LanRemoteHttp = 3,
}

internal sealed record McpHttpsCertificateChoice(
    string Thumbprint,
    string Subject,
    DateTimeOffset NotAfterUtc,
    string DisplayLabel);

/// <summary>
/// Server-local helpers delegating RFC1918 and certificate policy checks to <see cref="McpNetworkPolicy"/>,
/// plus CurrentUser\My HTTPS certificate lookup with private-key usability verification and deterministic
/// disposal. Never modifies firewall rules, trust stores, certificates, or downgrades LAN HTTPS.
/// </summary>
internal static class McpNetworkAndCertServices
{
    public static bool IsRfc1918IPv4(IPAddress? address)
        => McpNetworkPolicy.IsRfc1918Ipv4(address);

    public static bool TryParseStrictRfc1918IPv4(string? rawInput, out IPAddress? address)
    {
        address = null;
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return false;
        }

        var trimmed = rawInput.Trim();
        if (!IPAddress.TryParse(trimmed, out var parsed)
            || parsed.AddressFamily != AddressFamily.InterNetwork
            || !string.Equals(parsed.ToString(), trimmed, StringComparison.Ordinal)
            || !McpNetworkPolicy.IsRfc1918Ipv4(parsed))
        {
            return false;
        }

        address = parsed;
        return true;
    }

    public static IReadOnlyList<IPAddress> GetAssignedRfc1918IPv4Addresses()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<IPAddress>();

        try
        {
            foreach (var ip in McpNetworkPolicy.GetLocalAssignedIpv4Addresses())
            {
                if (McpNetworkPolicy.IsRfc1918Ipv4(ip) && seen.Add(ip.ToString()))
                {
                    result.Add(ip);
                }
            }
        }
        catch
        {
        }

        result.Sort(static (left, right) => StringComparer.Ordinal.Compare(left.ToString(), right.ToString()));
        return result;
    }

    public static bool IsAssignedLocalRfc1918IPv4(IPAddress? address)
    {
        if (!McpNetworkPolicy.IsRfc1918Ipv4(address))
        {
            return false;
        }

        foreach (var assigned in GetAssignedRfc1918IPv4Addresses())
        {
            if (assigned.Equals(address))
            {
                return true;
            }
        }

        return false;
    }

    public static string BuildEndpointPreview(McpListenMode mode, IPAddress? listenAddress, int port)
    {
        if (!PortValidator.IsValidPort(port))
        {
            return string.Empty;
        }

        return mode switch
        {
            McpListenMode.LoopbackIPv4 => McpSessionGrant.BuildLocalEndpointUrl(port),
            McpListenMode.LoopbackIPv6 => string.Create(CultureInfo.InvariantCulture, $"http://[::1]:{port}{McpSessionGrant.EndpointPath}"),
            McpListenMode.LanRemoteHttp when listenAddress is not null && McpNetworkPolicy.IsRfc1918Ipv4(listenAddress)
                => string.Create(CultureInfo.InvariantCulture, $"http://{listenAddress}:{port}{McpSessionGrant.EndpointPath}"),
            McpListenMode.LanRemoteHttps when listenAddress is not null && McpNetworkPolicy.IsRfc1918Ipv4(listenAddress)
                => string.Create(CultureInfo.InvariantCulture, $"https://{listenAddress}:{port}{McpSessionGrant.EndpointPath}"),
            _ => string.Empty,
        };
    }

    /// <summary>
    /// Enumerates valid HTTPS server certificates from CurrentUser\My that satisfy
    /// <see cref="McpNetworkPolicy.ValidateServerCertificate"/> and have an accessible private key.
    /// Only invoked when cross-machine LAN mode is explicitly selected. Disposes all certificate
    /// handles immediately and skips broken entries safely.
    /// </summary>
    public static IReadOnlyList<McpHttpsCertificateChoice> FindMatchingHttpsCertificates(IPAddress? listenIp)
    {
        if (!McpNetworkPolicy.IsRfc1918Ipv4(listenIp))
        {
            return Array.Empty<McpHttpsCertificateChoice>();
        }

        var choices = new List<McpHttpsCertificateChoice>();
        var nowUtc = DateTimeOffset.UtcNow;

        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            var certs = store.Certificates;
            try
            {
                foreach (var cert in certs)
                {
                    try
                    {
                        if (!IsValidHttpsServerCertificateForIp(cert, listenIp!, nowUtc))
                        {
                            continue;
                        }

                        var thumbprint = cert.Thumbprint ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(thumbprint))
                        {
                            continue;
                        }

                        var subject = string.IsNullOrWhiteSpace(cert.FriendlyName)
                            ? (string.IsNullOrWhiteSpace(cert.Subject) ? thumbprint : cert.Subject)
                            : $"{cert.FriendlyName} ({cert.Subject})";
                        var shortThumb = thumbprint.Length > 12 ? thumbprint[..12] : thumbprint;
                        var expires = cert.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                        var display = $"{subject} · {shortThumb}… · exp {expires}";

                        choices.Add(new McpHttpsCertificateChoice(
                            Thumbprint: thumbprint,
                            Subject: cert.Subject ?? string.Empty,
                            NotAfterUtc: cert.NotAfter.ToUniversalTime(),
                            DisplayLabel: display));
                    }
                    catch
                    {
                        // Skip any individual malformed or inaccessible certificate safely.
                    }
                }
            }
            finally
            {
                foreach (var cert in certs)
                {
                    try
                    {
                        cert.Dispose();
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
            return Array.Empty<McpHttpsCertificateChoice>();
        }

        choices.Sort(static (left, right) => right.NotAfterUtc.CompareTo(left.NotAfterUtc));
        return choices;
    }

    /// <summary>
    /// Opens CurrentUser\My, locates the certificate matching <paramref name="thumbprint"/>, re-validates
    /// via <see cref="McpNetworkPolicy.ValidateServerCertificate"/> plus private-key usability, and
    /// transfers ownership of the returned <see cref="X509Certificate2"/> to the caller for disposal.
    /// </summary>
    public static bool TryAcquireValidHttpsCertificate(
        string? thumbprint,
        IPAddress? listenIp,
        out X509Certificate2? certificate)
    {
        certificate = null;
        if (string.IsNullOrWhiteSpace(thumbprint) || !McpNetworkPolicy.IsRfc1918Ipv4(listenIp))
        {
            return false;
        }

        var normalizedThumb = thumbprint.Trim();
        var nowUtc = DateTimeOffset.UtcNow;

        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            var certs = store.Certificates;
            X509Certificate2? matched = null;
            try
            {
                foreach (var cert in certs)
                {
                    var keep = false;
                    if (matched is null)
                    {
                        try
                        {
                            if (string.Equals(cert.Thumbprint, normalizedThumb, StringComparison.OrdinalIgnoreCase)
                                && IsValidHttpsServerCertificateForIp(cert, listenIp!, nowUtc))
                            {
                                matched = cert;
                                keep = true;
                            }
                        }
                        catch
                        {
                            // Skip individual inaccessible certificate safely.
                        }
                    }

                    if (!keep)
                    {
                        try
                        {
                            cert.Dispose();
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
                matched?.Dispose();
                throw;
            }

            if (matched is null)
            {
                return false;
            }

            certificate = matched;
            return true;
        }
        catch
        {
            certificate?.Dispose();
            certificate = null;
            return false;
        }
    }

    public static bool IsValidHttpsServerCertificateForIp(
        X509Certificate2? certificate,
        IPAddress listenIp,
        DateTimeOffset nowUtc)
    {
        if (certificate is null || listenIp is null)
        {
            return false;
        }

        try
        {
            McpNetworkPolicy.ValidateServerCertificate(certificate, listenIp, nowUtc);
        }
        catch
        {
            return false;
        }

        return CanAccessPrivateKey(certificate);
    }

    private static bool CanAccessPrivateKey(X509Certificate2 certificate)
    {
        try
        {
            using var rsa = certificate.GetRSAPrivateKey();
            if (rsa is not null)
            {
                return true;
            }
        }
        catch
        {
        }

        try
        {
            using var ecdsa = certificate.GetECDsaPrivateKey();
            if (ecdsa is not null)
            {
                return true;
            }
        }
        catch
        {
        }

        return false;
    }
}
