using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DiagSpan.Core.Tests.TestSupport;

/// <summary>
/// Generates in-memory ephemeral test CA and leaf certificates for loopback TLS tests.
/// Never writes to disk or modifies OS certificate trust stores.
/// </summary>
public sealed class EphemeralTestPki : IDisposable
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    private EphemeralTestPki(
        X509Certificate2 rootCa,
        X509Certificate2 validLoopbackCert,
        X509Certificate2 wrongHostCert,
        X509Certificate2 expiredCert,
        X509Certificate2 untrustedSelfSignedCert)
    {
        RootCa = rootCa;
        ValidLoopbackCert = validLoopbackCert;
        WrongHostCert = wrongHostCert;
        ExpiredCert = expiredCert;
        UntrustedSelfSignedCert = untrustedSelfSignedCert;
    }

    public X509Certificate2 RootCa { get; }
    public X509Certificate2 ValidLoopbackCert { get; }
    public X509Certificate2 WrongHostCert { get; }
    public X509Certificate2 ExpiredCert { get; }
    public X509Certificate2 UntrustedSelfSignedCert { get; }

    public static EphemeralTestPki Create()
    {
        var now = DateTimeOffset.UtcNow;

        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest(
            "CN=DiagSpan Ephemeral Test CA",
            caKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: true,
                hasPathLengthConstraint: true,
                pathLengthConstraint: 0,
                critical: true));
        caReq.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                critical: true));

        using var caWithKey = caReq.CreateSelfSigned(now.AddDays(-7), now.AddDays(30));
        var rootCa = X509CertificateLoader.LoadCertificate(caWithKey.RawData);

        var validLoopbackCert = CreateLeafSignedByCa(
            caWithKey,
            "CN=localhost",
            dnsNames: ["localhost"],
            ipAddresses: [IPAddress.Loopback],
            notBefore: now.AddHours(-1),
            notAfter: now.AddDays(1));

        var wrongHostCert = CreateLeafSignedByCa(
            caWithKey,
            "CN=wrong-host.invalid",
            dnsNames: ["wrong-host.invalid"],
            ipAddresses: [],
            notBefore: now.AddHours(-1),
            notAfter: now.AddDays(1));

        var expiredCert = CreateLeafSignedByCa(
            caWithKey,
            "CN=localhost",
            dnsNames: ["localhost"],
            ipAddresses: [IPAddress.Loopback],
            notBefore: now.AddDays(-5),
            notAfter: now.AddDays(-1));

        var untrustedSelfSignedCert = CreateUntrustedSelfSigned(
            "CN=localhost",
            dnsNames: ["localhost"],
            ipAddresses: [IPAddress.Loopback],
            notBefore: now.AddHours(-1),
            notAfter: now.AddDays(1));

        return new EphemeralTestPki(
            rootCa,
            validLoopbackCert,
            wrongHostCert,
            expiredCert,
            untrustedSelfSignedCert);
    }

    public RemoteCertificateValidationCallback CreateStrictValidationCallback(string expectedTargetHost)
    {
        return (_, certificate, _, _) =>
        {
            if (certificate is null)
            {
                return false;
            }

            using var serverCert = X509CertificateLoader.LoadCertificate(
                certificate.Export(X509ContentType.Cert));

            if (!serverCert.MatchesHostname(expectedTargetHost, allowWildcards: false, allowCommonName: false))
            {
                return false;
            }

            var hasServerAuthEku = serverCert.Extensions
                .OfType<X509EnhancedKeyUsageExtension>()
                .Any(ext => ext.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ServerAuthOid));

            if (!hasServerAuthEku)
            {
                return false;
            }

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(RootCa);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = DateTime.UtcNow;

            return chain.Build(serverCert);
        };
    }

    public void Dispose()
    {
        RootCa.Dispose();
        ValidLoopbackCert.Dispose();
        WrongHostCert.Dispose();
        ExpiredCert.Dispose();
        UntrustedSelfSignedCert.Dispose();
    }

    private static X509Certificate2 CreateLeafSignedByCa(
        X509Certificate2 issuerWithPrivateKey,
        string subjectName,
        IReadOnlyList<string> dnsNames,
        IReadOnlyList<IPAddress> ipAddresses,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var leafKey = RSA.Create(2048);
        var req = BuildLeafRequest(subjectName, leafKey, dnsNames, ipAddresses);
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;

        using var signed = req.Create(issuerWithPrivateKey, notBefore, notAfter, serial);
        using var combined = signed.CopyWithPrivateKey(leafKey);
        return X509CertificateLoader.LoadPkcs12(combined.Export(X509ContentType.Pfx), password: null);
    }

    private static X509Certificate2 CreateUntrustedSelfSigned(
        string subjectName,
        IReadOnlyList<string> dnsNames,
        IReadOnlyList<IPAddress> ipAddresses,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var leafKey = RSA.Create(2048);
        var req = BuildLeafRequest(subjectName, leafKey, dnsNames, ipAddresses);
        using var selfSigned = req.CreateSelfSigned(notBefore, notAfter);
        return X509CertificateLoader.LoadPkcs12(selfSigned.Export(X509ContentType.Pfx), password: null);
    }

    private static CertificateRequest BuildLeafRequest(
        string subjectName,
        RSA leafKey,
        IReadOnlyList<string> dnsNames,
        IReadOnlyList<IPAddress> ipAddresses)
    {
        var req = new CertificateRequest(
            subjectName,
            leafKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: true));
        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(ServerAuthOid) },
                critical: false));

        var san = new SubjectAlternativeNameBuilder();
        foreach (var dns in dnsNames)
        {
            san.AddDnsName(dns);
        }

        foreach (var ip in ipAddresses)
        {
            san.AddIpAddress(ip);
        }

        req.CertificateExtensions.Add(san.Build());
        return req;
    }
}
