using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DiagSpan.Core.Security;

public static class SpkiFingerprint
{
    public static string ComputeHex(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        return Convert.ToHexStringLower(SHA256.HashData(spki));
    }

    public static string FormatForDisplay(string spkiSha256Hex)
    {
        if (string.IsNullOrWhiteSpace(spkiSha256Hex))
        {
            return string.Empty;
        }

        var clean = spkiSha256Hex.Trim().ToUpperInvariant();
        if (clean.Length <= 2)
        {
            return clean;
        }

        var sb = new StringBuilder(clean.Length + (clean.Length / 2));
        for (var i = 0; i < clean.Length; i += 2)
        {
            if (i > 0)
            {
                sb.Append(':');
            }

            var len = Math.Min(2, clean.Length - i);
            sb.Append(clean, i, len);
        }

        return sb.ToString();
    }

    public static string ShortId(string spkiSha256Hex)
    {
        if (string.IsNullOrWhiteSpace(spkiSha256Hex))
        {
            return string.Empty;
        }

        var clean = spkiSha256Hex.Trim().ToUpperInvariant();
        return clean.Length <= 12 ? clean : clean[..12];
    }
}

public static class SelfSignedIdentityFactory
{
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";

    public static readonly TimeSpan DefaultValidity = TimeSpan.FromDays(365 * 5);

    public static X509Certificate2 CreateServerCertificate(
        RSA privateKey,
        string commonName = "DiagSpan Server",
        TimeProvider? timeProvider = null,
        TimeSpan? validity = null,
        DateTimeOffset? notBeforeOverride = null,
        DateTimeOffset? notAfterOverride = null)
    {
        return CreateSelfSigned(
            privateKey,
            commonName,
            ServerAuthOid,
            timeProvider,
            validity,
            notBeforeOverride,
            notAfterOverride,
            rehydratePkcs12: false);
    }

    public static X509Certificate2 CreateClientCertificate(
        RSA privateKey,
        string commonName = "DiagSpan Client",
        TimeProvider? timeProvider = null,
        TimeSpan? validity = null,
        DateTimeOffset? notBeforeOverride = null,
        DateTimeOffset? notAfterOverride = null)
    {
        return CreateSelfSigned(
            privateKey,
            commonName,
            ClientAuthOid,
            timeProvider,
            validity,
            notBeforeOverride,
            notAfterOverride,
            rehydratePkcs12: false);
    }

    public static X509Certificate2 CreateEphemeralServerCertificate(
        string commonName = "DiagSpan Server (Test)",
        TimeProvider? timeProvider = null,
        TimeSpan? validity = null,
        DateTimeOffset? notBeforeOverride = null,
        DateTimeOffset? notAfterOverride = null)
    {
        using var rsa = RSA.Create(2048);
        return CreateSelfSigned(
            rsa,
            commonName,
            ServerAuthOid,
            timeProvider,
            validity,
            notBeforeOverride,
            notAfterOverride,
            rehydratePkcs12: true);
    }

    public static X509Certificate2 CreateEphemeralClientCertificate(
        string commonName = "DiagSpan Client (Test)",
        TimeProvider? timeProvider = null,
        TimeSpan? validity = null,
        DateTimeOffset? notBeforeOverride = null,
        DateTimeOffset? notAfterOverride = null)
    {
        using var rsa = RSA.Create(2048);
        return CreateSelfSigned(
            rsa,
            commonName,
            ClientAuthOid,
            timeProvider,
            validity,
            notBeforeOverride,
            notAfterOverride,
            rehydratePkcs12: true);
    }

    private static X509Certificate2 CreateSelfSigned(
        RSA privateKey,
        string commonName,
        string ekuOid,
        TimeProvider? timeProvider,
        TimeSpan? validity,
        DateTimeOffset? notBeforeOverride,
        DateTimeOffset? notAfterOverride,
        bool rehydratePkcs12)
    {
        ArgumentNullException.ThrowIfNull(privateKey);

        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var notBefore = notBeforeOverride ?? now.AddMinutes(-5);
        var notAfter = notAfterOverride ?? now.Add(validity ?? DefaultValidity);

        var request = new CertificateRequest(
            $"CN={commonName}",
            privateKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: false,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: true));

        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(ekuOid) },
                critical: false));

        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        if (!rehydratePkcs12)
        {
            return request.CreateSelfSigned(notBefore, notAfter);
        }

        using var created = request.CreateSelfSigned(notBefore, notAfter);
        return X509CertificateLoader.LoadPkcs12(
            created.Export(X509ContentType.Pfx),
            password: null);
    }
}

public static class PeerCertificateValidator
{
    public const int MinRsaKeySizeBits = 2048;
    public const int MinEcdsaKeySizeBits = 256;

    public static bool ValidateCertificate(
        X509Certificate2? certificate,
        string requiredEkuOid,
        DateTimeOffset utcNow)
    {
        if (certificate is null)
        {
            return false;
        }

        // Enforce validity period
        var notBeforeUtc = certificate.NotBefore.ToUniversalTime();
        var notAfterUtc = certificate.NotAfter.ToUniversalTime();
        if (utcNow < notBeforeUtc || utcNow > notAfterUtc)
        {
            return false;
        }

        // Reject CA certificates as peer end-entity identities
        var basicConstraints = certificate.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .FirstOrDefault();
        if (basicConstraints is not null && basicConstraints.CertificateAuthority)
        {
            return false;
        }

        // Require DigitalSignature KeyUsage for TLS CertificateVerify
        var keyUsage = certificate.Extensions
            .OfType<X509KeyUsageExtension>()
            .FirstOrDefault();
        if (keyUsage is null || !keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
        {
            return false;
        }

        // Explicitly require the peer role EKU (ServerAuth or ClientAuth)
        var ekuExtensions = certificate.Extensions
            .OfType<X509EnhancedKeyUsageExtension>()
            .ToList();
        var hasRequiredEku = ekuExtensions.Any(ext =>
            ext.EnhancedKeyUsages.Cast<Oid>().Any(oid => string.Equals(oid.Value, requiredEkuOid, StringComparison.Ordinal)));
        if (!hasRequiredEku)
        {
            return false;
        }

        // Require sufficient public key strength
        using var rsa = certificate.GetRSAPublicKey();
        if (rsa is not null)
        {
            return rsa.KeySize >= MinRsaKeySizeBits;
        }

        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            return ecdsa.KeySize >= MinEcdsaKeySizeBits;
        }

        return false;
    }
}
