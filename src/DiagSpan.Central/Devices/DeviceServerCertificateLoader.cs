using System.Security.Cryptography.X509Certificates;
using DiagSpan.Central.Configuration;
using DiagSpan.Core.Security;

namespace DiagSpan.Central.Devices;

public static class DeviceServerCertificateLoader
{
    public static X509Certificate2 LoadAndValidate(DeviceServerOptions options, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (string.IsNullOrWhiteSpace(options.CertificatePath))
        {
            throw new InvalidOperationException(
                "Device server is enabled, but Central:DeviceServer:CertificatePath is not configured.");
        }

        var certPath = options.CertificatePath.Trim();
        if (!File.Exists(certPath))
        {
            throw new FileNotFoundException(
                "Configured device server certificate file was not found.",
                certPath);
        }

        X509Certificate2 cert;
        if (!string.IsNullOrWhiteSpace(options.CertificateKeyPath))
        {
            var keyPath = options.CertificateKeyPath.Trim();
            if (!File.Exists(keyPath))
            {
                throw new FileNotFoundException(
                    "Configured device server private key file was not found.",
                    keyPath);
            }

            using var pemCert = X509Certificate2.CreateFromPemFile(certPath, keyPath);
            cert = X509CertificateLoader.LoadPkcs12(pemCert.Export(X509ContentType.Pfx), password: null);
        }
        else if (certPath.EndsWith(".pem", StringComparison.OrdinalIgnoreCase)
            || certPath.EndsWith(".crt", StringComparison.OrdinalIgnoreCase))
        {
            using var pemCert = X509Certificate2.CreateFromPemFile(certPath);
            cert = X509CertificateLoader.LoadPkcs12(pemCert.Export(X509ContentType.Pfx), password: null);
        }
        else
        {
            var password = string.IsNullOrEmpty(options.CertificatePassword) ? null : options.CertificatePassword;
            cert = X509CertificateLoader.LoadPkcs12FromFile(certPath, password);
        }

        try
        {
            if (!cert.HasPrivateKey)
            {
                throw new InvalidOperationException("Device server certificate must include a private key.");
            }

            var nowUtc = (timeProvider ?? TimeProvider.System).GetUtcNow();
            if (!PeerCertificateValidator.ValidateCertificate(cert, SelfSignedIdentityFactory.ServerAuthOid, nowUtc))
            {
                throw new InvalidOperationException(
                    "Device server certificate failed validation (requires non-CA, valid dates, DigitalSignature, ServerAuth EKU, RSA>=2048 or ECDSA>=256).");
            }

            return cert;
        }
        catch
        {
            cert.Dispose();
            throw;
        }
    }
}
