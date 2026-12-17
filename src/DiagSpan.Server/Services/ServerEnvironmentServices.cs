using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Security;
using Microsoft.Win32;

namespace DiagSpan.Server.Services;

public static class ServerEnvironmentServices
{
    private const string ServerCngKeyName = "DiagSpan.Server.Identity.v2";

    public static string GetAppDataDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(baseDir, "DiagSpan", "Server");
    }

    public static string GetPreferencesFilePath()
        => Path.Combine(GetAppDataDirectory(), "preferences.json");

    public static string GetTrustedDevicesDatabasePath()
        => Path.Combine(GetAppDataDirectory(), "trusted-devices.db");

    public static string GetPublicCertificateFilePath()
        => Path.Combine(GetAppDataDirectory(), "server-identity.cer");

    /// <summary>
    /// Loads or automatically creates the server's independent persistent self-signed mTLS identity
    /// backed by a Windows CurrentUser non-exportable CNG key. Never writes raw private keys to disk
    /// and never modifies the Windows trust store.
    /// </summary>
    public static X509Certificate2 LoadOrCreateServerIdentityCertificate()
    {
        var certPath = GetPublicCertificateFilePath();
        Directory.CreateDirectory(GetAppDataDirectory());

        using var cngKey = OpenOrCreateNonExportableRsaCngKey(ServerCngKeyName);
        using var rsa = new RSACng(cngKey);
        var expectedSpki = rsa.ExportSubjectPublicKeyInfo();

        if (File.Exists(certPath))
        {
            try
            {
                using var loadedPublic = X509CertificateLoader.LoadCertificateFromFile(certPath);
                var now = DateTimeOffset.UtcNow;
                var loadedSpki = loadedPublic.PublicKey.ExportSubjectPublicKeyInfo();
                if (loadedSpki.AsSpan().SequenceEqual(expectedSpki)
                    && PeerCertificateValidator.ValidateCertificate(loadedPublic, SelfSignedIdentityFactory.ServerAuthOid, now)
                    && loadedPublic.NotAfter.ToUniversalTime() > now.AddDays(30))
                {
                    return loadedPublic.CopyWithPrivateKey(rsa);
                }
            }
            catch
            {
                // Public cert missing/corrupt/expiring -> re-issue public cert using the SAME persistent CNG key.
            }
        }

        using var created = SelfSignedIdentityFactory.CreateServerCertificate(rsa, "DiagSpan Server");
        var publicDer = created.Export(X509ContentType.Cert);
        var tempCertPath = $"{certPath}.tmp.{Guid.NewGuid():N}";
        File.WriteAllBytes(tempCertPath, publicDer);
        File.Move(tempCertPath, certPath, overwrite: true);

        using var reloadedPublic = X509CertificateLoader.LoadCertificate(publicDer);
        return reloadedPublic.CopyWithPrivateKey(rsa);
    }

    private static CngKey OpenOrCreateNonExportableRsaCngKey(string keyName)
    {
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        if (CngKey.Exists(keyName, provider, CngKeyOpenOptions.UserKey))
        {
            return CngKey.Open(keyName, provider, CngKeyOpenOptions.UserKey);
        }

        var creationParams = new CngKeyCreationParameters
        {
            Provider = provider,
            KeyCreationOptions = CngKeyCreationOptions.None,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing | CngKeyUsages.Decryption,
        };
        creationParams.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));

        return CngKey.Create(CngAlgorithm.Rsa, keyName, creationParams);
    }

    public static ServerPreferences LoadPreferences()
    {
        try
        {
            var path = GetPreferencesFilePath();
            if (!File.Exists(path))
            {
                return new ServerPreferences();
            }

            return PreferenceSerializer.DeserializeServerPreferences(File.ReadAllText(path));
        }
        catch
        {
            return new ServerPreferences();
        }
    }

    public static void SavePreferences(ServerPreferences preferences)
    {
        try
        {
            var path = GetPreferencesFilePath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(path, PreferenceSerializer.SerializeServerPreferences(preferences));
        }
        catch
        {
        }
    }

    public static IReadOnlyList<string> GetAvailableBindAddresses()
    {
        var list = new List<string> { IPAddress.Loopback.ToString() };

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily == AddressFamily.InterNetwork
                        && !IPAddress.IsLoopback(unicast.Address))
                    {
                        var text = unicast.Address.ToString();
                        if (!list.Contains(text, StringComparer.Ordinal))
                        {
                            list.Add(text);
                        }
                    }
                }
            }
        }
        catch
        {
        }

        return list;
    }

    public static void ApplyLanguageAndTheme(Application app, AppLanguage language, AppTheme theme)
    {
        var effectiveZh = language switch
        {
            AppLanguage.ZhCn => true,
            AppLanguage.EnUs => false,
            _ => CultureInfo.CurrentUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase),
        };

        var effectiveDark = theme switch
        {
            AppTheme.Dark => true,
            AppTheme.Light => false,
            _ => DetectWindowsDarkTheme(),
        };

        var stringsUri = new Uri(
            effectiveZh ? "Resources/Strings.zh-CN.xaml" : "Resources/Strings.en-US.xaml",
            UriKind.Relative);
        var themeUri = new Uri(
            effectiveDark ? "Resources/Theme.Dark.xaml" : "Resources/Theme.Light.xaml",
            UriKind.Relative);

        var merged = app.Resources.MergedDictionaries;
        merged.Clear();
        merged.Add(new ResourceDictionary { Source = themeUri });
        merged.Add(new ResourceDictionary { Source = stringsUri });
    }

    private static bool DetectWindowsDarkTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                writable: false);
            var val = key?.GetValue("AppsUseLightTheme");
            return val is int intVal && intVal == 0;
        }
        catch
        {
            return false;
        }
    }
}
