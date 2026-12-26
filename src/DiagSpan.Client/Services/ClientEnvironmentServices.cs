using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Windows;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Security;
using Microsoft.Win32;

namespace DiagSpan.Client.Services;

public static class ClientEnvironmentServices
{
    private const string ClientCngKeyName = "DiagSpan.Client.Identity.v2";

    public static string GetAppDataDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(baseDir, "DiagSpan", "Client");
    }

    public static string GetPreferencesFilePath()
        => Path.Combine(GetAppDataDirectory(), "preferences.json");

    public static string GetServerPinStoreFilePath()
        => Path.Combine(GetAppDataDirectory(), "server-pins.json");

    public static string GetPublicCertificateFilePath()
        => Path.Combine(GetAppDataDirectory(), "client-identity.cer");

    public static string GetRequestJournalDirectory()
        => Path.Combine(GetAppDataDirectory(), "journal");

    /// <summary>
    /// Loads or automatically creates the client's independent persistent self-signed mTLS identity
    /// backed by a Windows CurrentUser non-exportable CNG key. Never writes raw private keys to disk
    /// and never modifies the Windows trust store.
    /// </summary>
    public static X509Certificate2 LoadOrCreateClientIdentityCertificate()
    {
        var certPath = GetPublicCertificateFilePath();
        Directory.CreateDirectory(GetAppDataDirectory());

        using var cngKey = OpenOrCreateNonExportableRsaCngKey(ClientCngKeyName);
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
                    && PeerCertificateValidator.ValidateCertificate(loadedPublic, SelfSignedIdentityFactory.ClientAuthOid, now)
                    && loadedPublic.NotAfter.ToUniversalTime() > now.AddDays(30))
                {
                    return loadedPublic.CopyWithPrivateKey(rsa);
                }
            }
            catch
            {
            }
        }

        using var created = SelfSignedIdentityFactory.CreateClientCertificate(rsa, "DiagSpan Client");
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

    public static ClientConnectionPreferences LoadPreferences()
    {
        try
        {
            var path = GetPreferencesFilePath();
            if (!File.Exists(path))
            {
                return new ClientConnectionPreferences();
            }

            return PreferenceSerializer.DeserializeClientPreferences(File.ReadAllText(path));
        }
        catch
        {
            return new ClientConnectionPreferences();
        }
    }

    public static void SavePreferences(ClientConnectionPreferences preferences)
    {
        try
        {
            var path = GetPreferencesFilePath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(path, PreferenceSerializer.SerializeClientPreferences(preferences));
        }
        catch
        {
        }
    }

    public static EndpointPreset? LoadOptionalPreset()
    {
        try
        {
            var presetPath = Path.Combine(AppContext.BaseDirectory, "preset.json");
            if (!File.Exists(presetPath))
            {
                return null;
            }

            var preset = JsonSerializer.Deserialize<EndpointPreset>(
                File.ReadAllText(presetPath),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

            if (preset is null || string.IsNullOrWhiteSpace(preset.Host) || !PortValidator.IsValidPort(preset.Port))
            {
                return null;
            }

            return new EndpointPreset(preset.Host.Trim(), preset.Port);
        }
        catch
        {
            return null;
        }
    }

    public static void ApplyLanguageAndTheme(System.Windows.Application app, AppLanguage language, AppTheme theme)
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
