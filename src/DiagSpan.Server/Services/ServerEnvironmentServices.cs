using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using DiagSpan.Core.Configuration;
using Microsoft.Win32;

namespace DiagSpan.Server.Services;

public sealed record CertificateChoice(
    string Thumbprint,
    StoreLocation StoreLocation,
    string DisplayLabel)
{
    public override string ToString() => DisplayLabel;
}

public static class ServerEnvironmentServices
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    public static string GetPreferencesFilePath()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(baseDir, "DiagSpan", "Server", "preferences.json");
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
            // Non-sensitive preference persistence failure must never crash the app.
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
            // Loopback always remains available.
        }

        return list;
    }

    public static IReadOnlyList<CertificateChoice> DiscoverServerCertificates()
    {
        var results = new List<CertificateChoice>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var now = DateTime.Now;

        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using var store = new X509Store(StoreName.My, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

                foreach (var cert in store.Certificates)
                {
                    if (!IsUsableServerCertificate(cert, now))
                    {
                        continue;
                    }

                    var key = $"{location}:{cert.Thumbprint}";
                    if (!seen.Add(key))
                    {
                        continue;
                    }

                    var friendly = string.IsNullOrWhiteSpace(cert.FriendlyName)
                        ? cert.GetNameInfo(X509NameType.SimpleName, false)
                        : $"{cert.GetNameInfo(X509NameType.SimpleName, false)} ({cert.FriendlyName})";

                    var shortThumb = cert.Thumbprint.Length > 8 ? cert.Thumbprint[..8] : cert.Thumbprint;
                    var label = $"{friendly} [{location}, {shortThumb}, exp {cert.NotAfter:yyyy-MM-dd}]";
                    results.Add(new CertificateChoice(cert.Thumbprint, location, label));
                }
            }
            catch
            {
                // Inaccessible store (e.g. restricted policy) is skipped safely without elevation.
            }
        }

        return results;
    }

    public static X509Certificate2? LoadCertificate(CertificateChoice choice)
    {
        try
        {
            using var store = new X509Store(StoreName.My, choice.StoreLocation);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var matches = store.Certificates.Find(X509FindType.FindByThumbprint, choice.Thumbprint, validOnly: false);
            var now = DateTime.Now;

            foreach (var cert in matches)
            {
                if (IsUsableServerCertificate(cert, now))
                {
                    return cert;
                }
            }
        }
        catch
        {
            return null;
        }

        return null;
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

    private static bool IsUsableServerCertificate(X509Certificate2 cert, DateTime now)
    {
        if (!cert.HasPrivateKey || now < cert.NotBefore || now > cert.NotAfter)
        {
            return false;
        }

        var ekuExtensions = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToList();
        if (ekuExtensions.Count == 0)
        {
            return true;
        }

        return ekuExtensions.Any(ext =>
            ext.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == ServerAuthOid));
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
