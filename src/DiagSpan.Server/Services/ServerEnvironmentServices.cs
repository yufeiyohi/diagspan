using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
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

    public static string GetPublicCertificateFilePath()
        => Path.Combine(GetAppDataDirectory(), "server-identity.cer");

    public static string GetDefaultAuditDirectory()
        => Path.Combine(GetAppDataDirectory(), "AuditLogs");

    public static string GetAuditSettingsFilePath()
        => Path.Combine(GetAppDataDirectory(), "audit-settings.json");

    public static string ValidateLocalAbsoluteDirectoryPath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            throw new ArgumentException("Directory path is required.", nameof(rawPath));
        }

        var trimmed = rawPath.Trim();
        if (trimmed.Contains('\0', StringComparison.Ordinal) || trimmed.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            throw new ArgumentException("Directory path contains invalid characters.", nameof(rawPath));
        }

        if (trimmed.StartsWith("\\\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && uri.IsUnc))
        {
            throw new UnauthorizedAccessException("Network or UNC paths are not allowed.");
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            throw new ArgumentException("Directory path must be a local absolute path.", nameof(rawPath));
        }

        if (OperatingSystem.IsWindows())
        {
            if (trimmed.Length < 3
                || !char.IsAsciiLetter(trimmed[0])
                || trimmed[1] != ':'
                || (trimmed[2] != '\\' && trimmed[2] != '/'))
            {
                throw new ArgumentException("Directory path must specify a local drive letter.", nameof(rawPath));
            }
        }

        var fullPath = Path.GetFullPath(trimmed);
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
        {
            throw new ArgumentException("Directory path has no valid root.", nameof(rawPath));
        }

        var normalized = fullPath.Length > root.Length
            ? Path.TrimEndingDirectorySeparator(fullPath)
            : fullPath;

        if (OperatingSystem.IsWindows())
        {
            var drive = new DriveInfo(root);
            if (drive.DriveType == DriveType.Network)
            {
                throw new UnauthorizedAccessException("Network drives are not allowed.");
            }

            if (drive.DriveType is DriveType.Unknown or DriveType.NoRootDirectory || !drive.IsReady)
            {
                throw new ArgumentException("Target drive is unavailable.", nameof(rawPath));
            }
        }

        ValidateNoReparsePointOrFileSegment(normalized, root);
        return normalized;
    }

    /// <summary>
    /// Ensures the audit journal directory exists locally, rejects network paths and reparse points,
    /// and restricts Windows NTFS permissions to the current user account.
    /// </summary>
    public static string EnsureRestrictedAuditDirectory(string? rawDirectoryPath = null)
    {
        var candidate = string.IsNullOrWhiteSpace(rawDirectoryPath)
            ? GetDefaultAuditDirectory()
            : rawDirectoryPath;
        var normalized = ValidateLocalAbsoluteDirectoryPath(candidate);

        Directory.CreateDirectory(normalized);

        var createdInfo = new DirectoryInfo(normalized);
        if (createdInfo.LinkTarget is not null || (createdInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Audit directory cannot be a symbolic link or reparse point.");
        }

        if (OperatingSystem.IsWindows())
        {
            ApplyOwnerOnlyDirectoryAcl(normalized);
        }

        return normalized;
    }

    private static void ValidateNoReparsePointOrFileSegment(string fullPath, string root)
    {
        var relative = fullPath.Length > root.Length
            ? fullPath[root.Length..]
            : string.Empty;

        var current = root;
        if (string.IsNullOrEmpty(relative))
        {
            return;
        }

        var parts = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            current = Path.Combine(current, part);
            var fileInfo = new FileInfo(current);
            if (fileInfo.LinkTarget is not null)
            {
                throw new IOException("Symbolic links, junctions, or reparse points are not allowed.");
            }

            var attrs = fileInfo.Attributes;
            if (attrs != (FileAttributes)(-1) && (attrs & FileAttributes.ReparsePoint) != 0)
            {
                throw new IOException("Symbolic links, junctions, or reparse points are not allowed.");
            }

            if (File.Exists(current))
            {
                throw new ArgumentException("Target path passes through a regular file.");
            }
        }
    }

    private static void ApplyOwnerOnlyDirectoryAcl(string directoryPath)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var ownerSid = identity.User;
            if (ownerSid is null)
            {
                return;
            }

            var dirInfo = new DirectoryInfo(directoryPath);
            var security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (AuthorizationRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
            {
                if (rule is FileSystemAccessRule accessRule)
                {
                    security.RemoveAccessRuleSpecific(accessRule);
                }
            }

            var ownerRule = new FileSystemAccessRule(
                ownerSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow);
            security.AddAccessRule(ownerRule);
            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Volumes without NTFS ACL support still operate with validated local private path.
        }
    }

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
