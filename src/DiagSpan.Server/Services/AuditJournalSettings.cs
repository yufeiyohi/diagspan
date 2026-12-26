using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DiagSpan.Server.Services;

internal enum AuditConfigValidationError
{
    None = 0,
    InvalidDirectory = 1,
    NetworkPathNotAllowed = 2,
    ReparsePointNotAllowed = 3,
    InvalidRetentionDays = 4,
    InvalidMaxSizeMb = 5,
}

internal sealed record AuditJournalSettings
{
    public const int DefaultRetentionDays = 7;
    public const int MinRetentionDays = 1;
    public const int MaxRetentionDays = 365;

    public const int DefaultMaxSizeMb = 100;
    public const int MinMaxSizeMb = 1;
    public const int MaxMaxSizeMb = 1024;
    public const long DefaultMaxBytes = 104_857_600;

    public string? CustomDirectory { get; init; }
    public int RetentionDays { get; init; } = DefaultRetentionDays;
    public long MaxBytes { get; init; } = DefaultMaxBytes;

    [JsonIgnore]
    public int MaxSizeMb => (int)Math.Clamp(MaxBytes / (1024L * 1024L), MinMaxSizeMb, MaxMaxSizeMb);

    public string ResolveEffectiveDirectory()
        => string.IsNullOrWhiteSpace(CustomDirectory)
            ? ServerEnvironmentServices.GetDefaultAuditDirectory()
            : CustomDirectory.Trim();
}

internal static class AuditJournalSettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8,
    };

    public static AuditJournalSettings Load()
    {
        var path = ServerEnvironmentServices.GetAuditSettingsFilePath();
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists
                || info.LinkTarget is not null
                || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return new AuditJournalSettings();
            }

            var raw = File.ReadAllText(path);
            var parsed = JsonSerializer.Deserialize<AuditJournalSettings>(raw, JsonOptions);
            if (parsed is null)
            {
                return new AuditJournalSettings();
            }

            var retentionDays = parsed.RetentionDays is >= AuditJournalSettings.MinRetentionDays and <= AuditJournalSettings.MaxRetentionDays
                ? parsed.RetentionDays
                : AuditJournalSettings.DefaultRetentionDays;

            const long minBytes = AuditJournalSettings.MinMaxSizeMb * 1024L * 1024L;
            const long maxBytes = AuditJournalSettings.MaxMaxSizeMb * 1024L * 1024L;
            var resolvedMaxBytes = parsed.MaxBytes is >= minBytes and <= maxBytes
                ? parsed.MaxBytes
                : AuditJournalSettings.DefaultMaxBytes;

            string? validDir = null;
            if (!string.IsNullOrWhiteSpace(parsed.CustomDirectory))
            {
                try
                {
                    var normalized = ServerEnvironmentServices.ValidateLocalAbsoluteDirectoryPath(parsed.CustomDirectory);
                    var defaultDir = ServerEnvironmentServices.ValidateLocalAbsoluteDirectoryPath(
                        ServerEnvironmentServices.GetDefaultAuditDirectory());
                    if (!PathsEqual(normalized, defaultDir))
                    {
                        validDir = normalized;
                    }
                }
                catch
                {
                    validDir = null;
                }
            }

            return new AuditJournalSettings
            {
                CustomDirectory = validDir,
                RetentionDays = retentionDays,
                MaxBytes = resolvedMaxBytes,
            };
        }
        catch
        {
            return new AuditJournalSettings();
        }
    }

    public static void Save(AuditJournalSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var appDir = ServerEnvironmentServices.GetAppDataDirectory();
        Directory.CreateDirectory(appDir);

        var path = ServerEnvironmentServices.GetAuditSettingsFilePath();
        var info = new FileInfo(path);
        if (info.LinkTarget is not null
            || (info.Exists && (info.Attributes & FileAttributes.ReparsePoint) != 0))
        {
            throw new IOException("Audit settings path cannot be a symbolic link or reparse point.");
        }

        var json = JsonSerializer.Serialize(settings, JsonOptions);
        var tempPath = Path.Combine(appDir, $".audit-settings.tmp.{Guid.NewGuid():N}");
        try
        {
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, path, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
            }

            throw;
        }
    }

    public static bool TryValidateInput(
        string? rawDirectory,
        string? rawRetentionDays,
        string? rawMaxSizeMb,
        out AuditJournalSettings? settings,
        out AuditConfigValidationError error)
    {
        settings = null;

        if (!int.TryParse(rawRetentionDays?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var retentionDays)
            || retentionDays < AuditJournalSettings.MinRetentionDays
            || retentionDays > AuditJournalSettings.MaxRetentionDays)
        {
            error = AuditConfigValidationError.InvalidRetentionDays;
            return false;
        }

        if (!int.TryParse(rawMaxSizeMb?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var maxSizeMb)
            || maxSizeMb < AuditJournalSettings.MinMaxSizeMb
            || maxSizeMb > AuditJournalSettings.MaxMaxSizeMb)
        {
            error = AuditConfigValidationError.InvalidMaxSizeMb;
            return false;
        }

        string? customDir = null;
        var trimmedDir = rawDirectory?.Trim();
        if (!string.IsNullOrWhiteSpace(trimmedDir))
        {
            try
            {
                var normalized = ServerEnvironmentServices.ValidateLocalAbsoluteDirectoryPath(trimmedDir);
                var defaultDir = ServerEnvironmentServices.ValidateLocalAbsoluteDirectoryPath(
                    ServerEnvironmentServices.GetDefaultAuditDirectory());
                if (!PathsEqual(normalized, defaultDir))
                {
                    customDir = normalized;
                }
            }
            catch (UnauthorizedAccessException)
            {
                error = AuditConfigValidationError.NetworkPathNotAllowed;
                return false;
            }
            catch (IOException)
            {
                error = AuditConfigValidationError.ReparsePointNotAllowed;
                return false;
            }
            catch
            {
                error = AuditConfigValidationError.InvalidDirectory;
                return false;
            }
        }

        settings = new AuditJournalSettings
        {
            CustomDirectory = customDir,
            RetentionDays = retentionDays,
            MaxBytes = maxSizeMb * 1024L * 1024L,
        };
        error = AuditConfigValidationError.None;
        return true;
    }

    private static bool PathsEqual(string left, string right)
        => string.Equals(
            left,
            right,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
}
