using System.Text.Json;
using System.Text.Json.Serialization;
using DiagSpan.Core.Configuration;

namespace DiagSpan.Core.Storage;

public enum ServerStorageErrorCode
{
    None = 0,
    InvalidPath = 1,
    NetworkPathNotAllowed = 2,
    ReparsePointNotAllowed = 3,
    DirectoryNotWritable = 4,
    TargetAlreadyExists = 5,
    InstanceLockConflict = 6,
    MarkerCorrupted = 7,
    MarkerMissing = 8,
    CustomDatabaseMissing = 9,
    CustomDatabaseCorrupted = 10,
    CustomPreferencesMissing = 11,
    CustomPreferencesCorrupted = 12,
    MigrationFailed = 13,
}

public sealed class ServerStorageException : Exception
{
    public ServerStorageException(ServerStorageErrorCode errorCode, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public ServerStorageErrorCode ErrorCode { get; }
}

public sealed record ServerStoragePaths(
    string DefaultAppDataDirectory,
    string PreferencesDirectory,
    string DatabaseDirectory,
    bool HasCustomMarker)
{
    public const string PreferencesFileName = "preferences.json";
    public const string DatabaseFileName = "trusted-devices.db";
    public const string MarkerFileName = "storage-paths.json";
    public const string MarkerSentinelFileName = "storage-paths.required";
    public const string InstanceLockFileName = "server-storage.lock";

    public string PreferencesFilePath => Path.Combine(PreferencesDirectory, PreferencesFileName);
    public string DatabaseFilePath => Path.Combine(DatabaseDirectory, DatabaseFileName);
    public string MarkerFilePath => Path.Combine(DefaultAppDataDirectory, MarkerFileName);
    public string MarkerSentinelFilePath => Path.Combine(DefaultAppDataDirectory, MarkerSentinelFileName);
    public string InstanceLockFilePath => Path.Combine(DefaultAppDataDirectory, InstanceLockFileName);

    public bool IsCustomPreferencesDirectory => !ServerStorageManager.PathsEqual(PreferencesDirectory, DefaultAppDataDirectory);
    public bool IsCustomDatabaseDirectory => !ServerStorageManager.PathsEqual(DatabaseDirectory, DefaultAppDataDirectory);
}

public sealed record ServerStorageMigrationResult(
    bool Succeeded,
    bool Changed,
    ServerStoragePaths? Paths,
    ServerStorageErrorCode ErrorCode,
    string Message);

public sealed class ServerStorageInstanceLock : IDisposable
{
    private FileStream? _stream;

    internal ServerStorageInstanceLock(string defaultAppDataDirectory, FileStream stream)
    {
        DefaultAppDataDirectory = defaultAppDataDirectory;
        _stream = stream;
    }

    public string DefaultAppDataDirectory { get; }

    public static ServerStorageInstanceLock? TryAcquire(string defaultAppDataDirectory)
    {
        var normalizedDefault = ServerStorageManager.ValidateLocalAbsoluteDirectory(defaultAppDataDirectory);
        Directory.CreateDirectory(normalizedDefault);

        var lockPath = Path.Combine(normalizedDefault, ServerStoragePaths.InstanceLockFileName);
        ServerStorageManager.RejectIfFileIsLinkOrReparse(
            lockPath,
            ServerStorageErrorCode.ReparsePointNotAllowed,
            "Server storage instance lock file cannot be a symbolic link or reparse point.");
        if (Directory.Exists(lockPath))
        {
            throw new IOException("Server storage instance lock path is a directory.");
        }

        try
        {
            var stream = new FileStream(
                lockPath,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None);
            return new ServerStorageInstanceLock(normalizedDefault, stream);
        }
        catch (IOException ex) when (IsSharingConflict(ex))
        {
            return null;
        }
    }

    public void Dispose()
    {
        _stream?.Dispose();
        _stream = null;
    }

    private static bool IsSharingConflict(IOException ex)
    {
        const int Win32SharingViolation = unchecked((int)0x80070020);
        const int Win32LockViolation = unchecked((int)0x80070021);

        if (OperatingSystem.IsWindows())
        {
            return ex.HResult is Win32SharingViolation or Win32LockViolation;
        }

        if (OperatingSystem.IsLinux())
        {
            return ex.HResult == 11; // EAGAIN / EWOULDBLOCK
        }

        if (OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
        {
            return ex.HResult == 35; // EAGAIN / EWOULDBLOCK
        }

        return ex.HResult is Win32SharingViolation or Win32LockViolation;
    }
}

public static class ServerStorageManager
{
    private static readonly string[] DatabaseSidecarSuffixes = ["-wal", "-shm", "-journal"];

    private static readonly JsonSerializerOptions MarkerJsonOptions = new()
    {
        WriteIndented = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8,
    };

    private sealed record StoragePathsMarker(
        string PreferencesDirectory,
        string DatabaseDirectory);

    public static bool PathsEqual(string left, string right)
        => string.Equals(
            NormalizeForComparison(left),
            NormalizeForComparison(right),
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    public static ServerStoragePaths ResolvePaths(string defaultAppDataDirectory)
    {
        var defaultDir = ValidateLocalAbsoluteDirectory(defaultAppDataDirectory);
        var markerPath = Path.Combine(defaultDir, ServerStoragePaths.MarkerFileName);
        var sentinelPath = Path.Combine(defaultDir, ServerStoragePaths.MarkerSentinelFileName);

        RejectIfFileIsLinkOrReparse(
            markerPath,
            ServerStorageErrorCode.MarkerCorrupted,
            "storage-paths.json cannot be a symbolic link or reparse point.");
        RejectIfFileIsLinkOrReparse(
            sentinelPath,
            ServerStorageErrorCode.MarkerCorrupted,
            "storage-paths.required cannot be a symbolic link or reparse point.");

        if (Directory.Exists(markerPath))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.MarkerCorrupted,
                "Storage paths marker path is a directory.");
        }

        string rawJson;
        try
        {
            rawJson = File.ReadAllText(markerPath);
        }
        catch (FileNotFoundException)
        {
            if (File.Exists(sentinelPath) || Directory.Exists(sentinelPath))
            {
                throw new ServerStorageException(
                    ServerStorageErrorCode.MarkerMissing,
                    "storage-paths.json is missing while storage-paths.required indicates custom storage was configured.");
            }

            return new ServerStoragePaths(defaultDir, defaultDir, defaultDir, HasCustomMarker: false);
        }
        catch (DirectoryNotFoundException) when (!File.Exists(defaultDir))
        {
            return new ServerStoragePaths(defaultDir, defaultDir, defaultDir, HasCustomMarker: false);
        }
        catch (Exception ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.MarkerCorrupted,
                "Unable to read storage-paths.json.",
                ex);
        }

        StoragePathsMarker? marker;
        try
        {
            marker = JsonSerializer.Deserialize<StoragePathsMarker>(rawJson, MarkerJsonOptions);
        }
        catch (JsonException ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.MarkerCorrupted,
                "storage-paths.json is corrupted.",
                ex);
        }

        if (marker is null
            || string.IsNullOrWhiteSpace(marker.PreferencesDirectory)
            || string.IsNullOrWhiteSpace(marker.DatabaseDirectory))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.MarkerCorrupted,
                "storage-paths.json is missing required directory paths.");
        }

        var prefsDir = ValidateLocalAbsoluteDirectory(marker.PreferencesDirectory);
        var dbDir = ValidateLocalAbsoluteDirectory(marker.DatabaseDirectory);

        return new ServerStoragePaths(defaultDir, prefsDir, dbDir, HasCustomMarker: true);
    }

    public static ServerPreferences LoadPreferences(ServerStoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);

        _ = ValidateLocalAbsoluteDirectory(paths.PreferencesDirectory);
        var prefsPath = paths.PreferencesFilePath;

        RejectIfFileIsLinkOrReparse(
            prefsPath,
            ServerStorageErrorCode.ReparsePointNotAllowed,
            "preferences.json cannot be a symbolic link or reparse point.");

        if (Directory.Exists(prefsPath))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomPreferencesCorrupted,
                "preferences.json path is a directory.");
        }

        string rawJson;
        try
        {
            rawJson = File.ReadAllText(prefsPath);
        }
        catch (FileNotFoundException ex)
        {
            if (!paths.IsCustomPreferencesDirectory)
            {
                return new ServerPreferences();
            }

            throw new ServerStorageException(
                ServerStorageErrorCode.CustomPreferencesMissing,
                "Configured preferences.json file was not found.",
                ex);
        }
        catch (DirectoryNotFoundException ex)
        {
            if (!paths.IsCustomPreferencesDirectory && !File.Exists(paths.PreferencesDirectory))
            {
                return new ServerPreferences();
            }

            throw new ServerStorageException(
                ServerStorageErrorCode.CustomPreferencesMissing,
                "Configured preferences directory was not found.",
                ex);
        }
        catch (Exception ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomPreferencesCorrupted,
                "Unable to read preferences.json.",
                ex);
        }

        if (!paths.IsCustomPreferencesDirectory)
        {
            try
            {
                return PreferenceSerializer.DeserializeServerPreferences(rawJson);
            }
            catch
            {
                return new ServerPreferences();
            }
        }

        if (string.IsNullOrWhiteSpace(rawJson))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomPreferencesCorrupted,
                "Configured preferences.json file is empty.");
        }

        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new ServerStorageException(
                    ServerStorageErrorCode.CustomPreferencesCorrupted,
                    "Configured preferences.json must contain a JSON object.");
            }

            return PreferenceSerializer.DeserializeServerPreferences(rawJson);
        }
        catch (ServerStorageException)
        {
            throw;
        }
        catch (JsonException ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomPreferencesCorrupted,
                "Configured preferences.json is corrupted.",
                ex);
        }
    }

    public static void SavePreferences(ServerStoragePaths paths, ServerPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(preferences);

        var prefsDir = ValidateLocalAbsoluteDirectory(paths.PreferencesDirectory);
        var prefsPath = paths.PreferencesFilePath;

        RejectIfFileIsLinkOrReparse(
            prefsPath,
            ServerStorageErrorCode.ReparsePointNotAllowed,
            "preferences.json cannot be a symbolic link or reparse point.");

        if (Directory.Exists(prefsPath))
        {
            throw new IOException("preferences.json path is a directory.");
        }

        Directory.CreateDirectory(prefsDir);
        var tempPath = Path.Combine(prefsDir, $".{ServerStoragePaths.PreferencesFileName}.tmp.{Guid.NewGuid():N}");
        try
        {
            WriteFileAtomicExclusive(tempPath, PreferenceSerializer.SerializeServerPreferences(preferences));
            File.Move(tempPath, prefsPath, overwrite: true);
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
    }

    public static SqliteTrustedDeviceStore OpenTrustedDeviceStore(ServerStoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);

        _ = ValidateLocalAbsoluteDirectory(paths.DatabaseDirectory);
        var dbPath = paths.DatabaseFilePath;

        RejectIfFileIsLinkOrReparse(
            dbPath,
            ServerStorageErrorCode.ReparsePointNotAllowed,
            "trusted-devices.db cannot be a symbolic link or reparse point.");
        foreach (var suffix in DatabaseSidecarSuffixes)
        {
            RejectIfFileIsLinkOrReparse(
                $"{dbPath}{suffix}",
                ServerStorageErrorCode.ReparsePointNotAllowed,
                $"trusted-devices.db{suffix} cannot be a symbolic link or reparse point.");
        }

        if (!paths.IsCustomDatabaseDirectory)
        {
            return new SqliteTrustedDeviceStore(dbPath, requireExisting: false);
        }

        if (Directory.Exists(dbPath))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomDatabaseCorrupted,
                "Configured trusted-devices.db path is a directory.");
        }

        if (!File.Exists(dbPath))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomDatabaseMissing,
                "Configured trusted-devices.db file is missing.");
        }

        try
        {
            return new SqliteTrustedDeviceStore(dbPath, requireExisting: true);
        }
        catch (FileNotFoundException ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomDatabaseMissing,
                "Configured trusted-devices.db file is missing.",
                ex);
        }
        catch (Exception ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.CustomDatabaseCorrupted,
                "Configured trusted-devices.db file is empty, unreadable, or corrupted.",
                ex);
        }
    }

    public static ServerStorageMigrationResult MigrateStorage(
        ServerStoragePaths currentPaths,
        string targetPreferencesDirectory,
        string targetDatabaseDirectory,
        SqliteTrustedDeviceStore currentDatabaseStore,
        ServerPreferences currentPreferences,
        ServerStorageInstanceLock? heldInstanceLock = null)
    {
        ArgumentNullException.ThrowIfNull(currentPaths);
        ArgumentNullException.ThrowIfNull(currentDatabaseStore);
        ArgumentNullException.ThrowIfNull(currentPreferences);

        ServerStorageInstanceLock? transientLock = null;
        var tempFiles = new List<string>();
        var promotedFiles = new List<string>();
        var createdDirectories = new List<string>();

        try
        {
            if (heldInstanceLock is not null)
            {
                if (!PathsEqual(heldInstanceLock.DefaultAppDataDirectory, currentPaths.DefaultAppDataDirectory))
                {
                    return Failure(ServerStorageErrorCode.InstanceLockConflict, "Held instance lock does not match the default server directory.");
                }
            }
            else
            {
                transientLock = ServerStorageInstanceLock.TryAcquire(currentPaths.DefaultAppDataDirectory);
                if (transientLock is null)
                {
                    return Failure(ServerStorageErrorCode.InstanceLockConflict, "Another DiagSpan Server instance is currently active.");
                }
            }

            var targetPrefsDir = ValidateLocalAbsoluteDirectory(targetPreferencesDirectory);
            var targetDbDir = ValidateLocalAbsoluteDirectory(targetDatabaseDirectory);

            var prefsChanged = !PathsEqual(targetPrefsDir, currentPaths.PreferencesDirectory);
            var dbChanged = !PathsEqual(targetDbDir, currentPaths.DatabaseDirectory);

            if (!prefsChanged && !dbChanged)
            {
                return new ServerStorageMigrationResult(
                    Succeeded: true,
                    Changed: false,
                    Paths: currentPaths,
                    ErrorCode: ServerStorageErrorCode.None,
                    Message: string.Empty);
            }

            var targetPrefsPath = Path.Combine(targetPrefsDir, ServerStoragePaths.PreferencesFileName);
            var targetDbPath = Path.Combine(targetDbDir, ServerStoragePaths.DatabaseFileName);

            // Validate ALL target conflicts before creating or writing to any target directory.
            if (prefsChanged)
            {
                EnsureNoExistingFileOrDirectory(targetPrefsPath, "Target preferences.json already exists.");
            }

            if (dbChanged)
            {
                EnsureNoExistingFileOrDirectory(targetDbPath, "Target trusted-devices.db already exists.");
                foreach (var suffix in DatabaseSidecarSuffixes)
                {
                    EnsureNoExistingFileOrDirectory(
                        $"{targetDbPath}{suffix}",
                        $"Target SQLite sidecar trusted-devices.db{suffix} already exists.");
                }
            }

            if (prefsChanged)
            {
                EnsureWritableDirectory(targetPrefsDir, createdDirectories);
            }

            if (dbChanged && (!prefsChanged || !PathsEqual(targetDbDir, targetPrefsDir)))
            {
                EnsureWritableDirectory(targetDbDir, createdDirectories);
            }

            string? tempPrefsPath = null;
            if (prefsChanged)
            {
                tempPrefsPath = Path.Combine(targetPrefsDir, $".{ServerStoragePaths.PreferencesFileName}.tmp.{Guid.NewGuid():N}");
                tempFiles.Add(tempPrefsPath);

                var prefsJson = ReadExistingOrSerializePreferences(currentPaths.PreferencesFilePath, currentPreferences);
                WriteFileAtomicExclusive(tempPrefsPath, prefsJson);

                // Verify written preferences deserialize cleanly.
                _ = PreferenceSerializer.DeserializeServerPreferences(File.ReadAllText(tempPrefsPath));
            }

            string? tempDbPath = null;
            if (dbChanged)
            {
                tempDbPath = Path.Combine(targetDbDir, $".{ServerStoragePaths.DatabaseFileName}.tmp.{Guid.NewGuid():N}");
                tempFiles.Add(tempDbPath);

                var expectedDevices = currentDatabaseStore.GetAll();
                currentDatabaseStore.BackupTo(tempDbPath);

                // Verify backup integrity, schema, and exact trusted device records (including friendly notes).
                VerifyDatabaseBackup(tempDbPath, expectedDevices);
            }

            // Promote verified temporary files into their final destinations without overwriting.
            if (prefsChanged && tempPrefsPath is not null)
            {
                File.Move(tempPrefsPath, targetPrefsPath, overwrite: false);
                tempFiles.Remove(tempPrefsPath);
                promotedFiles.Add(targetPrefsPath);
            }

            if (dbChanged && tempDbPath is not null)
            {
                foreach (var suffix in DatabaseSidecarSuffixes)
                {
                    EnsureNoExistingFileOrDirectory(
                        $"{targetDbPath}{suffix}",
                        $"Target SQLite sidecar trusted-devices.db{suffix} appeared during migration.");
                }

                File.Move(tempDbPath, targetDbPath, overwrite: false);
                tempFiles.Remove(tempDbPath);
                promotedFiles.Add(targetDbPath);
            }

            // Create persistent path-free sentinel BEFORE committing storage-paths.json so accidental deletion
            // of storage-paths.json later cannot silently fall back to an outdated default trusted-devices.db.
            // Only roll back the sentinel if THIS migration created it and pointer commit fails.
            var sentinelPath = currentPaths.MarkerSentinelFilePath;
            RejectIfFileIsLinkOrReparse(
                sentinelPath,
                ServerStorageErrorCode.MarkerCorrupted,
                "storage-paths.required cannot be a symbolic link or reparse point.");
            if (Directory.Exists(sentinelPath))
            {
                throw new ServerStorageException(
                    ServerStorageErrorCode.MarkerCorrupted,
                    "storage-paths.required path is a directory.");
            }

            if (!File.Exists(sentinelPath))
            {
                Directory.CreateDirectory(currentPaths.DefaultAppDataDirectory);
                WriteFileAtomicExclusive(sentinelPath, "1\n");
                promotedFiles.Add(sentinelPath);
            }

            // Only after every changed file is copied and verified, atomically update storage-paths.json in the default dir.
            var newMarker = new StoragePathsMarker(targetPrefsDir, targetDbDir);
            PersistMarkerAtomically(currentPaths.DefaultAppDataDirectory, currentPaths.MarkerFilePath, newMarker);

            var updatedPaths = new ServerStoragePaths(
                currentPaths.DefaultAppDataDirectory,
                targetPrefsDir,
                targetDbDir,
                HasCustomMarker: true);

            return new ServerStorageMigrationResult(
                Succeeded: true,
                Changed: true,
                Paths: updatedPaths,
                ErrorCode: ServerStorageErrorCode.None,
                Message: string.Empty);
        }
        catch (ServerStorageException ex)
        {
            RollbackFailedMigration(tempFiles, promotedFiles, createdDirectories);
            return Failure(ex.ErrorCode, ex.Message);
        }
        catch (Exception ex)
        {
            RollbackFailedMigration(tempFiles, promotedFiles, createdDirectories);
            return Failure(ServerStorageErrorCode.MigrationFailed, ex.Message);
        }
        finally
        {
            transientLock?.Dispose();
        }
    }

    internal static string ValidateLocalAbsoluteDirectory(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Directory path is required.");
        }

        var trimmed = rawPath.Trim();
        if (trimmed.Contains('\0', StringComparison.Ordinal) || trimmed.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Directory path contains invalid characters.");
        }

        if (trimmed.StartsWith("\\\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && uri.IsUnc))
        {
            throw new ServerStorageException(ServerStorageErrorCode.NetworkPathNotAllowed, "Network or UNC paths are not allowed.");
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Directory path must be a local absolute path.");
        }

        if (OperatingSystem.IsWindows())
        {
            if (trimmed.Length < 3
                || !char.IsAsciiLetter(trimmed[0])
                || trimmed[1] != ':'
                || (trimmed[2] != '\\' && trimmed[2] != '/'))
            {
                throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Directory path must specify a local drive letter.");
            }
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimmed);
        }
        catch (Exception ex)
        {
            throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Directory path is invalid.", ex);
        }

        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
        {
            throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Directory path has no valid root.");
        }

        var normalized = fullPath.Length > root.Length
            ? Path.TrimEndingDirectorySeparator(fullPath)
            : fullPath;

        if (OperatingSystem.IsWindows())
        {
            try
            {
                var drive = new DriveInfo(root);
                if (drive.DriveType == DriveType.Network)
                {
                    throw new ServerStorageException(ServerStorageErrorCode.NetworkPathNotAllowed, "Network drives are not allowed.");
                }

                if (drive.DriveType is DriveType.Unknown or DriveType.NoRootDirectory || !drive.IsReady)
                {
                    throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Target drive is unavailable.");
                }
            }
            catch (ServerStorageException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new ServerStorageException(ServerStorageErrorCode.InvalidPath, "Target drive is invalid.", ex);
            }
        }

        ValidateExistingPathSegmentsNoReparseOrFile(normalized, root);
        return normalized;
    }

    private static void ValidateExistingPathSegmentsNoReparseOrFile(string fullPath, string root)
    {
        var relative = fullPath.Length > root.Length
            ? fullPath[root.Length..]
            : string.Empty;

        var current = root;
        CheckSegmentIfExists(current, isRoot: true);

        if (string.IsNullOrEmpty(relative))
        {
            return;
        }

        var parts = relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            current = Path.Combine(current, part);
            CheckSegmentIfExists(current, isRoot: false);
        }
    }

    internal static void RejectIfFileIsLinkOrReparse(
        string filePath,
        ServerStorageErrorCode errorCode,
        string message)
    {
        var fileInfo = new FileInfo(filePath);
        if (fileInfo.LinkTarget is not null)
        {
            throw new ServerStorageException(errorCode, message);
        }

        var attrs = fileInfo.Attributes;
        if (attrs != (FileAttributes)(-1) && (attrs & FileAttributes.ReparsePoint) != 0)
        {
            throw new ServerStorageException(errorCode, message);
        }
    }

    private static void CheckSegmentIfExists(string segmentPath, bool isRoot)
    {
        if (!isRoot)
        {
            RejectIfFileIsLinkOrReparse(
                segmentPath,
                ServerStorageErrorCode.ReparsePointNotAllowed,
                "Symbolic links, junctions, or reparse points are not allowed.");
        }

        if (File.Exists(segmentPath))
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.InvalidPath,
                "Target path points to or passes through a regular file.");
        }

        if (!Directory.Exists(segmentPath))
        {
            return;
        }

        try
        {
            var info = new DirectoryInfo(segmentPath);
            if (!isRoot && ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null))
            {
                throw new ServerStorageException(
                    ServerStorageErrorCode.ReparsePointNotAllowed,
                    "Symbolic links, junctions, or reparse points are not allowed.");
            }
        }
        catch (ServerStorageException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.DirectoryNotWritable,
                "Unable to inspect target directory.",
                ex);
        }
    }

    private static void EnsureNoExistingFileOrDirectory(string path, string message)
    {
        var linkTarget = new FileInfo(path).LinkTarget;
        if (linkTarget is not null || File.Exists(path) || Directory.Exists(path))
        {
            throw new ServerStorageException(ServerStorageErrorCode.TargetAlreadyExists, message);
        }
    }

    private static void EnsureWritableDirectory(string directoryPath, List<string> createdDirectories)
    {
        var existedBefore = Directory.Exists(directoryPath);
        if (!existedBefore)
        {
            try
            {
                Directory.CreateDirectory(directoryPath);
                createdDirectories.Add(directoryPath);
            }
            catch (Exception ex)
            {
                throw new ServerStorageException(
                    ServerStorageErrorCode.DirectoryNotWritable,
                    "Unable to create target directory.",
                    ex);
            }
        }

        var root = Path.GetPathRoot(directoryPath)!;
        ValidateExistingPathSegmentsNoReparseOrFile(directoryPath, root);

        var probePath = Path.Combine(directoryPath, $".diagspan-probe.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var fs = new FileStream(probePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.WriteByte(0);
                fs.Flush(flushToDisk: true);
            }

            File.Delete(probePath);
        }
        catch (Exception ex)
        {
            TryDeleteFile(probePath);
            throw new ServerStorageException(
                ServerStorageErrorCode.DirectoryNotWritable,
                "Target directory is not writable.",
                ex);
        }
    }

    private static string ReadExistingOrSerializePreferences(string currentPrefsFilePath, ServerPreferences currentPreferences)
    {
        RejectIfFileIsLinkOrReparse(
            currentPrefsFilePath,
            ServerStorageErrorCode.ReparsePointNotAllowed,
            "Source preferences.json cannot be a symbolic link or reparse point.");

        if (File.Exists(currentPrefsFilePath))
        {
            var raw = File.ReadAllText(currentPrefsFilePath);
            var parsed = PreferenceSerializer.DeserializeServerPreferences(raw);
            return PreferenceSerializer.SerializeServerPreferences(parsed);
        }

        return PreferenceSerializer.SerializeServerPreferences(currentPreferences);
    }

    private static void VerifyDatabaseBackup(string backupPath, IReadOnlyList<TrustedDeviceRecord> expectedDevices)
    {
        using var verifiedStore = new SqliteTrustedDeviceStore(backupPath, requireExisting: true);
        var actualDevices = verifiedStore.GetAll();
        if (actualDevices.Count != expectedDevices.Count)
        {
            throw new ServerStorageException(
                ServerStorageErrorCode.MigrationFailed,
                "Database backup verification failed: record count mismatch.");
        }

        var expectedByKey = expectedDevices.ToDictionary(d => d.ClientKeyId, StringComparer.Ordinal);
        foreach (var actual in actualDevices)
        {
            if (!expectedByKey.TryGetValue(actual.ClientKeyId, out var expected) || actual != expected)
            {
                throw new ServerStorageException(
                    ServerStorageErrorCode.MigrationFailed,
                    "Database backup verification failed: record content mismatch.");
            }
        }
    }

    private static void PersistMarkerAtomically(string defaultDir, string markerPath, StoragePathsMarker marker)
    {
        Directory.CreateDirectory(defaultDir);
        var tempMarkerPath = Path.Combine(defaultDir, $".{ServerStoragePaths.MarkerFileName}.tmp.{Guid.NewGuid():N}");
        try
        {
            var json = JsonSerializer.Serialize(marker, MarkerJsonOptions);
            WriteFileAtomicExclusive(tempMarkerPath, json);
            File.Move(tempMarkerPath, markerPath, overwrite: true);
        }
        catch
        {
            TryDeleteFile(tempMarkerPath);
            throw;
        }
    }

    private static void WriteFileAtomicExclusive(string path, string content)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(content);
        using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        fs.Write(bytes);
        fs.Flush(flushToDisk: true);
    }

    private static void RollbackFailedMigration(
        List<string> tempFiles,
        List<string> promotedFiles,
        List<string> createdDirectories)
    {
        foreach (var temp in tempFiles)
        {
            TryDeleteFile(temp);
            foreach (var suffix in DatabaseSidecarSuffixes)
            {
                TryDeleteFile($"{temp}{suffix}");
            }
        }

        foreach (var promoted in promotedFiles)
        {
            TryDeleteFile(promoted);
        }

        for (var i = createdDirectories.Count - 1; i >= 0; i--)
        {
            try
            {
                if (Directory.Exists(createdDirectories[i]) && !Directory.EnumerateFileSystemEntries(createdDirectories[i]).Any())
                {
                    Directory.Delete(createdDirectories[i], recursive: false);
                }
            }
            catch
            {
            }
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }

    private static string NormalizeForComparison(string path)
    {
        var full = Path.GetFullPath(path.Trim());
        var root = Path.GetPathRoot(full);
        return !string.IsNullOrEmpty(root) && full.Length > root.Length
            ? Path.TrimEndingDirectorySeparator(full)
            : full;
    }

    private static ServerStorageMigrationResult Failure(ServerStorageErrorCode code, string message)
        => new(Succeeded: false, Changed: false, Paths: null, ErrorCode: code, Message: message);
}
