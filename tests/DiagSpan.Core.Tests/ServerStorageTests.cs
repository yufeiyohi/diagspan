using System.Text.Json;
using DiagSpan.Core.Configuration;
using DiagSpan.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class ServerStorageTests
{
    private const string KeyA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string KeyB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    [Fact]
    public void ServerStorage_DefaultPaths_WhenNoMarkerExists_UsesDefaultDirectoryAndOpensDatabase()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");

        var resolved = ServerStorageManager.ResolvePaths(defaultDir);

        Assert.False(resolved.HasCustomMarker);
        Assert.False(resolved.IsCustomPreferencesDirectory);
        Assert.False(resolved.IsCustomDatabaseDirectory);
        Assert.True(ServerStorageManager.PathsEqual(defaultDir, resolved.PreferencesDirectory));
        Assert.True(ServerStorageManager.PathsEqual(defaultDir, resolved.DatabaseDirectory));
        Assert.Equal(Path.Combine(resolved.PreferencesDirectory, "preferences.json"), resolved.PreferencesFilePath);
        Assert.Equal(Path.Combine(resolved.DatabaseDirectory, "trusted-devices.db"), resolved.DatabaseFilePath);

        using var store = ServerStorageManager.OpenTrustedDeviceStore(resolved);
        store.UpsertApprovedDevice(KeyA, "DEFAULT-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);
        Assert.True(store.IsTrusted(KeyA));
    }

    [Fact]
    public void ServerStorage_MigrateBothToSeparateDirectories_WithWalMode_PreservesDataNotesOriginalsAndRestartReadsNewPaths()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var targetPrefsDir = Path.Combine(sandbox.Root, "custom-prefs");
        var targetDbDir = Path.Combine(sandbox.Root, "custom-db");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(targetPrefsDir);
        Directory.CreateDirectory(targetDbDir);

        var initialPaths = ServerStorageManager.ResolvePaths(defaultDir);
        var originalPrefs = new ServerPreferences
        {
            BindAddress = "10.0.0.5",
            Port = 9443,
            Language = AppLanguage.EnUs,
            Theme = AppTheme.Dark,
        };
        File.WriteAllText(initialPaths.PreferencesFilePath, PreferenceSerializer.SerializeServerPreferences(originalPrefs));

        var approvedAt = new DateTimeOffset(2026, 12, 20, 8, 30, 0, TimeSpan.Zero);
        using var instanceLock = ServerStorageInstanceLock.TryAcquire(defaultDir);
        Assert.NotNull(instanceLock);

        using (var store = ServerStorageManager.OpenTrustedDeviceStore(initialPaths))
        {
            // Switch source DB to WAL mode and write records + friendly notes so WAL frames exist during BackupDatabase.
            EnableWalMode(initialPaths.DatabaseFilePath);
            store.UpsertApprovedDevice(KeyA, "FINANCE-01", "10.0.0.11", "0.1.2", approvedAt);
            Assert.True(store.UpdateFriendlyName(KeyA, "Finance Lead Laptop"));
            store.UpsertApprovedDevice(KeyB, "OPS-02", "10.0.0.12", "0.1.2", approvedAt.AddMinutes(5));

            var result = ServerStorageManager.MigrateStorage(
                initialPaths,
                targetPrefsDir,
                targetDbDir,
                store,
                originalPrefs,
                instanceLock);

            Assert.True(result.Succeeded, result.Message);
            Assert.True(result.Changed);
            Assert.NotNull(result.Paths);
            Assert.True(result.Paths.HasCustomMarker);
            Assert.True(ServerStorageManager.PathsEqual(targetPrefsDir, result.Paths.PreferencesDirectory));
            Assert.True(ServerStorageManager.PathsEqual(targetDbDir, result.Paths.DatabaseDirectory));
        }

        // Originals must still exist intact.
        Assert.True(File.Exists(initialPaths.PreferencesFilePath));
        Assert.True(File.Exists(initialPaths.DatabaseFilePath));

        // Marker file must live in defaultDir and contain ONLY path properties.
        Assert.True(File.Exists(initialPaths.MarkerFilePath));
        using (var markerDoc = JsonDocument.Parse(File.ReadAllText(initialPaths.MarkerFilePath)))
        {
            var props = markerDoc.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
            Assert.Equal(new[] { "DatabaseDirectory", "PreferencesDirectory" }, props);
        }

        // Simulate restart: resolve from defaultDir and verify new paths + full data + friendly note.
        var restartedPaths = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.True(restartedPaths.HasCustomMarker);
        Assert.True(ServerStorageManager.PathsEqual(targetPrefsDir, restartedPaths.PreferencesDirectory));
        Assert.True(ServerStorageManager.PathsEqual(targetDbDir, restartedPaths.DatabaseDirectory));

        var loadedPrefs = PreferenceSerializer.DeserializeServerPreferences(File.ReadAllText(restartedPaths.PreferencesFilePath));
        Assert.Equal(originalPrefs, loadedPrefs);

        using (var restartedStore = ServerStorageManager.OpenTrustedDeviceStore(restartedPaths))
        {
            var devA = restartedStore.GetByKeyId(KeyA);
            var devB = restartedStore.GetByKeyId(KeyB);
            Assert.NotNull(devA);
            Assert.NotNull(devB);
            Assert.Equal("FINANCE-01", devA.ComputerName);
            Assert.Equal("Finance Lead Laptop", devA.FriendlyName);
            Assert.Equal("10.0.0.11", devA.LastIp);
            Assert.Equal(approvedAt, devA.FirstApprovedAtUtc);
            Assert.Equal("OPS-02", devB.ComputerName);
            Assert.Null(devB.FriendlyName);

            // Subsequent writes go to new DB without modifying original DB.
            Assert.True(restartedStore.UpdateFriendlyName(KeyB, "Ops Console"));
        }

        using (var oldStore = new SqliteTrustedDeviceStore(initialPaths.DatabaseFilePath, requireExisting: true))
        {
            Assert.Null(oldStore.GetByKeyId(KeyB)?.FriendlyName);
        }
    }

    [Fact]
    public void ServerStorage_MigrateBothToSameCustomDirectory_WhenPreferencesNotYetSaved_WritesCurrentPreferences()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var sharedTargetDir = Path.Combine(sandbox.Root, "shared-target");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(sharedTargetDir);

        var initialPaths = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.False(File.Exists(initialPaths.PreferencesFilePath));

        var inMemoryPrefs = new ServerPreferences
        {
            BindAddress = "127.0.0.1",
            Port = 18443,
            Language = AppLanguage.ZhCn,
            Theme = AppTheme.Light,
        };

        using var store = ServerStorageManager.OpenTrustedDeviceStore(initialPaths);
        store.UpsertApprovedDevice(KeyA, "SAME-DIR-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);

        var result = ServerStorageManager.MigrateStorage(
            initialPaths,
            sharedTargetDir,
            sharedTargetDir,
            store,
            inMemoryPrefs);

        Assert.True(result.Succeeded, result.Message);
        Assert.True(result.Changed);

        var restartedPaths = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.True(ServerStorageManager.PathsEqual(sharedTargetDir, restartedPaths.PreferencesDirectory));
        Assert.True(ServerStorageManager.PathsEqual(sharedTargetDir, restartedPaths.DatabaseDirectory));

        var loadedPrefs = PreferenceSerializer.DeserializeServerPreferences(File.ReadAllText(restartedPaths.PreferencesFilePath));
        Assert.Equal(inMemoryPrefs, loadedPrefs);

        using var newStore = ServerStorageManager.OpenTrustedDeviceStore(restartedPaths);
        Assert.Equal("SAME-DIR-PC", newStore.GetByKeyId(KeyA)?.ComputerName);
    }

    [Fact]
    public void ServerStorage_MigrateSingleTarget_LeavesUnchangedFileUntouched_AndNoOpWhenUnchanged()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var prefsOnlyDir = Path.Combine(sandbox.Root, "prefs-only");
        var dbOnlyDir = Path.Combine(sandbox.Root, "db-only");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(prefsOnlyDir);
        Directory.CreateDirectory(dbOnlyDir);

        var initialPaths = ServerStorageManager.ResolvePaths(defaultDir);
        var prefs = new ServerPreferences { BindAddress = "127.0.0.1", Port = 8444 };
        File.WriteAllText(initialPaths.PreferencesFilePath, PreferenceSerializer.SerializeServerPreferences(prefs));

        using var store = ServerStorageManager.OpenTrustedDeviceStore(initialPaths);
        store.UpsertApprovedDevice(KeyA, "SINGLE-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);

        // 1. No-op when neither directory changes.
        var noOp = ServerStorageManager.MigrateStorage(initialPaths, defaultDir, defaultDir, store, prefs);
        Assert.True(noOp.Succeeded);
        Assert.False(noOp.Changed);
        Assert.False(File.Exists(initialPaths.MarkerFilePath));

        // 2. Migrate ONLY preferences directory -> database stays in defaultDir and is not copied into prefsOnlyDir.
        var step1 = ServerStorageManager.MigrateStorage(initialPaths, prefsOnlyDir, defaultDir, store, prefs);
        Assert.True(step1.Succeeded, step1.Message);
        Assert.True(step1.Changed);
        Assert.True(File.Exists(Path.Combine(prefsOnlyDir, "preferences.json")));
        Assert.False(File.Exists(Path.Combine(prefsOnlyDir, "trusted-devices.db")));

        var afterStep1 = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.True(ServerStorageManager.PathsEqual(prefsOnlyDir, afterStep1.PreferencesDirectory));
        Assert.True(ServerStorageManager.PathsEqual(defaultDir, afterStep1.DatabaseDirectory));

        // 3. Migrate ONLY database directory -> existing preferences.json in prefsOnlyDir is NOT touched/rewritten.
        var prefsBeforeStep2 = File.ReadAllText(afterStep1.PreferencesFilePath);
        var prefsLastWriteBefore = File.GetLastWriteTimeUtc(afterStep1.PreferencesFilePath);

        var step2 = ServerStorageManager.MigrateStorage(afterStep1, prefsOnlyDir, dbOnlyDir, store, prefs);
        Assert.True(step2.Succeeded, step2.Message);
        Assert.True(step2.Changed);
        Assert.Equal(prefsBeforeStep2, File.ReadAllText(afterStep1.PreferencesFilePath));
        Assert.Equal(prefsLastWriteBefore, File.GetLastWriteTimeUtc(afterStep1.PreferencesFilePath));
        Assert.True(File.Exists(Path.Combine(dbOnlyDir, "trusted-devices.db")));
        Assert.False(File.Exists(Path.Combine(dbOnlyDir, "preferences.json")));

        var afterStep2 = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.True(ServerStorageManager.PathsEqual(prefsOnlyDir, afterStep2.PreferencesDirectory));
        Assert.True(ServerStorageManager.PathsEqual(dbOnlyDir, afterStep2.DatabaseDirectory));
    }

    [Fact]
    public void ServerStorage_RejectsInvalidNetworkReparseAndExistingTargetsOrSidecars_WithoutSwitchingOrOverwriting()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        Directory.CreateDirectory(defaultDir);

        var initialPaths = ServerStorageManager.ResolvePaths(defaultDir);
        var prefs = new ServerPreferences { BindAddress = "127.0.0.1", Port = 8443 };
        File.WriteAllText(initialPaths.PreferencesFilePath, PreferenceSerializer.SerializeServerPreferences(prefs));

        using var store = ServerStorageManager.OpenTrustedDeviceStore(initialPaths);
        store.UpsertApprovedDevice(KeyA, "GUARD-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);

        // 1. Relative path rejected
        var relResult = ServerStorageManager.MigrateStorage(initialPaths, "relative/prefs", defaultDir, store, prefs);
        Assert.False(relResult.Succeeded);
        Assert.Equal(ServerStorageErrorCode.InvalidPath, relResult.ErrorCode);

        // 2. UNC / network paths rejected
        var uncBackslash = ServerStorageManager.MigrateStorage(initialPaths, @"\\fileserver\share\diagspan", defaultDir, store, prefs);
        Assert.False(uncBackslash.Succeeded);
        Assert.Equal(ServerStorageErrorCode.NetworkPathNotAllowed, uncBackslash.ErrorCode);

        var uncSlash = ServerStorageManager.MigrateStorage(initialPaths, defaultDir, "//fileserver/share/diagspan", store, prefs);
        Assert.False(uncSlash.Succeeded);
        Assert.Equal(ServerStorageErrorCode.NetworkPathNotAllowed, uncSlash.ErrorCode);

        // 3. Target path that is an existing regular file rejected
        var regularFile = Path.Combine(sandbox.Root, "not-a-dir");
        File.WriteAllText(regularFile, "file");
        var fileTarget = ServerStorageManager.MigrateStorage(initialPaths, regularFile, defaultDir, store, prefs);
        Assert.False(fileTarget.Succeeded);
        Assert.Equal(ServerStorageErrorCode.InvalidPath, fileTarget.ErrorCode);

        // 4. Reparse point / symlink to external directory rejected (on Unix; on Windows if symlink creation is permitted)
        var realExternalDir = Path.Combine(sandbox.Root, "real-external");
        var symlinkDir = Path.Combine(sandbox.Root, "symlink-dir");
        Directory.CreateDirectory(realExternalDir);
        var symlinkCreated = TryCreateDirectorySymlink(symlinkDir, realExternalDir);
        if (symlinkCreated)
        {
            var reparseResult = ServerStorageManager.MigrateStorage(initialPaths, symlinkDir, defaultDir, store, prefs);
            Assert.False(reparseResult.Succeeded);
            Assert.Equal(ServerStorageErrorCode.ReparsePointNotAllowed, reparseResult.ErrorCode);
        }

        // 5. Existing preferences.json at target must NOT be overwritten
        var existingPrefsDir = Path.Combine(sandbox.Root, "existing-prefs");
        Directory.CreateDirectory(existingPrefsDir);
        var existingPrefsFile = Path.Combine(existingPrefsDir, "preferences.json");
        File.WriteAllText(existingPrefsFile, "KEEP-ME");

        var prefsConflict = ServerStorageManager.MigrateStorage(initialPaths, existingPrefsDir, defaultDir, store, prefs);
        Assert.False(prefsConflict.Succeeded);
        Assert.Equal(ServerStorageErrorCode.TargetAlreadyExists, prefsConflict.ErrorCode);
        Assert.Equal("KEEP-ME", File.ReadAllText(existingPrefsFile));

        // 6. Existing trusted-devices.db at target must NOT be overwritten
        var existingDbDir = Path.Combine(sandbox.Root, "existing-db");
        Directory.CreateDirectory(existingDbDir);
        var existingDbFile = Path.Combine(existingDbDir, "trusted-devices.db");
        File.WriteAllText(existingDbFile, "KEEP-DB");

        var dbConflict = ServerStorageManager.MigrateStorage(initialPaths, defaultDir, existingDbDir, store, prefs);
        Assert.False(dbConflict.Succeeded);
        Assert.Equal(ServerStorageErrorCode.TargetAlreadyExists, dbConflict.ErrorCode);
        Assert.Equal("KEEP-DB", File.ReadAllText(existingDbFile));

        // 7. Existing SQLite sidecars (-wal / -shm / -journal) must be rejected AND must not leave partial prefs copy or marker
        foreach (var suffix in new[] { "-wal", "-shm", "-journal" })
        {
            var validPrefsDir = Path.Combine(sandbox.Root, $"valid-prefs-{suffix}");
            var sidecarDbDir = Path.Combine(sandbox.Root, $"sidecar-db-{suffix}");
            Directory.CreateDirectory(validPrefsDir);
            Directory.CreateDirectory(sidecarDbDir);
            File.WriteAllText(Path.Combine(sidecarDbDir, $"trusted-devices.db{suffix}"), "sidecar");

            var sidecarResult = ServerStorageManager.MigrateStorage(initialPaths, validPrefsDir, sidecarDbDir, store, prefs);
            Assert.False(sidecarResult.Succeeded);
            Assert.Equal(ServerStorageErrorCode.TargetAlreadyExists, sidecarResult.ErrorCode);
            Assert.False(File.Exists(Path.Combine(validPrefsDir, "preferences.json")));
        }

        // Marker must never have been created by any failed attempt
        Assert.False(File.Exists(initialPaths.MarkerFilePath));
        var stillDefault = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.False(stillDefault.HasCustomMarker);
    }

    [Fact]
    public void ServerStorage_CorruptMarkerAndMissingEmptyOrCorruptCustomDb_FailExplicitlyWithoutCreatingEmptyDbOrFallback()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var customDbDir = Path.Combine(sandbox.Root, "custom-db");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(customDbDir);

        var markerPath = Path.Combine(defaultDir, ServerStoragePaths.MarkerFileName);

        // 1. Corrupt marker JSON must fail explicitly (no silent fallback to default)
        File.WriteAllText(markerPath, "{ broken json");
        var corruptMarkerEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.ResolvePaths(defaultDir));
        Assert.Equal(ServerStorageErrorCode.MarkerCorrupted, corruptMarkerEx.ErrorCode);

        // 2. Marker pointing to network path must fail explicitly
        File.WriteAllText(
            markerPath,
            JsonSerializer.Serialize(new
            {
                PreferencesDirectory = defaultDir,
                DatabaseDirectory = @"\\nas\share\diagspan",
            }));
        var networkMarkerEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.ResolvePaths(defaultDir));
        Assert.Equal(ServerStorageErrorCode.NetworkPathNotAllowed, networkMarkerEx.ErrorCode);

        // 3. Valid marker pointing to custom DB dir where trusted-devices.db is MISSING -> fail & NEVER create empty DB
        File.WriteAllText(
            markerPath,
            JsonSerializer.Serialize(new
            {
                PreferencesDirectory = defaultDir,
                DatabaseDirectory = customDbDir,
            }));

        var resolved = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.True(resolved.IsCustomDatabaseDirectory);

        var missingEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.OpenTrustedDeviceStore(resolved));
        Assert.Equal(ServerStorageErrorCode.CustomDatabaseMissing, missingEx.ErrorCode);
        Assert.False(File.Exists(resolved.DatabaseFilePath));

        // 4. 0-byte empty file at custom DB path -> fail explicitly as corrupted
        File.WriteAllBytes(resolved.DatabaseFilePath, Array.Empty<byte>());
        var emptyEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.OpenTrustedDeviceStore(resolved));
        Assert.Equal(ServerStorageErrorCode.CustomDatabaseCorrupted, emptyEx.ErrorCode);
        Assert.Equal(0, new FileInfo(resolved.DatabaseFilePath).Length);

        // 5. Corrupted non-SQLite garbage file at custom DB path -> fail explicitly as corrupted
        File.WriteAllText(resolved.DatabaseFilePath, "not a sqlite database at all");
        var garbageEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.OpenTrustedDeviceStore(resolved));
        Assert.Equal(ServerStorageErrorCode.CustomDatabaseCorrupted, garbageEx.ErrorCode);
    }

    [Fact]
    public void ServerStorage_InstanceLock_BlocksConcurrentInstanceAndConcurrentMigration_UntilReleased()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var targetDir = Path.Combine(sandbox.Root, "target-dir");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(targetDir);

        var initialPaths = ServerStorageManager.ResolvePaths(defaultDir);
        var prefs = new ServerPreferences();
        using var store = ServerStorageManager.OpenTrustedDeviceStore(initialPaths);

        using (var firstLock = ServerStorageInstanceLock.TryAcquire(defaultDir))
        {
            Assert.NotNull(firstLock);
            Assert.True(File.Exists(initialPaths.InstanceLockFilePath));

            // Second instance cannot acquire lock while first holds it.
            Assert.Null(ServerStorageInstanceLock.TryAcquire(defaultDir));

            // Migration without holding the active instance lock must fail with InstanceLockConflict.
            var blocked = ServerStorageManager.MigrateStorage(initialPaths, targetDir, targetDir, store, prefs);
            Assert.False(blocked.Succeeded);
            Assert.Equal(ServerStorageErrorCode.InstanceLockConflict, blocked.ErrorCode);
            Assert.False(File.Exists(initialPaths.MarkerFilePath));
        }

        // After release, lock file remains stable and a new instance can acquire and migrate.
        Assert.True(File.Exists(initialPaths.InstanceLockFilePath));
        using var secondLock = ServerStorageInstanceLock.TryAcquire(defaultDir);
        Assert.NotNull(secondLock);
        var ok = ServerStorageManager.MigrateStorage(initialPaths, targetDir, targetDir, store, prefs, secondLock);
        Assert.True(ok.Succeeded, ok.Message);
    }

    [Fact]
    public void ServerStorage_BrokenOrValidSymlinks_ForMarkerDbOrPreferences_RejectedWithoutFallback()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var customDir = Path.Combine(sandbox.Root, "custom-dir");
        var outsideDir = Path.Combine(sandbox.Root, "outside-dir");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(customDir);
        Directory.CreateDirectory(outsideDir);

        // Seed old trusted device in defaultDir to ensure broken marker NEVER falls back to old DB.
        var defaultPaths = ServerStorageManager.ResolvePaths(defaultDir);
        using (var oldStore = ServerStorageManager.OpenTrustedDeviceStore(defaultPaths))
        {
            oldStore.UpsertApprovedDevice(KeyA, "OLD-REVOKED-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);
        }

        var markerPath = Path.Combine(defaultDir, ServerStoragePaths.MarkerFileName);
        var missingTarget = Path.Combine(outsideDir, "does-not-exist.json");
        if (!TryCreateFileSymlink(markerPath, missingTarget))
        {
            return;
        }

        // 1. Broken symlink at storage-paths.json must throw MarkerCorrupted (NEVER fall back to defaultDir!).
        var brokenMarkerEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.ResolvePaths(defaultDir));
        Assert.Equal(ServerStorageErrorCode.MarkerCorrupted, brokenMarkerEx.ErrorCode);

        // 2. Valid symlink at storage-paths.json must also throw MarkerCorrupted.
        File.Delete(markerPath);
        var realMarker = Path.Combine(outsideDir, "real-marker.json");
        File.WriteAllText(realMarker, JsonSerializer.Serialize(new { PreferencesDirectory = customDir, DatabaseDirectory = customDir }));
        Assert.True(TryCreateFileSymlink(markerPath, realMarker));
        var validLinkMarkerEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.ResolvePaths(defaultDir));
        Assert.Equal(ServerStorageErrorCode.MarkerCorrupted, validLinkMarkerEx.ErrorCode);

        // Replace marker with a real file pointing to customDir for DB & prefs symlink checks.
        File.Delete(markerPath);
        File.WriteAllText(markerPath, JsonSerializer.Serialize(new { PreferencesDirectory = customDir, DatabaseDirectory = customDir }));
        var resolved = ServerStorageManager.ResolvePaths(defaultDir);

        // 3. Valid & broken symlink at custom trusted-devices.db must be rejected.
        var realExternalDb = Path.Combine(outsideDir, "external.db");
        using (var extStore = new SqliteTrustedDeviceStore(realExternalDb))
        {
            extStore.UpsertApprovedDevice(KeyB, "EXT-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);
        }

        Assert.True(TryCreateFileSymlink(resolved.DatabaseFilePath, realExternalDb));
        var dbValidLinkEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.OpenTrustedDeviceStore(resolved));
        Assert.Equal(ServerStorageErrorCode.ReparsePointNotAllowed, dbValidLinkEx.ErrorCode);

        File.Delete(resolved.DatabaseFilePath);
        Assert.True(TryCreateFileSymlink(resolved.DatabaseFilePath, Path.Combine(outsideDir, "missing.db")));
        var dbBrokenLinkEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.OpenTrustedDeviceStore(resolved));
        Assert.Equal(ServerStorageErrorCode.ReparsePointNotAllowed, dbBrokenLinkEx.ErrorCode);
        File.Delete(resolved.DatabaseFilePath);

        // 4. Valid & broken symlink at custom preferences.json must be rejected.
        var realExternalPrefs = Path.Combine(outsideDir, "external-prefs.json");
        File.WriteAllText(realExternalPrefs, PreferenceSerializer.SerializeServerPreferences(new ServerPreferences { Port = 9443 }));
        Assert.True(TryCreateFileSymlink(resolved.PreferencesFilePath, realExternalPrefs));
        var prefsValidLinkEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.LoadPreferences(resolved));
        Assert.Equal(ServerStorageErrorCode.ReparsePointNotAllowed, prefsValidLinkEx.ErrorCode);

        File.Delete(resolved.PreferencesFilePath);
        Assert.True(TryCreateFileSymlink(resolved.PreferencesFilePath, missingTarget));
        var prefsBrokenLinkEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.LoadPreferences(resolved));
        Assert.Equal(ServerStorageErrorCode.ReparsePointNotAllowed, prefsBrokenLinkEx.ErrorCode);
    }

    [Fact]
    public void ServerStorage_CustomDatabase_WithIncompleteColumnsSchema_RejectedByOpenTrustedDeviceStore()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var customDbDir = Path.Combine(sandbox.Root, "custom-db");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(customDbDir);

        var dbPath = Path.Combine(customDbDir, ServerStoragePaths.DatabaseFileName);
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = dbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false,
        };
        using (var conn = new SqliteConnection(builder.ToString()))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "CREATE TABLE TrustedDevices(ClientKeyId TEXT);";
            cmd.ExecuteNonQuery();
        }

        File.WriteAllText(
            Path.Combine(defaultDir, ServerStoragePaths.MarkerFileName),
            JsonSerializer.Serialize(new { PreferencesDirectory = defaultDir, DatabaseDirectory = customDbDir }));

        var resolved = ServerStorageManager.ResolvePaths(defaultDir);
        var ex = Assert.Throws<ServerStorageException>(() => ServerStorageManager.OpenTrustedDeviceStore(resolved));
        Assert.Equal(ServerStorageErrorCode.CustomDatabaseCorrupted, ex.ErrorCode);
    }

    [Fact]
    public void ServerStorage_CustomPreferences_MissingEmptyOrCorrupt_FailsExplicitly_WhileDefaultMissingRemainsCompatible()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var customPrefsDir = Path.Combine(sandbox.Root, "custom-prefs");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(customPrefsDir);

        // 1. Default directory with no preferences.json remains backwards-compatible.
        var defaultPaths = ServerStorageManager.ResolvePaths(defaultDir);
        var defaultLoaded = ServerStorageManager.LoadPreferences(defaultPaths);
        Assert.Equal(new ServerPreferences(), defaultLoaded);
        Assert.False(File.Exists(defaultPaths.PreferencesFilePath));

        // 2. Custom preferences directory with missing preferences.json must fail explicitly without creating a file.
        File.WriteAllText(
            Path.Combine(defaultDir, ServerStoragePaths.MarkerFileName),
            JsonSerializer.Serialize(new { PreferencesDirectory = customPrefsDir, DatabaseDirectory = defaultDir }));

        var customPaths = ServerStorageManager.ResolvePaths(defaultDir);
        Assert.True(customPaths.IsCustomPreferencesDirectory);

        var missingEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.LoadPreferences(customPaths));
        Assert.Equal(ServerStorageErrorCode.CustomPreferencesMissing, missingEx.ErrorCode);
        Assert.False(File.Exists(customPaths.PreferencesFilePath));

        // 3. Empty, null, or corrupted custom preferences.json must fail explicitly without overwriting.
        foreach (var badContent in new[] { "", "   ", "null", "{ broken" })
        {
            File.WriteAllText(customPaths.PreferencesFilePath, badContent);
            var corruptEx = Assert.Throws<ServerStorageException>(() => ServerStorageManager.LoadPreferences(customPaths));
            Assert.Equal(ServerStorageErrorCode.CustomPreferencesCorrupted, corruptEx.ErrorCode);
            Assert.Equal(badContent, File.ReadAllText(customPaths.PreferencesFilePath));
        }

        // 4. Valid custom preferences.json saves and loads cleanly.
        var expected = new ServerPreferences
        {
            BindAddress = "10.0.0.8",
            Port = 10443,
            Language = AppLanguage.EnUs,
            Theme = AppTheme.Dark,
        };
        ServerStorageManager.SavePreferences(customPaths, expected);
        Assert.Equal(expected, ServerStorageManager.LoadPreferences(customPaths));
    }

    [Fact]
    public void ServerStorage_DeletedMarkerAfterMigration_RefusesFallbackToOldTrustedDb_WhileUnmigratedDefaultStillWorks()
    {
        using var sandbox = new TempSandbox();
        var defaultDir = Path.Combine(sandbox.Root, "default-server");
        var customDir = Path.Combine(sandbox.Root, "custom-dir");
        var conflictingDir = Path.Combine(sandbox.Root, "conflict-dir");
        Directory.CreateDirectory(defaultDir);
        Directory.CreateDirectory(customDir);
        Directory.CreateDirectory(conflictingDir);

        // 1. Unmigrated default dir (no sentinel) works normally; a failed first migration must not leave a sentinel behind.
        var initialPaths = ServerStorageManager.ResolvePaths(defaultDir);
        var prefs = new ServerPreferences { BindAddress = "127.0.0.1", Port = 8443 };
        using (var store = ServerStorageManager.OpenTrustedDeviceStore(initialPaths))
        {
            store.UpsertApprovedDevice(KeyA, "REVOKED-LATER-PC", "127.0.0.1", "0.1.2", DateTimeOffset.UtcNow);

            File.WriteAllText(Path.Combine(conflictingDir, "trusted-devices.db"), "existing");
            var failedFirst = ServerStorageManager.MigrateStorage(initialPaths, conflictingDir, conflictingDir, store, prefs);
            Assert.False(failedFirst.Succeeded);
            Assert.False(File.Exists(initialPaths.MarkerSentinelFilePath));

            // 2. Successful migration creates persistent sentinel without paths or sensitive data.
            var migrated = ServerStorageManager.MigrateStorage(initialPaths, customDir, customDir, store, prefs);
            Assert.True(migrated.Succeeded, migrated.Message);
            Assert.True(File.Exists(initialPaths.MarkerSentinelFilePath));
            var sentinelContent = File.ReadAllText(initialPaths.MarkerSentinelFilePath);
            Assert.DoesNotContain(customDir, sentinelContent, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(defaultDir, sentinelContent, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(KeyA, sentinelContent, StringComparison.OrdinalIgnoreCase);
        }

        // 3. Revoke KeyA in the new custom DB, and verify a subsequent failed migration does NOT delete the pre-existing sentinel.
        var migratedPaths = ServerStorageManager.ResolvePaths(defaultDir);
        using (var newStore = ServerStorageManager.OpenTrustedDeviceStore(migratedPaths))
        {
            Assert.True(newStore.Delete(KeyA));
            Assert.False(newStore.IsTrusted(KeyA));

            var failedSecond = ServerStorageManager.MigrateStorage(migratedPaths, conflictingDir, conflictingDir, newStore, prefs);
            Assert.False(failedSecond.Succeeded);
            Assert.True(File.Exists(migratedPaths.MarkerSentinelFilePath));
        }

        // 4. Delete ONLY storage-paths.json -> restart MUST refuse to fall back to old DB where KeyA is still trusted!
        File.Delete(migratedPaths.MarkerFilePath);
        var ex = Assert.Throws<ServerStorageException>(() => ServerStorageManager.ResolvePaths(defaultDir));
        Assert.Equal(ServerStorageErrorCode.MarkerMissing, ex.ErrorCode);

        // Original old DB file must remain untouched (still exists, never deleted).
        Assert.True(File.Exists(initialPaths.DatabaseFilePath));
    }

    private static bool TryCreateFileSymlink(string linkPath, string targetPath)
    {
        try
        {
            File.CreateSymbolicLink(linkPath, targetPath);
            return true;
        }
        catch when (OperatingSystem.IsWindows())
        {
            return false;
        }
    }

    private static void EnableWalMode(string databasePath)
    {
        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
        };
        using var conn = new SqliteConnection(builder.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode=WAL;";
        _ = cmd.ExecuteScalar();
    }

    private static bool TryCreateDirectorySymlink(string linkPath, string targetPath)
    {
        try
        {
            Directory.CreateSymbolicLink(linkPath, targetPath);
            return true;
        }
        catch when (OperatingSystem.IsWindows())
        {
            return false;
        }
    }

    private sealed class TempSandbox : IDisposable
    {
        public TempSandbox()
        {
            Root = Path.Combine(Path.GetTempPath(), $"diagspan-server-storage-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Root);
        }

        public string Root { get; }

        public void Dispose()
        {
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }
            }
            catch
            {
            }
        }
    }
}
