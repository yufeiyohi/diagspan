using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using DiagSpan.Core.Audit;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class RequestJournalTests : IDisposable
{
    private readonly List<string> _tempDirs = [];

    private string CreateTempDir()
    {
        var path = Path.Combine(Path.GetTempPath(), $"diagspan-audit-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        _tempDirs.Add(path);
        return path;
    }

    public void Dispose()
    {
        foreach (var dir in _tempDirs)
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    Directory.Delete(dir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup of synthetic test directories.
            }
        }
    }

    private static Assembly LoadCoreAssembly() => Assembly.Load("DiagSpan.Core");

    private static RequestTrace CreateValidTrace(
        string? requestId = null,
        DateTimeOffset? timestampUtc = null,
        string direction = "mcp_inbound",
        string? sessionId = "aud_0123456789abcdef",
        string? deviceId = "dev_a1b2c3d4e5f6",
        string? peerIpv4 = "127.0.0.1",
        string method = "get_overview",
        string[]? fields = null,
        Dictionary<string, string>? parameters = null,
        string result = "Success",
        string? errorCode = null,
        string initiator = "mcp_call",
        string authIdentity = "bearer_temp")
    {
        return new RequestTrace
        {
            RequestId = requestId ?? RequestJournal.NewId(),
            TimestampUtc = timestampUtc ?? DateTimeOffset.UtcNow,
            Direction = direction,
            SessionId = sessionId,
            DeviceId = deviceId,
            PeerIpv4 = peerIpv4,
            Method = method,
            Fields = fields ?? ["hostname", "uptimeSeconds"],
            Parameters = parameters,
            CacheHit = true,
            ReturnedFieldCount = 2,
            InspectedCount = 10,
            Truncated = false,
            Bytes = 256,
            DurationMs = 5,
            Result = result,
            ErrorCode = errorCode,
            Initiator = initiator,
            AuthIdentity = authIdentity,
        };
    }

    [Fact]
    public void ReflectionContract_RequestTrace_HasRequiredShapeAndInitProperties()
    {
        var assembly = LoadCoreAssembly();
        var traceType = assembly.GetType("DiagSpan.Core.Audit.RequestTrace");

        Assert.NotNull(traceType);
        Assert.True(traceType!.IsPublic);
        Assert.True(traceType.IsSealed);
        Assert.True(traceType.IsClass);
        Assert.NotNull(traceType.GetMethod("<Clone>$"));
        Assert.NotNull(traceType.GetConstructor(Type.EmptyTypes));

        var nullabilityContext = new NullabilityInfoContext();
        var expectedProperties = new Dictionary<string, (Type Type, bool Nullable)>
        {
            ["RequestId"] = (typeof(string), false),
            ["TimestampUtc"] = (typeof(DateTimeOffset), false),
            ["Direction"] = (typeof(string), false),
            ["SessionId"] = (typeof(string), true),
            ["DeviceId"] = (typeof(string), true),
            ["PeerIpv4"] = (typeof(string), true),
            ["Method"] = (typeof(string), false),
            ["Fields"] = (typeof(string[]), false),
            ["Parameters"] = (typeof(Dictionary<string, string>), true),
            ["CacheHit"] = (typeof(bool), false),
            ["ReturnedFieldCount"] = (typeof(int?), true),
            ["InspectedCount"] = (typeof(int?), true),
            ["Truncated"] = (typeof(bool), false),
            ["Bytes"] = (typeof(long?), true),
            ["DurationMs"] = (typeof(long?), true),
            ["Result"] = (typeof(string), false),
            ["ErrorCode"] = (typeof(string), true),
            ["Initiator"] = (typeof(string), false),
            ["AuthIdentity"] = (typeof(string), false),
        };

        var actualProperties = traceType.GetProperties(BindingFlags.Public | BindingFlags.Instance);
        Assert.Equal(expectedProperties.Count, actualProperties.Length);

        foreach (var (name, expected) in expectedProperties)
        {
            var prop = traceType.GetProperty(name, BindingFlags.Public | BindingFlags.Instance);
            Assert.NotNull(prop);
            Assert.Equal(expected.Type, prop!.PropertyType);
            Assert.NotNull(prop.GetMethod);
            Assert.True(prop.GetMethod!.IsPublic);
            Assert.NotNull(prop.SetMethod);
            Assert.True(prop.SetMethod!.IsPublic);
            Assert.Contains(typeof(IsExternalInit), prop.SetMethod.ReturnParameter.GetRequiredCustomModifiers());

            var nullability = nullabilityContext.Create(prop);
            var isNullable = nullability.ReadState == NullabilityState.Nullable;
            Assert.Equal(expected.Nullable, isNullable);
        }
    }

    [Fact]
    public void ReflectionContract_RequestJournal_HasRequiredPublicApi()
    {
        var assembly = LoadCoreAssembly();
        var journalType = assembly.GetType("DiagSpan.Core.Audit.RequestJournal");
        var traceType = assembly.GetType("DiagSpan.Core.Audit.RequestTrace");

        Assert.NotNull(journalType);
        Assert.NotNull(traceType);
        Assert.True(journalType!.IsPublic);
        Assert.True(journalType.IsSealed);
        Assert.True(typeof(IAsyncDisposable).IsAssignableFrom(journalType));

        var ctor = journalType.GetConstructor([typeof(string), typeof(int), typeof(long)]);
        Assert.NotNull(ctor);
        var ctorParams = ctor!.GetParameters();
        Assert.Equal("directory", ctorParams[0].Name);
        Assert.True(ctorParams[0].HasDefaultValue);
        Assert.Null(ctorParams[0].DefaultValue);
        Assert.Equal("retentionDays", ctorParams[1].Name);
        Assert.True(ctorParams[1].HasDefaultValue);
        Assert.Equal(7, ctorParams[1].DefaultValue);
        Assert.Equal("maxBytes", ctorParams[2].Name);
        Assert.True(ctorParams[2].HasDefaultValue);
        Assert.Equal(104857600L, ctorParams[2].DefaultValue);

        var recordMethod = journalType.GetMethod("Record", BindingFlags.Public | BindingFlags.Instance, [traceType!]);
        Assert.NotNull(recordMethod);
        Assert.Equal(typeof(void), recordMethod!.ReturnType);

        var snapshotMethod = journalType.GetMethod("Snapshot", BindingFlags.Public | BindingFlags.Instance, Type.EmptyTypes);
        Assert.NotNull(snapshotMethod);
        Assert.Equal(typeof(IReadOnlyList<>).MakeGenericType(traceType!), snapshotMethod!.ReturnType);

        var droppedProp = journalType.GetProperty("DroppedCount", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(droppedProp);
        Assert.Equal(typeof(long), droppedProp!.PropertyType);

        var newIdMethod = journalType.GetMethod("NewId", BindingFlags.Public | BindingFlags.Static, Type.EmptyTypes);
        Assert.NotNull(newIdMethod);
        Assert.Equal(typeof(string), newIdMethod!.ReturnType);

        var id1 = Assert.IsType<string>(newIdMethod.Invoke(null, null));
        var id2 = Assert.IsType<string>(newIdMethod.Invoke(null, null));
        Assert.Equal(32, id1.Length);
        Assert.True(Guid.TryParseExact(id1, "N", out _));
        Assert.NotEqual(id1, id2);
    }

    [Fact]
    public async Task Snapshot_ReturnsNewestFirst_AndDefensivelyCopiesCollections()
    {
        await using var journal = new RequestJournal();
        var fields = new[] { "hostname", "uptimeSeconds" };
        var parameters = new Dictionary<string, string> { ["logName"] = "System" };

        var id1 = RequestJournal.NewId();
        var id2 = RequestJournal.NewId();
        var id3 = RequestJournal.NewId();

        journal.Record(CreateValidTrace(requestId: id1, fields: fields, parameters: parameters));
        fields[0] = "token";
        parameters["logName"] = "Security";

        journal.Record(CreateValidTrace(requestId: id2));
        journal.Record(CreateValidTrace(requestId: id3));

        var snapshot = journal.Snapshot();
        Assert.Equal(3, snapshot.Count);
        Assert.Equal(id3, snapshot[0].RequestId);
        Assert.Equal(id2, snapshot[1].RequestId);
        Assert.Equal(id1, snapshot[2].RequestId);

        Assert.Equal(["hostname", "uptimeSeconds"], snapshot[2].Fields);
        Assert.NotNull(snapshot[2].Parameters);
        Assert.Equal("System", snapshot[2].Parameters!["logName"]);

        // Mutating snapshot output must not affect subsequent snapshots.
        snapshot[2].Fields[0] = "mutated";
        snapshot[2].Parameters!["logName"] = "mutated";

        var snapshot2 = journal.Snapshot();
        Assert.Equal(["hostname", "uptimeSeconds"], snapshot2[2].Fields);
        Assert.Equal("System", snapshot2[2].Parameters!["logName"]);
    }

    [Fact]
    public async Task MemoryBuffer_IsStrictlyBounded_AndKeepsMostRecentEntries()
    {
        await using var journal = new RequestJournal();
        const int total = 1500;
        var ids = new List<string>(total);

        for (var i = 0; i < total; i++)
        {
            var id = RequestJournal.NewId();
            ids.Add(id);
            journal.Record(CreateValidTrace(requestId: id, method: "get_overview"));
        }

        var snapshot = journal.Snapshot();
        Assert.True(snapshot.Count > 0 && snapshot.Count <= 1000, $"Expected bounded memory <= 1000, got {snapshot.Count}");
        Assert.Equal(ids[^1], snapshot[0].RequestId);
        Assert.Equal(ids[total - snapshot.Count], snapshot[^1].RequestId);
        Assert.Equal(0, journal.DroppedCount);
    }

    [Fact]
    public async Task Sanitization_RejectsRealSessionIdsNonAnonymousDeviceIdsSecretsArbitraryTextAndNewlines_AllowsMessageFieldName()
    {
        var dir = CreateTempDir();
        await using (var journal = new RequestJournal(dir))
        {
            journal.Record(new RequestTrace
            {
                RequestId = "not-a-guid\r\n{\"forged\":true}",
                TimestampUtc = default,
                Direction = "mcp_inbound\nFAKE",
                SessionId = "550e8400-e29b-41d4-a716-446655440000", // real GUID session id -> rejected
                DeviceId = "CORP-HOST-01", // real hostname -> rejected
                PeerIpv4 = "127.0.0.1\r\nX-Injected: 1",
                Method = "get_events",
                Fields =
                [
                    "hostname",
                    "message",
                    "events.message",
                    "providerName",
                    "token",
                    "cert",
                    "password",
                    "commandLine",
                    "commandline",
                    "processes.commandLine",
                    "arbitrary free text",
                    "hostname\nforged",
                ],
                Parameters = new Dictionary<string, string>
                {
                    ["logName"] = "System",
                    ["maxResults"] = "50",
                    ["eventIds"] = "1001,6008",
                    ["startTimeUtc"] = "2026-12-22T00:00:00Z",
                    ["fields"] = "hostname,message,commandLine,token",
                    ["token"] = "super-secret-bearer-token",
                    ["cert"] = "-----BEGIN CERTIFICATE-----MIIBIj",
                    ["password"] = "P@ssw0rd123",
                    ["message"] = "sensitive event body for CORP\\alice",
                    ["commandLine"] = "powershell.exe -EncodedCommand AAAA",
                    ["includeCommandLine"] = "true",
                    ["arbitraryParam"] = "hello world",
                    ["providerName"] = "evil\nnewline",
                },
                ReturnedFieldCount = -5,
                InspectedCount = -1,
                Bytes = -100,
                DurationMs = -2,
                Result = "Success",
                ErrorCode = "PEER_IP_NOT_ALLOWED\ninjected",
                Initiator = "mcp call with spaces\nline2",
                AuthIdentity = "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig",
            });

            // Also test raw 32-hex real session ID and Security log parameter rejection
            journal.Record(CreateValidTrace(
                sessionId: "550e8400e29b41d4a716446655440000",
                deviceId: "dev_valid123456",
                parameters: new Dictionary<string, string>
                {
                    ["logName"] = "Security",
                    ["maxResults"] = "999999",
                    ["endpointAlias"] = "dns_primary",
                }));

            // Also test valid anonymous audit session ID is preserved
            journal.Record(CreateValidTrace(
                sessionId: "aud_9f8e7d6c5b4a3210",
                deviceId: "dev_a1b2c3d4e5f6",
                peerIpv4: "192.168.10.25",
                fields: ["events.message", "events.providerName"],
                parameters: new Dictionary<string, string>
                {
                    ["logName"] = "Application",
                    ["levels"] = "Critical,Error",
                    ["providerNames"] = "Microsoft-Windows-DNS-Client,Tcpip",
                }));
        }

        var files = Directory.GetFiles(dir, "*.jsonl");
        Assert.Single(files);
        var lines = await File.ReadAllLinesAsync(files[0]);
        Assert.Equal(3, lines.Length);

        // Verify zero secret leakage or newline forging across the raw file
        var rawContent = await File.ReadAllTextAsync(files[0]);
        Assert.DoesNotContain("550e8400-e29b-41d4-a716-446655440000", rawContent);
        Assert.DoesNotContain("550e8400e29b41d4a716446655440000", rawContent);
        Assert.DoesNotContain("CORP-HOST-01", rawContent);
        Assert.DoesNotContain("super-secret-bearer-token", rawContent);
        Assert.DoesNotContain("BEGIN CERTIFICATE", rawContent);
        Assert.DoesNotContain("P@ssw0rd123", rawContent);
        Assert.DoesNotContain("sensitive event body", rawContent);
        Assert.DoesNotContain("EncodedCommand", rawContent);
        Assert.DoesNotContain("commandLine", rawContent, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", rawContent);
        Assert.DoesNotContain("arbitraryParam", rawContent);
        Assert.DoesNotContain("hello world", rawContent);
        Assert.DoesNotContain("forged", rawContent);
        Assert.DoesNotContain("\"Security\"", rawContent);

        // Parse each line strictly as valid JSON
        var first = JsonSerializer.Deserialize<RequestTrace>(lines[0], new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.Equal(32, first.RequestId.Length);
        Assert.True(Guid.TryParseExact(first.RequestId, "N", out _));
        Assert.NotEqual(default, first.TimestampUtc);
        Assert.Equal("unknown", first.Direction);
        Assert.Null(first.SessionId);
        Assert.Null(first.DeviceId);
        Assert.Null(first.PeerIpv4);
        Assert.Contains("hostname", first.Fields);
        Assert.Contains("message", first.Fields);
        Assert.Contains("events.message", first.Fields);
        Assert.Contains("providerName", first.Fields);
        Assert.DoesNotContain("token", first.Fields);
        Assert.DoesNotContain("cert", first.Fields);
        Assert.DoesNotContain("password", first.Fields);
        Assert.DoesNotContain("commandLine", first.Fields);
        Assert.DoesNotContain("commandline", first.Fields);
        Assert.NotNull(first.Parameters);
        Assert.Equal("System", first.Parameters!["logName"]);
        Assert.Equal("50", first.Parameters["maxResults"]);
        Assert.Equal("1001,6008", first.Parameters["eventIds"]);
        Assert.Equal("hostname,message", first.Parameters["fields"]);
        Assert.DoesNotContain("token", first.Parameters.Keys);
        Assert.DoesNotContain("cert", first.Parameters.Keys);
        Assert.DoesNotContain("password", first.Parameters.Keys);
        Assert.DoesNotContain("message", first.Parameters.Keys);
        Assert.DoesNotContain("commandLine", first.Parameters.Keys);
        Assert.DoesNotContain("includeCommandLine", first.Parameters.Keys);
        Assert.DoesNotContain("providerName", first.Parameters.Keys);
        Assert.Null(first.ReturnedFieldCount);
        Assert.Null(first.InspectedCount);
        Assert.Null(first.Bytes);
        Assert.Null(first.DurationMs);
        Assert.Null(first.ErrorCode);
        Assert.Equal("unknown", first.Initiator);
        Assert.Equal("redacted", first.AuthIdentity);

        var second = JsonSerializer.Deserialize<RequestTrace>(lines[1], new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.Null(second.SessionId);
        Assert.Equal("dev_valid123456", second.DeviceId);
        Assert.NotNull(second.Parameters);
        Assert.Equal("dns_primary", second.Parameters!["endpointAlias"]);
        Assert.DoesNotContain("logName", second.Parameters.Keys);
        Assert.DoesNotContain("maxResults", second.Parameters.Keys);

        var third = JsonSerializer.Deserialize<RequestTrace>(lines[2], new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.Equal("aud_9f8e7d6c5b4a3210", third.SessionId);
        Assert.Equal("dev_a1b2c3d4e5f6", third.DeviceId);
        Assert.Equal("192.168.10.25", third.PeerIpv4);
        Assert.Equal("Application", third.Parameters!["logName"]);
        Assert.Equal("Critical,Error", third.Parameters["levels"]);
        Assert.Equal("Microsoft-Windows-DNS-Client,Tcpip", third.Parameters["providerNames"]);
    }

    [Fact]
    public async Task DeniedEvents_AreAuditedWithPeerIpAndErrorCode_WhileStrippingUnsafeInput()
    {
        var dir = CreateTempDir();
        RequestTrace savedInMemory;
        await using (var journal = new RequestJournal(dir))
        {
            journal.Record(CreateValidTrace(
                direction: "mcp_inbound",
                sessionId: "real-session-should-be-dropped",
                deviceId: null,
                peerIpv4: "10.20.30.40",
                method: "get_request_detail",
                fields: [],
                parameters: new Dictionary<string, string>
                {
                    ["token"] = "stolen-token-value",
                    ["requestId"] = RequestJournal.NewId(),
                },
                result: "Denied",
                errorCode: "PEER_IP_NOT_ALLOWED",
                initiator: "mcp_call",
                authIdentity: "denied"));

            savedInMemory = Assert.Single(journal.Snapshot());
        }

        Assert.Equal("Denied", savedInMemory.Result);
        Assert.Equal("PEER_IP_NOT_ALLOWED", savedInMemory.ErrorCode);
        Assert.Equal("10.20.30.40", savedInMemory.PeerIpv4);
        Assert.Equal("denied", savedInMemory.AuthIdentity);
        Assert.Null(savedInMemory.SessionId);
        Assert.DoesNotContain("token", savedInMemory.Parameters?.Keys ?? Enumerable.Empty<string>());

        var files = Directory.GetFiles(dir, "*.jsonl");
        Assert.Single(files);
        var text = await File.ReadAllTextAsync(files[0]);
        Assert.Contains("PEER_IP_NOT_ALLOWED", text);
        Assert.Contains("10.20.30.40", text);
        Assert.Contains("Denied", text);
        Assert.DoesNotContain("stolen-token-value", text);
        Assert.DoesNotContain("real-session-should-be-dropped", text);
    }

    [Fact]
    public async Task DailyRotation_CreatesSeparateJsonlFilesPerUtcDay()
    {
        var dir = CreateTempDir();
        var today = DateTimeOffset.UtcNow;
        var yesterday = today.AddDays(-1);

        await using (var journal = new RequestJournal(dir, retentionDays: 7, maxBytes: 1024 * 1024))
        {
            journal.Record(CreateValidTrace(timestampUtc: yesterday, method: "list_devices"));
            journal.Record(CreateValidTrace(timestampUtc: today, method: "get_overview"));
        }

        var expectedYesterday = Path.Combine(dir, $"diagspan-requests-{yesterday.UtcDateTime:yyyy-MM-dd}.jsonl");
        var expectedToday = Path.Combine(dir, $"diagspan-requests-{today.UtcDateTime:yyyy-MM-dd}.jsonl");

        Assert.True(File.Exists(expectedYesterday), $"Missing file {expectedYesterday}");
        Assert.True(File.Exists(expectedToday), $"Missing file {expectedToday}");
        Assert.Single(await File.ReadAllLinesAsync(expectedYesterday));
        Assert.Single(await File.ReadAllLinesAsync(expectedToday));
    }

    [Fact]
    public async Task SizeRotationAndMaxBytes_RotatesFilesAndEnforcesTotalCap()
    {
        var dir = CreateTempDir();
        const long maxBytes = 4096;

        await using (var journal = new RequestJournal(dir, retentionDays: 7, maxBytes: maxBytes))
        {
            for (var i = 0; i < 60; i++)
            {
                journal.Record(CreateValidTrace(
                    method: "get_network_diagnostics",
                    fields: ["hostname", "networkDiagnostics.adapters", "networkDiagnostics.routes", "events.message"],
                    parameters: new Dictionary<string, string>
                    {
                        ["includeRoutes"] = "true",
                        ["includeConnections"] = "true",
                        ["includeStatistics"] = "true",
                        ["maxResults"] = "100",
                    }));
            }

            Assert.Equal(0, journal.DroppedCount);
        }

        var moduleFiles = Directory.GetFiles(dir, "diagspan-requests-*.jsonl");
        Assert.True(moduleFiles.Length >= 2, $"Expected rotated files, found {moduleFiles.Length}");
        var totalSize = moduleFiles.Sum(f => new FileInfo(f).Length);
        Assert.True(totalSize <= maxBytes, $"Expected total size <= {maxBytes}, actual {totalSize}");
        Assert.True(totalSize > 0);

        foreach (var file in moduleFiles)
        {
            var lines = await File.ReadAllLinesAsync(file);
            Assert.NotEmpty(lines);
            foreach (var line in lines)
            {
                using var doc = JsonDocument.Parse(line);
                Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
            }
        }
    }

    [Fact]
    public async Task RetentionCleanup_DeletesOnlyExpiredModuleOwnedFiles_PreservesUnrelatedFiles()
    {
        var dir = CreateTempDir();
        var expiredDate = DateTimeOffset.UtcNow.AddDays(-10);
        var recentDate = DateTimeOffset.UtcNow.AddDays(-2);

        var expiredModuleFile = Path.Combine(dir, $"diagspan-requests-{expiredDate.UtcDateTime:yyyy-MM-dd}.jsonl");
        var expiredModulePart = Path.Combine(dir, $"diagspan-requests-{expiredDate.UtcDateTime:yyyy-MM-dd}.001.jsonl");
        var recentModuleFile = Path.Combine(dir, $"diagspan-requests-{recentDate.UtcDateTime:yyyy-MM-dd}.jsonl");
        var unrelatedJsonl = Path.Combine(dir, "other-2020-01-01.jsonl");
        var unrelatedDb = Path.Combine(dir, "trusted-devices.db");
        var unrelatedSubdir = Path.Combine(dir, "diagspan-requests-2020-01-01.jsonl.dir");

        await File.WriteAllTextAsync(expiredModuleFile, "{}\n");
        await File.WriteAllTextAsync(expiredModulePart, "{}\n");
        await File.WriteAllTextAsync(recentModuleFile, "{}\n");
        await File.WriteAllTextAsync(unrelatedJsonl, "keep-other-jsonl\n");
        await File.WriteAllTextAsync(unrelatedDb, "keep-db\n");
        Directory.CreateDirectory(unrelatedSubdir);

        await using (var journal = new RequestJournal(dir, retentionDays: 7, maxBytes: 1024 * 1024))
        {
            journal.Record(CreateValidTrace(method: "list_devices"));
        }

        Assert.False(File.Exists(expiredModuleFile));
        Assert.False(File.Exists(expiredModulePart));
        Assert.True(File.Exists(recentModuleFile));
        Assert.True(File.Exists(unrelatedJsonl));
        Assert.True(File.Exists(unrelatedDb));
        Assert.True(Directory.Exists(unrelatedSubdir));
    }

    [Fact]
    public async Task DirectorySecurity_SetsOwnerOnlyPermissionsOnUnix_AndRefusesSymlinkDirectory()
    {
        var root = CreateTempDir();
        var secureDir = Path.Combine(root, "secure-audit");

        await using (var journal = new RequestJournal(secureDir))
        {
            journal.Record(CreateValidTrace(method: "list_devices"));
        }

        var files = Directory.GetFiles(secureDir, "diagspan-requests-*.jsonl");
        Assert.Single(files);

        if (!OperatingSystem.IsWindows())
        {
            var dirMode = File.GetUnixFileMode(secureDir);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, dirMode);

            var fileMode = File.GetUnixFileMode(files[0]);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, fileMode);
        }

        // Symlink directory must be refused without writing through to target
        var realTarget = Path.Combine(root, "real-target");
        Directory.CreateDirectory(realTarget);
        var symlinkDir = Path.Combine(root, "symlink-audit");
        Directory.CreateSymbolicLink(symlinkDir, realTarget);

        long dropped;
        IReadOnlyList<RequestTrace> snapshot;
        await using (var symlinkJournal = new RequestJournal(symlinkDir))
        {
            symlinkJournal.Record(CreateValidTrace(method: "get_overview"));
            symlinkJournal.Record(CreateValidTrace(method: "list_devices"));
            snapshot = symlinkJournal.Snapshot();
            await symlinkJournal.DisposeAsync();
            dropped = symlinkJournal.DroppedCount;
        }

        Assert.Empty(Directory.GetFiles(realTarget));
        Assert.Equal(2, snapshot.Count);
        Assert.Equal(2, dropped);

        // Nested child beneath a symlink directory must also be refused
        var nestedUnderSymlink = Path.Combine(symlinkDir, "nested");
        await using (var nestedJournal = new RequestJournal(nestedUnderSymlink))
        {
            nestedJournal.Record(CreateValidTrace(method: "list_devices"));
            await nestedJournal.DisposeAsync();
            Assert.Equal(1, nestedJournal.DroppedCount);
        }

        Assert.False(Directory.Exists(Path.Combine(realTarget, "nested")));

        // Symlinked log file inside a normal directory must never be written through
        var fileLinkDir = Path.Combine(root, "file-link-audit");
        Directory.CreateDirectory(fileLinkDir);
        var outsideVictim = Path.Combine(root, "outside-victim.txt");
        await File.WriteAllTextAsync(outsideVictim, "untouched");
        var today = DateTimeOffset.UtcNow;
        var symlinkLogFile = Path.Combine(fileLinkDir, $"diagspan-requests-{today.UtcDateTime:yyyy-MM-dd}.jsonl");
        File.CreateSymbolicLink(symlinkLogFile, outsideVictim);

        await using (var fileLinkJournal = new RequestJournal(fileLinkDir))
        {
            fileLinkJournal.Record(CreateValidTrace(timestampUtc: today, method: "get_overview"));
            await fileLinkJournal.DisposeAsync();
            Assert.Equal(1, fileLinkJournal.DroppedCount);
        }

        Assert.Equal("untouched", await File.ReadAllTextAsync(outsideVictim));
    }

    [Fact]
    public async Task PersistenceFailure_CountsDroppedEntriesWithoutAffectingCallers()
    {
        var root = CreateTempDir();
        var blockingFile = Path.Combine(root, "not-a-directory");
        await File.WriteAllTextAsync(blockingFile, "block");
        var impossibleDir = Path.Combine(blockingFile, "nested-audit");

        await using var journal = new RequestJournal(impossibleDir);
        for (var i = 0; i < 5; i++)
        {
            journal.Record(CreateValidTrace(method: "get_overview"));
        }

        Assert.Equal(5, journal.Snapshot().Count);
        await journal.DisposeAsync();
        Assert.Equal(5, journal.DroppedCount);

        // Also verify failure when target file path is obstructed by a directory of the same name
        var obstructedDir = Path.Combine(root, "obstructed");
        Directory.CreateDirectory(obstructedDir);
        var today = DateTimeOffset.UtcNow;
        var conflictingFileDir = Path.Combine(obstructedDir, $"diagspan-requests-{today.UtcDateTime:yyyy-MM-dd}.jsonl");
        Directory.CreateDirectory(conflictingFileDir);

        await using var journal2 = new RequestJournal(obstructedDir);
        journal2.Record(CreateValidTrace(timestampUtc: today, method: "get_overview"));
        journal2.Record(CreateValidTrace(timestampUtc: today, method: "list_devices"));
        Assert.Equal(2, journal2.Snapshot().Count);
        await journal2.DisposeAsync();
        Assert.Equal(2, journal2.DroppedCount);
    }

    [Fact]
    public async Task ThreadSafety_ConcurrentRecordAndSnapshot_NoExceptionsAndConsistentAccounting()
    {
        var dir = CreateTempDir();
        const int workers = 8;
        const int perWorker = 100;
        const int total = workers * perWorker;

        long dropped;
        IReadOnlyList<RequestTrace> finalSnapshot;
        await using (var journal = new RequestJournal(dir, retentionDays: 7, maxBytes: 10 * 1024 * 1024))
        {
            var tasks = Enumerable.Range(0, workers).Select(workerIndex => Task.Run(() =>
            {
                for (var i = 0; i < perWorker; i++)
                {
                    journal.Record(CreateValidTrace(
                        method: i % 2 == 0 ? "get_overview" : "get_events",
                        fields: ["hostname", "events.message"]));

                    if (i % 10 == 0)
                    {
                        var snap = journal.Snapshot();
                        Assert.True(snap.Count <= 1000);
                    }
                }
            })).ToArray();

            await Task.WhenAll(tasks);
            finalSnapshot = journal.Snapshot();
            await journal.DisposeAsync();
            dropped = journal.DroppedCount;
        }

        Assert.Equal(total, finalSnapshot.Count);
        var files = Directory.GetFiles(dir, "diagspan-requests-*.jsonl");
        var totalLines = 0;
        foreach (var file in files)
        {
            totalLines += (await File.ReadAllLinesAsync(file)).Length;
        }

        Assert.Equal(total, totalLines + dropped);
        Assert.Equal(0, dropped);
    }

    [Fact]
    public async Task DisposeAsync_IsIdempotent_AndPostDisposeOrNullRecordIncrementsDroppedWithoutThrowing()
    {
        var dir = CreateTempDir();
        var journal = new RequestJournal(dir);
        journal.Record(null!);
        Assert.Equal(1, journal.DroppedCount);

        journal.Record(CreateValidTrace(method: "list_devices"));

        await journal.DisposeAsync();
        await journal.DisposeAsync();

        journal.Record(CreateValidTrace(method: "get_overview"));
        Assert.Equal(2, journal.DroppedCount);

        var files = Directory.GetFiles(dir, "diagspan-requests-*.jsonl");
        Assert.Single(files);
        Assert.Single(await File.ReadAllLinesAsync(files[0]));
    }
}
