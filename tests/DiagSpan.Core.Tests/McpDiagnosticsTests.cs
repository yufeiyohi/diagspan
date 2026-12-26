using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Mcp;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpDiagnosticsTests
{
    [Fact]
    public async Task GetOverview_IncludesSanitizedDiagnosticsWhenPresent_AndNullWhenAbsent_WithOnlyTwoTools()
    {
        var now = new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
        var clock = new TestTimeProvider(now);

        var sessionWithDiag = CreateSession(
            sessionId: "sess-with-diag",
            now: now,
            diagnostics: new SystemDiagnosticsSummary
            {
                CollectedAtUtc = now,
                CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(42.5, 250)),
                PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(16_000_000_000, 8_000_000_000)),
                SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(new SystemDriveSummary(500_000_000_000, 120_000_000_000)),
                Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(
                    ProcessCount: 150,
                    TopMemoryWorkingSets:
                    [
                        new RankedProcessMemoryEntry(1, 900_000_000),
                        new RankedProcessMemoryEntry(2, 500_000_000),
                    ],
                    Truncated: false)),
                Services = OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(200, 90, 105, 5)),
                NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(4, 2)),
                SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(
                    LookbackHours: 24,
                    CriticalCount: 1,
                    ErrorCount: 2,
                    WarningCount: 3,
                    TopEventIds: [new EventIdCount(1001, 2), new EventIdCount(7036, 1)],
                    InspectedEventCount: 50,
                    Truncated: false)),
                ApplicationEvents = OverviewField<EventLogChannelSummary?>.Unavailable(
                    FieldAvailabilityStatus.RestrictedByPolicy,
                    "Policy.SecretInternalReasonShouldNeverLeak"),
            });

        var sessionWithoutDiag = CreateSession(
            sessionId: "sess-no-diag",
            now: now,
            diagnostics: null);

        await using var host = new McpHost(
            () => [sessionWithDiag, sessionWithoutDiag],
            new McpHostOptions { Port = 0 },
            clock);

        await host.StartAsync();

        Assert.True(host.TryGetDeviceId("sess-with-diag", out var devWithDiag));
        Assert.True(host.TryGetDeviceId("sess-no-diag", out var devWithoutDiag));

        using var client = new HttpClient();

        // Exact 10 built-in tools exposed
        var tools = await ListToolNamesAsync(client, host);
        Assert.Equal(
            [
                "get_events",
                "get_network_diagnostics",
                "get_overview",
                "get_refresh_status",
                "get_request_detail",
                "get_request_logs",
                "get_system_diagnostics",
                "list_devices",
                "refresh_snapshot",
                "run_connectivity_test",
            ],
            tools.OrderBy(static t => t, StringComparer.Ordinal).ToArray());

        // 1. With diagnostics
        var (payloadWithDiag, rawWithDiag) = await CallGetOverviewAsync(client, host, devWithDiag);
        var diag = payloadWithDiag.GetProperty("diagnostics");
        Assert.Equal(JsonValueKind.Object, diag.ValueKind);
        Assert.Equal("2026-12-21T12:00:00.0000000+00:00", diag.GetProperty("collectedAtUtc").GetString());

        Assert.Equal("Available", diag.GetProperty("cpuUsage").GetProperty("status").GetString());
        Assert.Equal(42.5, diag.GetProperty("cpuUsage").GetProperty("value").GetProperty("usagePercent").GetDouble());
        Assert.Equal(250, diag.GetProperty("cpuUsage").GetProperty("value").GetProperty("sampleDurationMs").GetInt32());

        Assert.Equal("Available", diag.GetProperty("physicalMemory").GetProperty("status").GetString());
        Assert.Equal(16_000_000_000L, diag.GetProperty("physicalMemory").GetProperty("value").GetProperty("totalBytes").GetInt64());
        Assert.Equal(8_000_000_000L, diag.GetProperty("physicalMemory").GetProperty("value").GetProperty("availableBytes").GetInt64());

        Assert.Equal("Available", diag.GetProperty("systemDrive").GetProperty("status").GetString());
        Assert.Equal(500_000_000_000L, diag.GetProperty("systemDrive").GetProperty("value").GetProperty("totalBytes").GetInt64());
        Assert.Equal(120_000_000_000L, diag.GetProperty("systemDrive").GetProperty("value").GetProperty("availableBytes").GetInt64());

        var procs = diag.GetProperty("processes");
        Assert.Equal("Available", procs.GetProperty("status").GetString());
        Assert.Equal(150, procs.GetProperty("value").GetProperty("processCount").GetInt32());
        Assert.Equal(2, procs.GetProperty("value").GetProperty("topMemoryWorkingSets").GetArrayLength());
        Assert.False(procs.GetProperty("value").GetProperty("truncated").GetBoolean());

        var svcs = diag.GetProperty("services");
        Assert.Equal("Available", svcs.GetProperty("status").GetString());
        Assert.Equal(200, svcs.GetProperty("value").GetProperty("totalCount").GetInt32());
        Assert.Equal(90, svcs.GetProperty("value").GetProperty("runningCount").GetInt32());
        Assert.Equal(105, svcs.GetProperty("value").GetProperty("stoppedCount").GetInt32());
        Assert.Equal(5, svcs.GetProperty("value").GetProperty("otherStateCount").GetInt32());

        var net = diag.GetProperty("networkInterfaces");
        Assert.Equal("Available", net.GetProperty("status").GetString());
        Assert.Equal(4, net.GetProperty("value").GetProperty("totalCount").GetInt32());
        Assert.Equal(2, net.GetProperty("value").GetProperty("operationalUpCount").GetInt32());

        var sysEvents = diag.GetProperty("systemEvents");
        Assert.Equal("Available", sysEvents.GetProperty("status").GetString());
        Assert.Equal(24, sysEvents.GetProperty("value").GetProperty("lookbackHours").GetInt32());
        Assert.Equal(1, sysEvents.GetProperty("value").GetProperty("criticalCount").GetInt32());
        Assert.Equal(2, sysEvents.GetProperty("value").GetProperty("errorCount").GetInt32());
        Assert.Equal(3, sysEvents.GetProperty("value").GetProperty("warningCount").GetInt32());
        Assert.Equal(50, sysEvents.GetProperty("value").GetProperty("inspectedEventCount").GetInt32());
        Assert.Equal(2, sysEvents.GetProperty("value").GetProperty("topEventIds").GetArrayLength());
        Assert.False(sysEvents.GetProperty("value").GetProperty("truncated").GetBoolean());

        var appEvents = diag.GetProperty("applicationEvents");
        Assert.Equal("RestrictedByPolicy", appEvents.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, appEvents.GetProperty("value").ValueKind);

        Assert.DoesNotContain("SecretInternalReasonShouldNeverLeak", rawWithDiag, StringComparison.Ordinal);
        Assert.DoesNotContain("safeReasonCode", rawWithDiag, StringComparison.OrdinalIgnoreCase);

        // 2. Without diagnostics -> null
        var (payloadWithoutDiag, _) = await CallGetOverviewAsync(client, host, devWithoutDiag);
        Assert.True(payloadWithoutDiag.TryGetProperty("diagnostics", out var nullDiagProp));
        Assert.Equal(JsonValueKind.Null, nullDiagProp.ValueKind);
    }

    [Fact]
    public async Task GetOverview_Diagnostics_UnavailableNeverZeroed_InvalidNumbersIgnored_AndNestedNullsTolerated()
    {
        var now = new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
        var clock = new TestTimeProvider(now);

        var session = CreateSession(
            sessionId: "sess-malformed-diag",
            now: now,
            diagnostics: new SystemDiagnosticsSummary
            {
                CollectedAtUtc = DateTimeOffset.MinValue,
                // NaN usagePercent ignored (null, NOT 0), valid sampleDurationMs preserved
                CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(double.NaN, 250)),
                // AvailableBytes > TotalBytes -> availableBytes ignored (null, NOT 0)
                PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(1000, 5000)),
                // All invalid numbers -> whole section becomes Unavailable with null value (NOT 0s)
                SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(new SystemDriveSummary(-100, -50)),
                // Available field with null nested list + negative processCount -> Unavailable, null value
                Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(-5, null!, false)),
                // Unavailable status with secret reason -> null value (NEVER zeroed), no reason code leaked
                Services = OverviewField<ServiceSummary?>.Unavailable(
                    FieldAvailabilityStatus.InsufficientPermissions,
                    "Permission.SecretServiceManagerError"),
                // Negative totalCount ignored, operationalUpCount valid
                NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(-1, 3)),
                // Nested null OverviewField itself (defensive against malformed deserialization)
                SystemEvents = null!,
                // Available OverviewField with null Value + secret reason code
                ApplicationEvents = new OverviewField<EventLogChannelSummary?>(
                    null,
                    FieldAvailabilityStatus.Available,
                    "SecretShouldNotAppearEvenOnAvailable"),
            });

        await using var host = new McpHost(() => [session], new McpHostOptions { Port = 0 }, clock);
        await host.StartAsync();

        Assert.True(host.TryGetDeviceId("sess-malformed-diag", out var devId));
        using var client = new HttpClient();

        var (payload, raw) = await CallGetOverviewAsync(client, host, devId);
        var diag = payload.GetProperty("diagnostics");

        Assert.Equal(JsonValueKind.Null, diag.GetProperty("collectedAtUtc").ValueKind);

        // CpuUsage: NaN ignored (null), valid 250 kept
        var cpu = diag.GetProperty("cpuUsage");
        Assert.Equal("Available", cpu.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, cpu.GetProperty("value").GetProperty("usagePercent").ValueKind);
        Assert.Equal(250, cpu.GetProperty("value").GetProperty("sampleDurationMs").GetInt32());

        // PhysicalMemory: availableBytes > totalBytes ignored (null)
        var mem = diag.GetProperty("physicalMemory");
        Assert.Equal("Available", mem.GetProperty("status").GetString());
        Assert.Equal(1000L, mem.GetProperty("value").GetProperty("totalBytes").GetInt64());
        Assert.Equal(JsonValueKind.Null, mem.GetProperty("value").GetProperty("availableBytes").ValueKind);

        // SystemDrive: all invalid -> Unavailable with null value
        var drive = diag.GetProperty("systemDrive");
        Assert.Equal("Unavailable", drive.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, drive.GetProperty("value").ValueKind);

        // Processes: negative count + null list -> Unavailable with null value
        var procs = diag.GetProperty("processes");
        Assert.Equal("Unavailable", procs.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, procs.GetProperty("value").ValueKind);

        // Services: InsufficientPermissions -> null value, never zeroed
        var svcs = diag.GetProperty("services");
        Assert.Equal("InsufficientPermissions", svcs.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, svcs.GetProperty("value").ValueKind);

        // NetworkInterfaces: negative totalCount ignored (null), operationalUpCount kept
        var net = diag.GetProperty("networkInterfaces");
        Assert.Equal("Available", net.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, net.GetProperty("value").GetProperty("totalCount").ValueKind);
        Assert.Equal(3, net.GetProperty("value").GetProperty("operationalUpCount").GetInt32());

        // Nested null OverviewField -> Unavailable, null value
        Assert.Equal("Unavailable", diag.GetProperty("systemEvents").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, diag.GetProperty("systemEvents").GetProperty("value").ValueKind);

        // Available with null Value -> Unavailable, null value
        Assert.Equal("Unavailable", diag.GetProperty("applicationEvents").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, diag.GetProperty("applicationEvents").GetProperty("value").ValueKind);

        Assert.DoesNotContain("SecretServiceManagerError", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("SecretShouldNotAppearEvenOnAvailable", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("safeReasonCode", raw, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetOverview_Diagnostics_TruncatesOversizedProcessAndEventIdArraysTo5And10()
    {
        var now = new DateTimeOffset(2026, 12, 21, 12, 0, 0, TimeSpan.Zero);
        var clock = new TestTimeProvider(now);

        // Mix invalid/null entries with >5 valid process entries (Truncated initially false)
        var rawProcesses = new List<RankedProcessMemoryEntry>
        {
            null!,
            new RankedProcessMemoryEntry(0, 999),
            new RankedProcessMemoryEntry(1, -10),
        };
        for (var i = 1; i <= 8; i++)
        {
            rawProcesses.Add(new RankedProcessMemoryEntry(i, i * 100_000_000L));
        }

        // Mix invalid/null entries with >10 valid event IDs (Truncated initially false)
        var rawEvents = new List<EventIdCount>
        {
            null!,
            new EventIdCount(-5, 3),
            new EventIdCount(100, 0),
            new EventIdCount(101, -2),
        };
        for (var i = 1; i <= 14; i++)
        {
            rawEvents.Add(new EventIdCount(1000 + i, i));
        }

        var session = CreateSession(
            sessionId: "sess-truncate-diag",
            now: now,
            diagnostics: new SystemDiagnosticsSummary
            {
                CollectedAtUtc = now,
                CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(double.PositiveInfinity, 0)),
                PhysicalMemory = OverviewField<PhysicalMemorySummary?>.Unavailable(FieldAvailabilityStatus.TimedOut, "Timeout.Secret"),
                SystemDrive = OverviewField<SystemDriveSummary?>.Unavailable(FieldAvailabilityStatus.UnknownError, "Unknown.Secret"),
                Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(42, rawProcesses, Truncated: false)),
                Services = OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(10, 12, -1, 2)),
                NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(2, 5)),
                SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(
                    LookbackHours: 24,
                    CriticalCount: 0,
                    ErrorCount: 14,
                    WarningCount: -3,
                    TopEventIds: rawEvents,
                    InspectedEventCount: 500,
                    Truncated: false)),
                ApplicationEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(
                    LookbackHours: -1,
                    CriticalCount: -1,
                    ErrorCount: -1,
                    WarningCount: -1,
                    TopEventIds: [null!, new EventIdCount(-1, 5)],
                    InspectedEventCount: -1,
                    Truncated: false)),
            });

        await using var host = new McpHost(() => [session], new McpHostOptions { Port = 0 }, clock);
        await host.StartAsync();

        Assert.True(host.TryGetDeviceId("sess-truncate-diag", out var devId));
        using var client = new HttpClient();

        var (payload, raw) = await CallGetOverviewAsync(client, host, devId);
        var diag = payload.GetProperty("diagnostics");

        // Infinity usage + 0 sampleDurationMs -> Unavailable, null value
        Assert.Equal("Unavailable", diag.GetProperty("cpuUsage").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, diag.GetProperty("cpuUsage").GetProperty("value").ValueKind);

        Assert.Equal("TimedOut", diag.GetProperty("physicalMemory").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, diag.GetProperty("physicalMemory").GetProperty("value").ValueKind);

        Assert.Equal("UnknownError", diag.GetProperty("systemDrive").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, diag.GetProperty("systemDrive").GetProperty("value").ValueKind);

        // Processes truncated to first 5 valid entries with truncated=true
        var procs = diag.GetProperty("processes").GetProperty("value");
        var topProcs = procs.GetProperty("topMemoryWorkingSets").EnumerateArray().ToList();
        Assert.Equal(DiagnosticsLimits.MaxTopMemoryProcesses, topProcs.Count);
        Assert.Equal(1, topProcs[0].GetProperty("rank").GetInt32());
        Assert.Equal(5, topProcs[4].GetProperty("rank").GetInt32());
        Assert.True(procs.GetProperty("truncated").GetBoolean());

        // Services: runningCount > totalCount & stoppedCount < 0 ignored (null), valid counts kept
        var svcs = diag.GetProperty("services").GetProperty("value");
        Assert.Equal(10, svcs.GetProperty("totalCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, svcs.GetProperty("runningCount").ValueKind);
        Assert.Equal(JsonValueKind.Null, svcs.GetProperty("stoppedCount").ValueKind);
        Assert.Equal(2, svcs.GetProperty("otherStateCount").GetInt32());

        // NetworkInterfaces: operationalUpCount > totalCount ignored (null)
        var net = diag.GetProperty("networkInterfaces").GetProperty("value");
        Assert.Equal(2, net.GetProperty("totalCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, net.GetProperty("operationalUpCount").ValueKind);

        // SystemEvents truncated to first 10 valid event IDs with truncated=true, negative warningCount ignored
        var sysEvents = diag.GetProperty("systemEvents").GetProperty("value");
        var topEvents = sysEvents.GetProperty("topEventIds").EnumerateArray().ToList();
        Assert.Equal(DiagnosticsLimits.MaxTopEventIdsPerChannel, topEvents.Count);
        Assert.Equal(1001, topEvents[0].GetProperty("eventId").GetInt32());
        Assert.Equal(1010, topEvents[9].GetProperty("eventId").GetInt32());
        Assert.True(sysEvents.GetProperty("truncated").GetBoolean());
        Assert.Equal(0, sysEvents.GetProperty("criticalCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, sysEvents.GetProperty("warningCount").ValueKind);

        // ApplicationEvents: all invalid -> Unavailable, null value
        Assert.Equal("Unavailable", diag.GetProperty("applicationEvents").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, diag.GetProperty("applicationEvents").GetProperty("value").ValueKind);

        Assert.DoesNotContain("Timeout.Secret", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("Unknown.Secret", raw, StringComparison.Ordinal);
    }

    private static async Task<IReadOnlyList<string>> ListToolNamesAsync(HttpClient client, McpHost host)
    {
        var body = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 1,
            method = "tools/list",
            @params = new { },
        });

        using var req = CreateRequest(host, body);
        using var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var jsonText = ExtractJsonRpcBody(await resp.Content.ReadAsStringAsync());
        using var doc = JsonDocument.Parse(jsonText);
        return doc.RootElement
            .GetProperty("result")
            .GetProperty("tools")
            .EnumerateArray()
            .Select(t => t.GetProperty("name").GetString()!)
            .ToList();
    }

    private static async Task<(JsonElement Payload, string RawResponse)> CallGetOverviewAsync(
        HttpClient client,
        McpHost host,
        string deviceId)
    {
        var body = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 2,
            method = "tools/call",
            @params = new
            {
                name = "get_overview",
                arguments = new { deviceId },
            },
        });

        using var req = CreateRequest(host, body);
        using var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var raw = await resp.Content.ReadAsStringAsync();
        var jsonText = ExtractJsonRpcBody(raw);
        using var doc = JsonDocument.Parse(jsonText);
        var result = doc.RootElement.GetProperty("result");
        Assert.False(result.TryGetProperty("isError", out var isErr) && isErr.GetBoolean(), $"Unexpected tool error: {raw}");

        if (result.TryGetProperty("structuredContent", out var structured) && structured.ValueKind == JsonValueKind.Object)
        {
            return (structured.Clone(), raw);
        }

        var text = result.GetProperty("content")[0].GetProperty("text").GetString()!;
        using var inner = JsonDocument.Parse(text);
        return (inner.RootElement.Clone(), raw);
    }

    private static HttpRequestMessage CreateRequest(McpHost host, string body)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, host.Endpoint);
        req.Headers.Host = $"127.0.0.1:{host.Port}";
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", host.Token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        req.Content = new StringContent(body, Encoding.UTF8, "application/json");
        return req;
    }

    private static string ExtractJsonRpcBody(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith('{'))
        {
            return trimmed;
        }

        foreach (var line in trimmed.Split('\n'))
        {
            var l = line.Trim();
            if (l.StartsWith("data:", StringComparison.Ordinal))
            {
                var data = l["data:".Length..].Trim();
                if (data.StartsWith('{'))
                {
                    return data;
                }
            }
        }

        return trimmed;
    }

    private static DeviceSessionSnapshot CreateSession(
        string sessionId,
        DateTimeOffset now,
        SystemDiagnosticsSummary? diagnostics)
    {
        return new DeviceSessionSnapshot(
            SessionId: sessionId,
            ClientKeyId: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ComputerName: "SECRET-WORKSTATION-01",
            FriendlyName: "Alice Secret Laptop",
            RemoteAddress: "10.20.30.40",
            ClientVersion: "0.2.0",
            ReadOnlyScope: "BasicOverview+Diagnostics",
            FirstApprovedAtUtc: now.AddDays(-1),
            ConnectedAtUtc: now.AddMinutes(-5),
            LastSeenAtUtc: now,
            ExpiresAtUtc: now.AddHours(1),
            OfflineSinceUtc: null,
            State: SessionState.Connected,
            EndReason: SessionEndReason.None,
            LatestOverview: new SystemOverview
            {
                DeviceId = "real-client-key-id",
                ComputerName = OverviewField<string>.FromValue("SECRET-WORKSTATION-01"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Enterprise (24H2)"),
                WindowsBuild = OverviewField<string>.FromValue("26100.1"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(10)),
                ClientVersion = "0.2.0",
                CollectedAtUtc = now,
                Diagnostics = diagnostics,
            },
            LastReceivedAtUtc: now,
            RefreshSequence: 1);
    }
}
