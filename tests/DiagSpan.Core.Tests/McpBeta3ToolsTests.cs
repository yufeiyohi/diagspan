using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using DiagSpan.Mcp;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class McpBeta3ToolsTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 12, 22, 10, 0, 0, TimeSpan.Zero);

    private static readonly string[] ExpectedAllTenTools =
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
    ];

    [Fact]
    public async Task ToolsList_ExposesExactTenTools_AndSelfTestPasses()
    {
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateRichSession("sess-b3-list", BaseTime, DiagnosticScopes.None);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions { Port = 0 },
            clock);

        await host.StartAsync();

        using var client = new HttpClient();
        var tools = await ListToolNamesAsync(client, host);

        Assert.Equal(ExpectedAllTenTools, tools.OrderBy(static t => t, StringComparer.Ordinal).ToArray());

        var selfTest = await McpSelfTest.RunAsync(host.Endpoint!, host.Token!);
        Assert.True(selfTest.Success, $"Expected McpSelfTest to succeed with 10 tools, got {selfTest}");
    }

    [Fact]
    public async Task ListDevices_AndGetOverview_IncludeExtendedFields_AndHideHostnameByDefault()
    {
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateRichSession("sess-b3-overview", BaseTime, DiagnosticScopes.Identity);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions { Port = 0 },
            clock);

        await host.StartAsync();
        clock.Advance(TimeSpan.FromSeconds(42));

        using var client = new HttpClient();
        var (listPayload, listRaw) = await CallToolSuccessAsync(client, host, "list_devices", new { });
        var devices = listPayload.GetProperty("devices");
        Assert.Equal(1, devices.GetArrayLength());

        var dev = devices[0];
        var deviceId = dev.GetProperty("deviceId").GetString()!;
        Assert.True(dev.TryGetProperty("hostname", out var listHost));
        Assert.Equal(JsonValueKind.Null, listHost.ValueKind);
        Assert.True(dev.TryGetProperty("lastSeenUtc", out var lastSeen));
        Assert.Equal(JsonValueKind.String, lastSeen.ValueKind);
        Assert.DoesNotContain("TEST-HOST-B3", listRaw, StringComparison.Ordinal);

        var (overviewPayload, overviewRaw) = await CallToolSuccessAsync(client, host, "get_overview", new { deviceId });
        Assert.True(overviewPayload.TryGetProperty("hostname", out var ovHost));
        Assert.Equal("RestrictedByPolicy", ovHost.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, ovHost.GetProperty("value").ValueKind);

        Assert.True(overviewPayload.TryGetProperty("lastBootTime", out var ovBoot));
        Assert.Equal("RestrictedByPolicy", ovBoot.GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, ovBoot.GetProperty("value").ValueKind);

        Assert.True(overviewPayload.TryGetProperty("snapshotAgeSeconds", out var ageProp));
        Assert.Equal(42L, ageProp.GetInt64());
        Assert.DoesNotContain("TEST-HOST-B3", overviewRaw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DisabledNewTools_ReturnSafeErrorCodes_WithoutLeakingData()
    {
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateRichSession(
            "sess-b3-disabled",
            BaseTime,
            DiagnosticScopes.Identity | DiagnosticScopes.Network | DiagnosticScopes.SystemInfo | DiagnosticScopes.Events | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions { Port = 0 },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-disabled", out var deviceId));

        using var client = new HttpClient();

        // Missing device -> DEVICE_NOT_FOUND + preserved human-readable message
        var (missingCode, missingText, _) = await CallToolErrorAsync(client, host, "get_overview", new { deviceId = "dev_0000000000000000000000" });
        Assert.Equal("DEVICE_NOT_FOUND", missingCode);
        Assert.Contains("Device not found or no longer available", missingText, StringComparison.Ordinal);

        // New tools default disabled -> safe error codes
        var (netCode, _, netRaw) = await CallToolErrorAsync(client, host, "get_network_diagnostics", new { deviceId });
        Assert.Equal("FIELD_UNAVAILABLE", netCode);
        Assert.DoesNotContain("192.168.50.10", netRaw, StringComparison.Ordinal);

        var (sysCode, _, sysRaw) = await CallToolErrorAsync(client, host, "get_system_diagnostics", new { deviceId });
        Assert.Equal("FIELD_UNAVAILABLE", sysCode);
        Assert.DoesNotContain("svc-alpha", sysRaw, StringComparison.Ordinal);

        var (evtCode, _, evtRaw) = await CallToolErrorAsync(client, host, "get_events", new { deviceId, logName = "System" });
        Assert.Equal("FIELD_UNAVAILABLE", evtCode);
        Assert.DoesNotContain("DNS Client Events", evtRaw, StringComparison.Ordinal);

        var (refCode, _, _) = await CallToolErrorAsync(client, host, "refresh_snapshot", new { deviceId });
        Assert.Equal("FIELD_UNAVAILABLE", refCode);

        var (probeCode, _, _) = await CallToolErrorAsync(
            client,
            host,
            "run_connectivity_test",
            new { deviceId, targets = new[] { "gateway-alias" }, methods = new[] { "ICMP" } });
        Assert.Equal("PROBE_NOT_AUTHORIZED", probeCode);

        var (logCode, _, _) = await CallToolErrorAsync(client, host, "get_request_logs", new { });
        Assert.Equal("LOG_ACCESS_DENIED", logCode);

        var (detailCode, _, _) = await CallToolErrorAsync(client, host, "get_request_detail", new { requestId = "0123456789abcdef0123456789abcdef" });
        Assert.Equal("LOG_ACCESS_DENIED", detailCode);
    }

    [Fact]
    public async Task ScopeIntersection_RequiresBothSnapshotAndServerScopes()
    {
        var clock = new TestTimeProvider(BaseTime);
        // Snapshot grants Identity + SystemInfo (NOT Network)
        var session = CreateRichSession("sess-b3-scopes", BaseTime, DiagnosticScopes.Identity | DiagnosticScopes.SystemInfo);

        // Server allows Identity + Network (NOT SystemInfo)
        await using var host = new McpHost(
            () => [session],
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = DiagnosticScopes.Identity | DiagnosticScopes.Network,
            },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-scopes", out var deviceId));

        using var client = new HttpClient();

        // Intersection contains Identity -> hostname/domainName/lastBootTime exposed
        var (listPayload, _) = await CallToolSuccessAsync(client, host, "list_devices", new { });
        Assert.Equal("TEST-HOST-B3", listPayload.GetProperty("devices")[0].GetProperty("hostname").GetString());

        var (overviewPayload, _) = await CallToolSuccessAsync(client, host, "get_overview", new { deviceId });
        Assert.Equal("Available", overviewPayload.GetProperty("hostname").GetProperty("status").GetString());
        Assert.Equal("TEST-HOST-B3", overviewPayload.GetProperty("hostname").GetProperty("value").GetString());
        Assert.Equal("Available", overviewPayload.GetProperty("domainName").GetProperty("status").GetString());
        Assert.Equal("corp.local", overviewPayload.GetProperty("domainName").GetProperty("value").GetString());
        Assert.Equal("Available", overviewPayload.GetProperty("lastBootTime").GetProperty("status").GetString());

        // Network allowed by server only (not snapshot) -> denied
        var (netErr, _, _) = await CallToolErrorAsync(client, host, "get_network_diagnostics", new { deviceId });
        Assert.Equal("FIELD_UNAVAILABLE", netErr);

        // SystemInfo allowed by snapshot only (not server) -> denied
        var (sysErr, _, _) = await CallToolErrorAsync(client, host, "get_system_diagnostics", new { deviceId });
        Assert.Equal("FIELD_UNAVAILABLE", sysErr);
    }

    [Fact]
    public async Task GetNetworkDiagnostics_MinimalDefault_OptionalFlags_AndUnavailableNeverZeroed()
    {
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateRichSession("sess-b3-net", BaseTime, DiagnosticScopes.Network, includeWifi: false);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions { Port = 0, AllowedScopes = DiagnosticScopes.Network },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-net", out var deviceId));

        using var client = new HttpClient();

        // Default: minimal return (adapters + firewallProfiles + wifi), optional sections null
        var (minimal, _) = await CallToolSuccessAsync(client, host, "get_network_diagnostics", new { deviceId });
        Assert.Equal("Available", minimal.GetProperty("status").GetString());
        Assert.Equal("Available", minimal.GetProperty("adapters").GetProperty("status").GetString());
        Assert.Equal("Ethernet0", minimal.GetProperty("adapters").GetProperty("value")[0].GetProperty("name").GetString());
        Assert.Equal("Unavailable", minimal.GetProperty("wifi").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, minimal.GetProperty("wifi").GetProperty("value").ValueKind);
        Assert.Equal(JsonValueKind.Null, minimal.GetProperty("adapterStatistics").ValueKind);
        Assert.Equal(JsonValueKind.Null, minimal.GetProperty("routes").ValueKind);
        Assert.Equal(JsonValueKind.Null, minimal.GetProperty("tcpConnections").ValueKind);
        Assert.Equal(JsonValueKind.Null, minimal.GetProperty("listeners").ValueKind);

        // Opt-in flags enabled -> statistics, routes, connections, listeners returned
        var (full, _) = await CallToolSuccessAsync(
            client,
            host,
            "get_network_diagnostics",
            new { deviceId, includeStatistics = true, includeRoutes = true, includeConnections = true });

        Assert.Equal(12L, full.GetProperty("adapterStatistics").GetProperty("value")[0].GetProperty("packetsReceivedErrors").GetInt64());
        Assert.Equal("0.0.0.0/0", full.GetProperty("routes").GetProperty("value")[0].GetProperty("destinationPrefix").GetString());
        Assert.Equal(443, full.GetProperty("tcpConnections").GetProperty("value")[0].GetProperty("remotePort").GetInt32());
        Assert.Equal(8443, full.GetProperty("listeners").GetProperty("value")[0].GetProperty("localPort").GetInt32());
    }

    [Fact]
    public async Task GetSystemDiagnostics_CapsProcesses_RejectsCommandLine_AndHandlesHotfixesAndBugcheck()
    {
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateRichSession("sess-b3-sys", BaseTime, DiagnosticScopes.SystemInfo, includeDisks: false);

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions { Port = 0, AllowedScopes = DiagnosticScopes.SystemInfo },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-sys", out var deviceId));

        using var client = new HttpClient();

        // includeCommandLine=true is strictly rejected
        var (cmdErr, _, _) = await CallToolErrorAsync(
            client,
            host,
            "get_system_diagnostics",
            new { deviceId, includeCommandLine = true });
        Assert.Equal("FIELD_UNAVAILABLE", cmdErr);

        // maxProcesses=2 caps 4 processes -> truncated=true, hotfixes omitted by default, missing disks -> Unavailable+null
        var (res1, raw1) = await CallToolSuccessAsync(
            client,
            host,
            "get_system_diagnostics",
            new { deviceId, maxProcesses = 2 });

        Assert.Equal(2, res1.GetProperty("processes").GetProperty("value").GetArrayLength());
        Assert.True(res1.GetProperty("truncated").GetBoolean());
        Assert.Equal("Stopped", res1.GetProperty("services").GetProperty("value")[0].GetProperty("status").GetString());
        Assert.Equal("Unavailable", res1.GetProperty("disks").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, res1.GetProperty("disks").GetProperty("value").ValueKind);
        Assert.Equal(JsonValueKind.Null, res1.GetProperty("os").GetProperty("value").GetProperty("recentHotfixes").ValueKind);
        Assert.Equal("0x0000009F", res1.GetProperty("bugcheck").GetProperty("value").GetProperty("lastBugCheckCode").GetString());
        Assert.DoesNotContain("commandLine", raw1, StringComparison.OrdinalIgnoreCase);

        // includeHotfixes=true -> returns hotfixes
        var (res2, _) = await CallToolSuccessAsync(
            client,
            host,
            "get_system_diagnostics",
            new { deviceId, maxProcesses = 10, includeHotfixes = true });

        Assert.False(res2.GetProperty("truncated").GetBoolean());
        var hotfixes = res2.GetProperty("os").GetProperty("value").GetProperty("recentHotfixes");
        Assert.Equal(1, hotfixes.GetArrayLength());
        Assert.Equal("KB5048667", hotfixes[0].GetProperty("kbId").GetString());
    }

    [Fact]
    public async Task GetEvents_FiltersRedactsPaginates_EnforcesFixedSnapshotCursor_AndBlocksSecurityLog()
    {
        var clock = new TestTimeProvider(BaseTime);
        var currentSession = CreateRichSession("sess-b3-evt", BaseTime, DiagnosticScopes.Events);

        await using var host = new McpHost(
            () => [currentSession],
            new McpHostOptions { Port = 0, AllowedScopes = DiagnosticScopes.Events },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-evt", out var deviceId));

        using var client = new HttpClient();

        // Security log strictly rejected
        var (secCode, _, _) = await CallToolErrorAsync(client, host, "get_events", new { deviceId, logName = "Security" });
        Assert.Equal("FIELD_UNAVAILABLE", secCode);

        // Invalid logName rejected
        var (badLogCode, _, _) = await CallToolErrorAsync(client, host, "get_events", new { deviceId, logName = "PowerShell" });
        Assert.Equal("INVALID_REQUEST", badLogCode);

        // Page 1 of System events (3 synthetic System events in fixture; Security event dropped automatically)
        var (page1, page1Raw) = await CallToolSuccessAsync(
            client,
            host,
            "get_events",
            new { deviceId, logName = "System", maxResults = 2 });

        Assert.DoesNotContain("SecurityAuditSecret", page1Raw, StringComparison.Ordinal);
        Assert.DoesNotContain("AliceSecretUser", page1Raw, StringComparison.Ordinal);
        Assert.DoesNotContain("SUPER_SECRET_TOKEN_XYZ", page1Raw, StringComparison.Ordinal);
        Assert.Equal(2, page1.GetProperty("events").GetArrayLength());
        Assert.True(page1.GetProperty("truncated").GetBoolean());
        var cursor1 = page1.GetProperty("nextCursor").GetString();
        Assert.False(string.IsNullOrWhiteSpace(cursor1));

        // Page 2 with valid fixed-snapshot cursor
        var (page2, _) = await CallToolSuccessAsync(
            client,
            host,
            "get_events",
            new { deviceId, logName = "System", maxResults = 2, cursor = cursor1 });

        Assert.Equal(1, page2.GetProperty("events").GetArrayLength());
        Assert.False(page2.GetProperty("truncated").GetBoolean());
        Assert.Equal(JsonValueKind.Null, page2.GetProperty("nextCursor").ValueKind);

        // Filter mismatch with cursor1 -> rejected
        var (mismatchCode, _, _) = await CallToolErrorAsync(
            client,
            host,
            "get_events",
            new { deviceId, logName = "System", levels = new[] { "Error" }, maxResults = 2, cursor = cursor1 });
        Assert.Equal("INVALID_REQUEST", mismatchCode);

        // Tampered cursor -> rejected
        var (tamperedCode, _, _) = await CallToolErrorAsync(
            client,
            host,
            "get_events",
            new { deviceId, logName = "System", maxResults = 2, cursor = cursor1 + "A" });
        Assert.Equal("INVALID_REQUEST", tamperedCode);

        // Filter by providerNames + eventIds
        var (filtered, _) = await CallToolSuccessAsync(
            client,
            host,
            "get_events",
            new { deviceId, logName = "System", providerNames = new[] { "DNS Client Events" }, eventIds = new[] { 1014 } });
        Assert.Equal(1, filtered.GetProperty("events").GetArrayLength());
        Assert.Equal(1014, filtered.GetProperty("events")[0].GetProperty("eventId").GetInt32());

        // Snapshot updates (new RefreshSequence) -> old cursor1 MUST be rejected (fixed snapshot cursor)
        clock.Advance(TimeSpan.FromSeconds(10));
        currentSession = CreateRichSession("sess-b3-evt", clock.GetUtcNow(), DiagnosticScopes.Events, refreshSequence: 2);
        var (staleCursorCode, _, _) = await CallToolErrorAsync(
            client,
            host,
            "get_events",
            new { deviceId, logName = "System", maxResults = 2, cursor = cursor1 });
        Assert.Equal("INVALID_REQUEST", staleCursorCode);
    }

    [Fact]
    public async Task SnapshotExpiration_RejectsStaleData_AllowsRefreshOnExpired_AndRecovers()
    {
        var clock = new TestTimeProvider(BaseTime);
        var scopes = DiagnosticScopes.Identity | DiagnosticScopes.Network | DiagnosticScopes.SystemInfo | DiagnosticScopes.Events | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity;
        var currentSession = CreateRichSession("sess-b3-exp", BaseTime, scopes, refreshSequence: 1);

        await using var host = new McpHost(
            () => [currentSession],
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = scopes,
                SnapshotLifetime = TimeSpan.FromMinutes(5),
                Refresh = (sid, gen, reqId, ct) =>
                {
                    var now = clock.GetUtcNow();
                    currentSession = CreateRichSession(sid, now, scopes, lastReceivedAtUtc: now, refreshSequence: 2, connectionGeneration: gen);
                    return Task.FromResult(true);
                },
                Check = (_, _, _, _, _, _) => Task.FromResult<ProbeResult[]?>([]),
            },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-exp", out var deviceId));

        using var client = new HttpClient();

        // Advance past SnapshotLifetime (5 minutes) -> snapshot expired, session still active (2h lifetime)
        clock.Advance(TimeSpan.FromMinutes(5));

        // list_devices still exposes active deviceId so caller can refresh it
        var (listPayload, _) = await CallToolSuccessAsync(client, host, "list_devices", new { });
        Assert.Equal(deviceId, listPayload.GetProperty("devices")[0].GetProperty("deviceId").GetString());

        // All cached data tools reject with SNAPSHOT_EXPIRED without returning stale data
        var (ovErr, _, ovRaw) = await CallToolErrorAsync(client, host, "get_overview", new { deviceId });
        Assert.Equal("SNAPSHOT_EXPIRED", ovErr);
        Assert.DoesNotContain("26200.10251", ovRaw, StringComparison.Ordinal);

        var (netErr, _, _) = await CallToolErrorAsync(client, host, "get_network_diagnostics", new { deviceId });
        Assert.Equal("SNAPSHOT_EXPIRED", netErr);

        var (sysErr, _, _) = await CallToolErrorAsync(client, host, "get_system_diagnostics", new { deviceId });
        Assert.Equal("SNAPSHOT_EXPIRED", sysErr);

        var (evtErr, _, _) = await CallToolErrorAsync(client, host, "get_events", new { deviceId });
        Assert.Equal("SNAPSHOT_EXPIRED", evtErr);

        var (probeErr, _, _) = await CallToolErrorAsync(client, host, "run_connectivity_test", new { deviceId, targets = new[] { "gateway-alias" }, methods = new[] { "ICMP" } });
        Assert.Equal("SNAPSHOT_EXPIRED", probeErr);

        // Refresh on expired active device SUCCEEDS
        var (refreshPayload, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId });
        Assert.Equal("Completed", refreshPayload.GetProperty("state").GetString());

        // Subsequent get_overview succeeds with fresh timestamp and age 0
        var (freshOverview, _) = await CallToolSuccessAsync(client, host, "get_overview", new { deviceId });
        Assert.Equal(0L, freshOverview.GetProperty("snapshotAgeSeconds").GetInt64());
        Assert.Equal(clock.GetUtcNow().ToString("O"), freshOverview.GetProperty("collectedAtUtc").GetString());
    }

    [Fact]
    public async Task RefreshSnapshot_AsyncState_Binding_RateLimit_AndShutdownCancellation()
    {
        var clock = new TestTimeProvider(BaseTime);
        var scopes = DiagnosticScopes.Refresh;
        var sessionA = CreateRichSession("sess-b3-refA", BaseTime, scopes, connectionGeneration: 1);
        var sessionB = CreateRichSession("sess-b3-refB", BaseTime, scopes, connectionGeneration: 1);

        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelledOnShutdown = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var callCount = 0;

        await using var host = new McpHost(
            () => [sessionA, sessionB],
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = scopes,
                Refresh = async (sid, gen, reqId, ct) =>
                {
                    var n = Interlocked.Increment(ref callCount);
                    if (n == 1)
                    {
                        return await gate.Task.WaitAsync(ct);
                    }

                    if (n >= 5)
                    {
                        try
                        {
                            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                        }
                        catch (OperationCanceledException)
                        {
                            cancelledOnShutdown.TrySetResult(true);
                            throw;
                        }
                    }

                    return true;
                },
            },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-refA", out var devA));
        Assert.True(host.TryGetDeviceId("sess-b3-refB", out var devB));

        using var client = new HttpClient();

        // 1. Async refresh starts Pending
        var (start1, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA });
        var req1 = start1.GetProperty("requestId").GetString()!;
        Assert.Equal("Pending", start1.GetProperty("state").GetString());

        // 2. Concurrent refresh on same device -> RATE_LIMITED
        var (concurrentErr, _, _) = await CallToolErrorAsync(client, host, "refresh_snapshot", new { deviceId = devA });
        Assert.Equal("RATE_LIMITED", concurrentErr);

        // 3. Cross-device status query with devB for devA's requestId -> INVALID_REQUEST
        var (crossDevErr, _, _) = await CallToolErrorAsync(client, host, "get_refresh_status", new { deviceId = devB, requestId = req1 });
        Assert.Equal("INVALID_REQUEST", crossDevErr);

        // 4. Complete TCS -> status transitions to Completed (bounded poll eliminates async completion race)
        gate.SetResult(true);
        string? status1State = null;
        var completeDeadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < completeDeadline)
        {
            var (status1, _) = await CallToolSuccessAsync(client, host, "get_refresh_status", new { deviceId = devA, requestId = req1 });
            status1State = status1.GetProperty("state").GetString();
            if (string.Equals(status1State, "Completed", StringComparison.Ordinal))
            {
                break;
            }

            await Task.Delay(20);
        }

        Assert.Equal("Completed", status1State);

        // 5. Rate limit window: 2 more refreshes succeed (total 3/min), 4th -> RATE_LIMITED
        var (start2, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA });
        Assert.Equal("Completed", start2.GetProperty("state").GetString());
        var (start3, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA });
        Assert.Equal("Completed", start3.GetProperty("state").GetString());

        var (windowErr, _, _) = await CallToolErrorAsync(client, host, "refresh_snapshot", new { deviceId = devA });
        Assert.Equal("RATE_LIMITED", windowErr);

        // 6. Generation change rotates opaque deviceId (old ID -> DEVICE_NOT_FOUND) and invalidates old requestId binding
        sessionA = sessionA with { ConnectionGeneration = 2 };
        var (staleDeviceErr, _, _) = await CallToolErrorAsync(client, host, "get_refresh_status", new { deviceId = devA, requestId = req1 });
        Assert.Equal("DEVICE_NOT_FOUND", staleDeviceErr);

        Assert.True(host.TryGetDeviceId("sess-b3-refA", out var devA2));
        Assert.NotEqual(devA, devA2);

        var (genMismatchErr, _, _) = await CallToolErrorAsync(client, host, "get_refresh_status", new { deviceId = devA2, requestId = req1 });
        Assert.Equal("INVALID_REQUEST", genMismatchErr);

        // 7. Advance clock past rate limit window -> new refresh starts on rotated ID, then StopAsync cancels its CancellationToken
        clock.Advance(TimeSpan.FromSeconds(61));
        var (start4, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA2 });
        Assert.Equal("Completed", start4.GetProperty("state").GetString());
        var (start5, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA2 });
        Assert.Equal("Pending", start5.GetProperty("state").GetString());

        await host.StopAsync();
        Assert.True(await cancelledOnShutdown.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task RunConnectivityTest_EnforcesAliasAndMethodAllowlist_DelegatesOnly_AndRateLimits()
    {
        var clock = new TestTimeProvider(BaseTime);
        var session = CreateRichSession("sess-b3-probe", BaseTime, DiagnosticScopes.Connectivity, connectionGeneration: 7);
        var calls = new ConcurrentQueue<(string SessionId, long Gen, string ReqId, string[] Targets, string[] Methods)>();

        await using var host = new McpHost(
            () => [session],
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = DiagnosticScopes.Connectivity,
                Check = (sid, gen, reqId, targets, methods, ct) =>
                {
                    calls.Enqueue((sid, gen, reqId, targets, methods));
                    return Task.FromResult<ProbeResult[]?>(
                    [
                        new ProbeResult(targets[0], methods[0], Success: true, LatencyMs: 14, ErrorCode: null, CheckedAtUtc: clock.GetUtcNow()),
                    ]);
                },
            },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-probe", out var deviceId));

        using var client = new HttpClient();

        // Arbitrary IPs, CIDRs, hostnames, unlisted aliases, and disallowed methods MUST be rejected without invoking delegate
        foreach (var badTarget in new[] { "8.8.8.8", "127.0.0.1", "192.168.1.1/24", "google.com", "localhost", "evil-unlisted" })
        {
            var (code, _, _) = await CallToolErrorAsync(
                client,
                host,
                "run_connectivity_test",
                new { deviceId, targets = new[] { badTarget }, methods = new[] { "ICMP" } });
            Assert.Equal("PROBE_NOT_AUTHORIZED", code);
        }

        var (badMethodCode, _, _) = await CallToolErrorAsync(
            client,
            host,
            "run_connectivity_test",
            new { deviceId, targets = new[] { "gateway-alias" }, methods = new[] { "HTTP" } });
        Assert.Equal("PROBE_NOT_AUTHORIZED", badMethodCode);
        Assert.Empty(calls);

        // Authorized alias + method succeeds and invokes delegate with exact sessionId & generation
        var (okRes, _) = await CallToolSuccessAsync(
            client,
            host,
            "run_connectivity_test",
            new { deviceId, targets = new[] { "gateway-alias" }, methods = new[] { "dns" } });

        var probeArr = okRes.GetProperty("connectivityResults");
        Assert.Equal(1, probeArr.GetArrayLength());
        Assert.Equal("gateway-alias", probeArr[0].GetProperty("target").GetString());
        Assert.Equal("DNS", probeArr[0].GetProperty("method").GetString());
        Assert.True(probeArr[0].GetProperty("success").GetBoolean());
        Assert.Equal(14L, probeArr[0].GetProperty("latencyMs").GetInt64());

        Assert.Single(calls);
        Assert.True(calls.TryDequeue(out var recorded));
        Assert.Equal("sess-b3-probe", recorded.SessionId);
        Assert.Equal(7L, recorded.Gen);
        Assert.Equal(["gateway-alias"], recorded.Targets);
        Assert.Equal(["DNS"], recorded.Methods);

        // Rate limit: 4 more succeed (total 5/min), 6th -> RATE_LIMITED
        for (var i = 0; i < 4; i++)
        {
            _ = await CallToolSuccessAsync(client, host, "run_connectivity_test", new { deviceId, targets = new[] { "dns-alias" }, methods = new[] { "TCP" } });
        }

        var (rateErr, _, _) = await CallToolErrorAsync(
            client,
            host,
            "run_connectivity_test",
            new { deviceId, targets = new[] { "dns-alias" }, methods = new[] { "TCP" } });
        Assert.Equal("RATE_LIMITED", rateErr);

        clock.Advance(TimeSpan.FromSeconds(61));
        _ = await CallToolSuccessAsync(client, host, "run_connectivity_test", new { deviceId, targets = new[] { "dns-alias" }, methods = new[] { "TCP" } });
    }

    [Fact]
    public async Task AuditJournal_RecordsToolsPeerIpv4AndCorrelation_EnforcesL3DetailToggle_RunAndDeviceIsolation()
    {
        var clock = new TestTimeProvider(BaseTime);
        var allScopes = DiagnosticScopes.Identity | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity | DiagnosticScopes.Events;
        var sessionA = CreateRichSession("sess-b3-audA", BaseTime, allScopes);
        var sessionB = CreateRichSession("sess-b3-audB", BaseTime, DiagnosticScopes.Refresh);
        var activeSessions = new List<DeviceSessionSnapshot> { sessionA, sessionB };

        var journal = new InMemoryTestJournal();

        // Pre-seed a trace from an OLDER run to prove strict run isolation
        journal.Record(new RequestTrace
        {
            RequestId = "oldrunrequestid00000000000000001",
            TimestampUtc = BaseTime.AddMinutes(-10),
            Direction = "mcp_inbound",
            SessionId = "aud_previous_run_session",
            DeviceId = "dev_0000000000000000000001",
            PeerIpv4 = "127.0.0.1",
            Method = "get_overview",
            Fields = ["overview"],
            Result = "Success",
            Initiator = "mcp_tool",
            AuthIdentity = "bearer_ephemeral",
        });

        // Phase 1: AllowAudit = true, AllowAuditDetail = false (L3 switch OFF)
        await using (var host = new McpHost(
            () => activeSessions.ToList(),
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = allScopes,
                AllowAudit = true,
                AllowAuditDetail = false,
                AuditJournalOverride = journal,
                Refresh = (_, _, _, _) => Task.FromResult(true),
            },
            clock))
        {
            await host.StartAsync();
            Assert.True(host.TryGetDeviceId("sess-b3-audA", out var devA));

            using var client = new HttpClient();
            var (refRes, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA });
            var refreshReqId = refRes.GetProperty("requestId").GetString()!;

            // get_request_logs succeeds and sees both mcp_inbound and host_to_client with peerIpv4=127.0.0.1
            var (logsPayload, logsRaw) = await CallToolSuccessAsync(client, host, "get_request_logs", new { direction = "host_to_client" });
            Assert.Equal(1, logsPayload.GetProperty("totalCount").GetInt32());
            var entry = logsPayload.GetProperty("logs")[0];
            Assert.Equal(refreshReqId, entry.GetProperty("requestId").GetString());
            Assert.Equal("127.0.0.1", entry.GetProperty("peerIpv4").GetString());
            Assert.Equal("refresh_snapshot", entry.GetProperty("method").GetString());
            Assert.Equal(devA, entry.GetProperty("deviceId").GetString());
            Assert.DoesNotContain("sess-b3-audA", logsRaw, StringComparison.Ordinal);
            Assert.DoesNotContain("oldrunrequestid00000000000000001", logsRaw, StringComparison.Ordinal);
            Assert.DoesNotContain(host.Token!, logsRaw, StringComparison.Ordinal);

            // get_request_detail is DENIED when AllowAuditDetail=false
            var (detailDenied, _, _) = await CallToolErrorAsync(client, host, "get_request_detail", new { requestId = refreshReqId });
            Assert.Equal("LOG_ACCESS_DENIED", detailDenied);
        }

        // Phase 2: New host run with AllowAudit = true, AllowAuditDetail = true (L3 switch ON)
        clock.Advance(TimeSpan.FromSeconds(5));
        await using (var host = new McpHost(
            () => activeSessions.ToList(),
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = allScopes,
                AllowAudit = true,
                AllowAuditDetail = true,
                AuditJournalOverride = journal,
                Refresh = (_, _, _, _) => Task.FromResult(true),
            },
            clock))
        {
            await host.StartAsync();
            Assert.True(host.TryGetDeviceId("sess-b3-audA", out var devA));
            Assert.True(host.TryGetDeviceId("sess-b3-audB", out var devB));

            using var client = new HttpClient();
            var (refA, _) = await CallToolSuccessAsync(client, host, "refresh_snapshot", new { deviceId = devA });
            var reqA = refA.GetProperty("requestId").GetString()!;
            _ = await CallToolSuccessAsync(client, host, "get_overview", new { deviceId = devB });

            // Previous run's entries MUST NOT appear in new run
            var (runLogs, runLogsRaw) = await CallToolSuccessAsync(client, host, "get_request_logs", new { });
            Assert.Equal(3, runLogs.GetProperty("totalCount").GetInt32()); // refresh inbound + refresh host_to_client + overview inbound
            Assert.DoesNotContain("oldrunrequestid00000000000000001", runLogsRaw, StringComparison.Ordinal);

            // Detail returns correlated host_to_client + mcp_inbound with parameters
            var (detailA, _) = await CallToolSuccessAsync(client, host, "get_request_detail", new { requestId = reqA });
            Assert.Equal(reqA, detailA.GetProperty("requestId").GetString());
            Assert.Equal("host_to_client", detailA.GetProperty("direction").GetString());
            Assert.Equal("127.0.0.1", detailA.GetProperty("peerIpv4").GetString());
            Assert.True(detailA.GetProperty("requestPayload").GetProperty("parameters").TryGetProperty("scopes", out _));
            Assert.Equal(2, detailA.GetProperty("correlatedEntries").GetArrayLength());

            // Revoke/disconnect device A -> device A logs IMMEDIATELY hidden and detail returns LOG_ACCESS_DENIED
            activeSessions.RemoveAll(s => s.SessionId == "sess-b3-audA");

            var (afterRevokeLogs, afterRevokeRaw) = await CallToolSuccessAsync(client, host, "get_request_logs", new { });
            Assert.DoesNotContain(reqA, afterRevokeRaw, StringComparison.Ordinal);
            Assert.DoesNotContain(devA, afterRevokeRaw, StringComparison.Ordinal);
            Assert.Contains(devB, afterRevokeRaw, StringComparison.Ordinal);

            var (revokedFilterErr, _, _) = await CallToolErrorAsync(client, host, "get_request_logs", new { deviceId = devA });
            Assert.Equal("DEVICE_NOT_FOUND", revokedFilterErr);

            var (revokedDetailErr, _, _) = await CallToolErrorAsync(client, host, "get_request_detail", new { requestId = reqA });
            Assert.Equal("LOG_ACCESS_DENIED", revokedDetailErr);
        }
    }

    [Fact]
    public async Task JournalFailure_DoesNotBreakDiagnosticTools_AndOptionsValidateSnapshotLifetime()
    {
        var clock = new TestTimeProvider(BaseTime);

        Assert.Throws<ArgumentOutOfRangeException>(() => new McpHost(
            () => [],
            new McpHostOptions { SnapshotLifetime = TimeSpan.Zero },
            clock));

        Assert.Throws<ArgumentOutOfRangeException>(() => new McpHost(
            () => [],
            new McpHostOptions { SnapshotLifetime = TimeSpan.FromSeconds(-1) },
            clock));

        // Even if RequestJournal.Record throws, read-only diagnostic tools continue operating safely.
        await using var journal = new RequestJournal();
        var session = CreateRichSession("sess-b3-resilient", BaseTime, DiagnosticScopes.Identity);
        await using var host = new McpHost(
            () => [session],
            new McpHostOptions
            {
                Port = 0,
                AllowedScopes = DiagnosticScopes.Identity,
                Journal = journal,
            },
            clock);

        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("sess-b3-resilient", out var deviceId));

        using var client = new HttpClient();
        var (overview, _) = await CallToolSuccessAsync(client, host, "get_overview", new { deviceId });
        Assert.Equal("TEST-HOST-B3", overview.GetProperty("hostname").GetProperty("value").GetString());
    }

    [Fact]
    public async Task InternalDiagnostic_SensitiveFieldsRequireExplicitRequest()
    {
        var scopes = DiagnosticScopes.Events | DiagnosticScopes.SystemInfo | DiagnosticScopes.SecurityEvents | DiagnosticScopes.ProcessArguments;
        var session = CreateRichSession("extra", BaseTime, scopes);
        await using var host = new McpHost(() => [session], new McpHostOptions { Port = 0, AllowedScopes = scopes }, new TestTimeProvider(BaseTime));
        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("extra", out var deviceId));
        using var client = new HttpClient();
        var (_, ordinary) = await CallToolSuccessAsync(client, host, "get_events", new { deviceId });
        Assert.DoesNotContain("Security-Auditing", ordinary);
        var (data, text) = await CallToolSuccessAsync(client, host, "get_events", new { deviceId, logName = "Security" });
        Assert.Equal(4624, data.GetProperty("events")[0].GetProperty("eventId").GetInt32());
        Assert.DoesNotContain("SecurityAuditSecret", text);
        var (_, normal) = await CallToolSuccessAsync(client, host, "get_system_diagnostics", new { deviceId });
        Assert.DoesNotContain("commandLine", normal);
        var (processes, raw) = await CallToolSuccessAsync(client, host, "get_system_diagnostics", new { deviceId, includeCommandLine = true });
        Assert.Contains("--verbose", processes.GetProperty("processes").GetProperty("value")[0].GetProperty("commandLine").GetProperty("value").GetString());
        Assert.DoesNotContain("sampleSensitiveValue", raw);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task InternalDiagnostic_EitherSideCanWithholdSensitiveFields(bool device, bool server)
    {
        const DiagnosticScopes ordinary = DiagnosticScopes.Events | DiagnosticScopes.SystemInfo;
        const DiagnosticScopes extra = DiagnosticScopes.SecurityEvents | DiagnosticScopes.ProcessArguments;
        var session = CreateRichSession("limited", BaseTime, device ? ordinary | extra : ordinary);
        var options = new McpHostOptions { Port = 0, AllowedScopes = server ? ordinary | extra : ordinary };
        await using var host = new McpHost(() => [session], options, new TestTimeProvider(BaseTime));
        await host.StartAsync();
        Assert.True(host.TryGetDeviceId("limited", out var deviceId));
        using var client = new HttpClient();
        var (eventError, _, _) = await CallToolErrorAsync(client, host, "get_events", new { deviceId, logName = "Security" });
        var (argsError, _, _) = await CallToolErrorAsync(client, host, "get_system_diagnostics", new { deviceId, includeCommandLine = true });
        Assert.Equal("FIELD_UNAVAILABLE", eventError);
        Assert.Equal("FIELD_UNAVAILABLE", argsError);
    }

    private sealed class InMemoryTestJournal : IMcpRequestJournal
    {
        private readonly object _sync = new();
        private readonly List<RequestTrace> _entries = new();

        public void Record(RequestTrace entry)
        {
            lock (_sync)
            {
                _entries.Add(entry);
            }
        }

        public IReadOnlyList<RequestTrace> Snapshot()
        {
            lock (_sync)
            {
                var copy = new List<RequestTrace>(_entries.Count);
                for (var i = _entries.Count - 1; i >= 0; i--)
                {
                    copy.Add(_entries[i]);
                }

                return copy;
            }
        }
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

    private static async Task<(JsonElement Payload, string RawResponse)> CallToolSuccessAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var (result, raw) = await CallToolRawAsync(client, host, toolName, arguments);
        Assert.False(result.TryGetProperty("isError", out var isErr) && isErr.GetBoolean(), $"Expected success for {toolName}, got: {raw}");

        if (result.TryGetProperty("structuredContent", out var structured) && structured.ValueKind == JsonValueKind.Object)
        {
            return (structured.Clone(), raw);
        }

        var text = result.GetProperty("content")[0].GetProperty("text").GetString()!;
        using var inner = JsonDocument.Parse(text);
        return (inner.RootElement.Clone(), raw);
    }

    private static async Task<(string? ErrorCode, string Message, string RawResponse)> CallToolErrorAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var (result, raw) = await CallToolRawAsync(client, host, toolName, arguments);
        Assert.True(result.TryGetProperty("isError", out var isErr) && isErr.GetBoolean(), $"Expected error for {toolName}, got: {raw}");

        var message = result.GetProperty("content")[0].GetProperty("text").GetString() ?? string.Empty;
        string? errorCode = null;
        if (result.TryGetProperty("structuredContent", out var structured)
            && structured.ValueKind == JsonValueKind.Object
            && structured.TryGetProperty("errorCode", out var codeProp)
            && codeProp.ValueKind == JsonValueKind.String)
        {
            errorCode = codeProp.GetString();
        }

        return (errorCode, message, raw);
    }

    private static async Task<(JsonElement Result, string RawResponse)> CallToolRawAsync(
        HttpClient client,
        McpHost host,
        string toolName,
        object arguments)
    {
        var body = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 2,
            method = "tools/call",
            @params = new
            {
                name = toolName,
                arguments,
            },
        });

        using var req = CreateRequest(host, body);
        using var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);

        var raw = await resp.Content.ReadAsStringAsync();
        var jsonText = ExtractJsonRpcBody(raw);
        using var doc = JsonDocument.Parse(jsonText);
        return (doc.RootElement.GetProperty("result").Clone(), raw);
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

    private static DeviceSessionSnapshot CreateRichSession(
        string sessionId,
        DateTimeOffset now,
        DiagnosticScopes scopes,
        DateTimeOffset? lastReceivedAtUtc = null,
        long refreshSequence = 1,
        long connectionGeneration = 1,
        bool includeWifi = true,
        bool includeDisks = true)
    {
        const string clientKeyId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        return new DeviceSessionSnapshot(
            SessionId: sessionId,
            ClientKeyId: clientKeyId,
            ComputerName: "TEST-HOST-B3",
            FriendlyName: "Synthetic Lab Host",
            RemoteAddress: "10.0.0.15",
            ClientVersion: "0.2.0-beta.3",
            ReadOnlyScope: "BasicOverview+Diagnostics",
            FirstApprovedAtUtc: now.AddDays(-1),
            ConnectedAtUtc: now.AddMinutes(-10),
            LastSeenAtUtc: now,
            ExpiresAtUtc: now.AddHours(2),
            OfflineSinceUtc: null,
            State: SessionState.Connected,
            EndReason: SessionEndReason.None,
            LatestOverview: new SystemOverview
            {
                DeviceId = clientKeyId,
                ComputerName = OverviewField<string>.FromValue("TEST-HOST-B3"),
                WindowsVersion = OverviewField<string>.FromValue("Windows 11 Pro (24H2)"),
                WindowsBuild = OverviewField<string>.FromValue("26200.10251"),
                OsArchitecture = OverviewField<string>.FromValue("X64"),
                Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(5)),
                ClientVersion = "0.2.0-beta.3",
                CollectedAtUtc = now,
                Details = new DiagnosticDetails
                {
                    Scopes = scopes,
                    DomainName = "corp.local",
                    LastBootTime = now.AddHours(-5),
                    ProbeAliases = ["gateway-alias", "dns-alias"],
                    SecurityEvents = [new DiagnosticEvent("Security", 999, now.AddMinutes(-1), "Microsoft-Windows-Security-Auditing", "Information", 4624, "SecurityAuditSecret")],
                    Events =
                    [
                        new DiagnosticEvent("System", 103, now.AddMinutes(-1), "Service Control Manager", "Error", 7031, @"Service crashed at C:\Users\AliceSecretUser\app with Bearer SUPER_SECRET_TOKEN_XYZ"),
                        new DiagnosticEvent("System", 102, now.AddMinutes(-2), "Tcpip", "Warning", 4202, "Network interface link flap detected"),
                        new DiagnosticEvent("System", 101, now.AddMinutes(-3), "DNS Client Events", "Warning", 1014, "Name resolution timed out for test.local"),
                        new DiagnosticEvent("Application", 201, now.AddMinutes(-4), "Application Error", "Error", 1000, "Faulting application sample.exe"),
                        new DiagnosticEvent("Security", 999, now.AddMinutes(-1), "Microsoft-Windows-Security-Auditing", "Information", 4624, "SecurityAuditSecret"),
                    ],
                    Network = new NetworkDetails
                    {
                        Adapters =
                        [
                            new NetworkAdapterDetail
                            {
                                Name = "Ethernet0",
                                InterfaceIndex = 7,
                                Status = "Up",
                                LinkSpeedMbps = 1000,
                                MacAddress = "02-00-00-00-00-01",
                                Ipv4Address = "192.168.50.10",
                                SubnetMask = "255.255.255.0",
                                DefaultGateway = "192.168.50.1",
                                DnsServers = ["192.168.50.2"],
                                DhcpEnabled = true,
                                Mtu = 1500,
                            },
                        ],
                        AdapterStatistics =
                        [
                            new NetworkAdapterStatisticsDetail
                            {
                                InterfaceIndex = 7,
                                BytesReceivedPerSec = 1024.5,
                                BytesSentPerSec = 512.25,
                                PacketsReceivedErrors = 12,
                                PacketsOutboundErrors = 0,
                                PacketsReceivedDiscards = 3,
                                PacketsOutboundDiscards = 1,
                            },
                        ],
                        Routes =
                        [
                            new NetworkRouteDetail
                            {
                                DestinationPrefix = "0.0.0.0/0",
                                NextHop = "192.168.50.1",
                                InterfaceIndex = 7,
                                RouteMetric = 25,
                            },
                        ],
                        TcpConnections =
                        [
                            new TcpConnectionDetail
                            {
                                LocalAddress = "192.168.50.10",
                                LocalPort = 51234,
                                RemoteAddress = "192.168.50.20",
                                RemotePort = 443,
                                State = "Established",
                                OwningPid = 4242,
                            },
                        ],
                        Listeners =
                        [
                            new TcpListenerDetail
                            {
                                LocalAddress = "127.0.0.1",
                                LocalPort = 8443,
                                OwningPid = 1001,
                            },
                        ],
                        FirewallProfiles =
                        [
                            new FirewallProfileDetail { Name = "Private", Enabled = true, DefaultInboundAction = "Block" },
                        ],
                        Wifi = includeWifi
                            ? new WifiDetails { Ssid = "LabWifi", SignalQualityPercent = 85, Band = "5GHz", Channel = 36 }
                            : null,
                    },
                    SystemInfo = new SystemDetails
                    {
                        Processes =
                        [
                            new ProcessDetail { Pid = 101, Name = "procA", SanitizedArguments = "--verbose sampleSensitiveValue", CpuPercent = 12.5, WorkingSetBytes = 100_000_000, StartTime = now.AddHours(-4) },
                            new ProcessDetail { Pid = 102, Name = "procB", CpuPercent = 5.0, WorkingSetBytes = 80_000_000, StartTime = now.AddHours(-3) },
                            new ProcessDetail { Pid = 103, Name = "procC", CpuPercent = 2.0, WorkingSetBytes = 50_000_000, StartTime = now.AddHours(-2) },
                            new ProcessDetail { Pid = 104, Name = "procD", CpuPercent = 1.0, WorkingSetBytes = 30_000_000, StartTime = now.AddHours(-1) },
                        ],
                        Services =
                        [
                            new ServiceDetail { Name = "svc-alpha", DisplayName = "Alpha Service", Status = "Stopped", StartType = "Automatic" },
                        ],
                        Cpu = new CpuDetails { UsagePercent = 24.5, LogicalProcessorCount = 8, PerCoreUsagePercent = [20.0, 29.0] },
                        Memory = new MemoryDetails { TotalBytes = 16_000_000_000, AvailableBytes = 8_000_000_000, CommittedBytes = 9_000_000_000, PagesPerSec = 12.5 },
                        Disks = includeDisks
                            ? [new DiskDetail { DriveLetter = "C:", TotalBytes = 500_000_000_000, FreeBytes = 120_000_000_000, ReadBytesPerSec = 1000, WriteBytesPerSec = 2000, AvgDiskSecPerTransfer = 0.002 }]
                            : null,
                        Os = new OsDetails
                        {
                            InstallDate = now.AddMonths(-6),
                            LastBootTime = now.AddHours(-5),
                            PendingReboot = false,
                            RecentHotfixes = [new HotfixDetail { KbId = "KB5048667", InstalledOn = now.AddDays(-7) }],
                        },
                        BugCheck = new BugCheckDetails
                        {
                            LastBugCheckCode = "0x0000009F",
                            LastBugCheckTime = now.AddDays(-2),
                            DumpFilePresent = true,
                        },
                    },
                },
            },
            LastReceivedAtUtc: lastReceivedAtUtc ?? now,
            RefreshSequence: refreshSequence,
            ConnectionGeneration: connectionGeneration);
    }
}
