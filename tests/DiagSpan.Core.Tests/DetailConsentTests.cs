using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DiagSpan.Core.Overview;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class DetailConsentTests
{
    private static readonly Assembly CoreAssembly = typeof(SystemOverview).Assembly;
    private const string OverviewNamespace = "DiagSpan.Core.Overview";

    #region Shared Contract Reflection Tests

    [Fact]
    public void SystemOverview_HasJsonIgnoredDetailsProperty()
    {
        var detailsType = CoreAssembly.GetType($"{OverviewNamespace}.DiagnosticDetails");
        Assert.NotNull(detailsType);

        var prop = typeof(SystemOverview).GetProperty("Details", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(prop);
        Assert.Equal(detailsType, prop!.PropertyType);
        AssertInitOnly(prop);

        var jsonIgnore = prop.GetCustomAttribute<JsonIgnoreAttribute>();
        Assert.NotNull(jsonIgnore);
        Assert.Equal(JsonIgnoreCondition.Always, jsonIgnore!.Condition);
    }

    [Fact]
    public void DiagnosticScopes_HasExpectedFlagsAndValues()
    {
        var scopesType = CoreAssembly.GetType($"{OverviewNamespace}.DiagnosticScopes");
        Assert.NotNull(scopesType);
        Assert.True(scopesType!.IsEnum);
        Assert.NotNull(scopesType.GetCustomAttribute<FlagsAttribute>());

        var expected = new Dictionary<string, int>
        {
            ["None"] = 0,
            ["Identity"] = 1,
            ["Events"] = 2,
            ["Network"] = 4,
            ["SystemInfo"] = 8,
            ["Refresh"] = 16,
            ["Connectivity"] = 32,
            ["SecurityEvents"] = 64,
            ["ProcessArguments"] = 128,
        };

        var names = Enum.GetNames(scopesType);
        Assert.Equal(expected.Count, names.Length);
        foreach (var (name, value) in expected)
        {
            Assert.True(Enum.IsDefined(scopesType, name), $"Missing enum value {name}");
            Assert.Equal(value, Convert.ToInt32(Enum.Parse(scopesType, name)));
        }
    }

    [Fact]
    public void DiagnosticDetails_HasExpectedParameterlessInitContract()
    {
        var detailsType = RequireType("DiagnosticDetails");
        var scopesType = RequireType("DiagnosticScopes");
        var eventType = RequireType("DiagnosticEvent");
        var networkType = RequireType("NetworkDetails");
        var systemType = RequireType("SystemDetails");

        AssertParameterlessInitRecord(detailsType);

        AssertProperty(detailsType, "Scopes", scopesType);
        AssertProperty(detailsType, "DomainName", typeof(string));
        AssertProperty(detailsType, "LastBootTime", typeof(DateTimeOffset?));
        AssertProperty(detailsType, "Events", eventType.MakeArrayType());
        AssertProperty(detailsType, "EventsTruncated", typeof(bool));
        AssertProperty(detailsType, "Network", networkType);
        AssertProperty(detailsType, "SystemInfo", systemType);
        AssertProperty(detailsType, "ProbeAliases", typeof(string[]));
    }

    [Fact]
    public void DiagnosticEvent_HasExpectedPositionalRecordSignature()
    {
        var eventType = RequireType("DiagnosticEvent");
        Assert.True(eventType.IsSealed);

        var ctor = eventType.GetConstructor(
        [
            typeof(string),
            typeof(long),
            typeof(DateTimeOffset),
            typeof(string),
            typeof(string),
            typeof(int),
            typeof(string),
            typeof(string),
        ]);

        Assert.NotNull(ctor);
        var parameters = ctor!.GetParameters();
        Assert.Equal("LogName", parameters[0].Name);
        Assert.Equal("EventRecordId", parameters[1].Name);
        Assert.Equal("TimeCreated", parameters[2].Name);
        Assert.Equal("ProviderName", parameters[3].Name);
        Assert.Equal("Level", parameters[4].Name);
        Assert.Equal("EventId", parameters[5].Name);
        Assert.Equal("Message", parameters[6].Name);
        Assert.Equal("TaskCategory", parameters[7].Name);
        Assert.True(parameters[7].HasDefaultValue);
        Assert.Null(parameters[7].DefaultValue);
    }

    [Fact]
    public void NetworkDetails_HasAllScopeBFieldsAsNullableInitRecords()
    {
        var networkType = RequireType("NetworkDetails");
        AssertParameterlessInitRecord(networkType);
        AssertProperty(networkType, "Truncated", typeof(bool));

        var adapterType = AssertArrayElementInitRecord(networkType, "Adapters");
        AssertProperty(adapterType, "Name", typeof(string));
        AssertProperty(adapterType, "InterfaceIndex", typeof(int?));
        AssertProperty(adapterType, "Status", typeof(string));
        AssertProperty(adapterType, "LinkSpeedMbps", typeof(double?));
        AssertProperty(adapterType, "MacAddress", typeof(string));
        AssertProperty(adapterType, "Ipv4Address", typeof(string));
        AssertProperty(adapterType, "SubnetMask", typeof(string));
        AssertProperty(adapterType, "DefaultGateway", typeof(string));
        AssertProperty(adapterType, "DnsServers", typeof(string[]));
        AssertProperty(adapterType, "DhcpEnabled", typeof(bool?));
        AssertProperty(adapterType, "Mtu", typeof(int?));

        var statsType = AssertArrayElementInitRecord(networkType, "AdapterStatistics");
        AssertProperty(statsType, "InterfaceIndex", typeof(int?));
        AssertProperty(statsType, "BytesReceivedPerSec", typeof(double?));
        AssertProperty(statsType, "BytesSentPerSec", typeof(double?));
        AssertProperty(statsType, "PacketsReceivedErrors", typeof(long?));
        AssertProperty(statsType, "PacketsOutboundErrors", typeof(long?));
        AssertProperty(statsType, "PacketsReceivedDiscards", typeof(long?));
        AssertProperty(statsType, "PacketsOutboundDiscards", typeof(long?));

        var routeType = AssertArrayElementInitRecord(networkType, "Routes");
        AssertProperty(routeType, "DestinationPrefix", typeof(string));
        AssertProperty(routeType, "NextHop", typeof(string));
        AssertProperty(routeType, "InterfaceIndex", typeof(int?));
        AssertProperty(routeType, "RouteMetric", typeof(int?));

        var tcpType = AssertArrayElementInitRecord(networkType, "TcpConnections");
        AssertProperty(tcpType, "LocalAddress", typeof(string));
        AssertProperty(tcpType, "LocalPort", typeof(int?));
        AssertProperty(tcpType, "RemoteAddress", typeof(string));
        AssertProperty(tcpType, "RemotePort", typeof(int?));
        AssertProperty(tcpType, "State", typeof(string));
        AssertProperty(tcpType, "OwningPid", typeof(int?));

        var listenerType = AssertArrayElementInitRecord(networkType, "Listeners");
        AssertProperty(listenerType, "LocalAddress", typeof(string));
        AssertProperty(listenerType, "LocalPort", typeof(int?));
        AssertProperty(listenerType, "OwningPid", typeof(int?));

        var fwType = AssertArrayElementInitRecord(networkType, "FirewallProfiles");
        AssertProperty(fwType, "Name", typeof(string));
        AssertProperty(fwType, "Enabled", typeof(bool?));
        AssertProperty(fwType, "DefaultInboundAction", typeof(string));

        var wifiProp = networkType.GetProperty("Wifi", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(wifiProp);
        AssertInitOnly(wifiProp!);
        var wifiType = wifiProp!.PropertyType;
        AssertParameterlessInitRecord(wifiType);
        AssertProperty(wifiType, "Ssid", typeof(string));
        AssertProperty(wifiType, "SignalQualityPercent", typeof(int?));
        AssertProperty(wifiType, "Band", typeof(string));
        AssertProperty(wifiType, "Channel", typeof(int?));
    }

    [Fact]
    public void SystemDetails_HasAllScopeCFieldsAndForbidsCommandLine()
    {
        var systemType = RequireType("SystemDetails");
        AssertParameterlessInitRecord(systemType);
        AssertProperty(systemType, "Truncated", typeof(bool));

        var procType = AssertArrayElementInitRecord(systemType, "Processes");
        AssertProperty(procType, "Pid", typeof(int?));
        AssertProperty(procType, "Name", typeof(string));
        AssertProperty(procType, "CpuPercent", typeof(double?));
        AssertProperty(procType, "WorkingSetBytes", typeof(long?));
        AssertProperty(procType, "StartTime", typeof(DateTimeOffset?));
        Assert.Null(procType.GetProperty("CommandLine", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.IgnoreCase));

        var svcType = AssertArrayElementInitRecord(systemType, "Services");
        AssertProperty(svcType, "Name", typeof(string));
        AssertProperty(svcType, "DisplayName", typeof(string));
        AssertProperty(svcType, "Status", typeof(string));
        AssertProperty(svcType, "StartType", typeof(string));

        var cpuProp = systemType.GetProperty("Cpu", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(cpuProp);
        AssertInitOnly(cpuProp!);
        var cpuType = cpuProp!.PropertyType;
        AssertParameterlessInitRecord(cpuType);
        AssertProperty(cpuType, "UsagePercent", typeof(double?));
        AssertProperty(cpuType, "LogicalProcessorCount", typeof(int?));
        AssertProperty(cpuType, "PerCoreUsagePercent", typeof(double[]));

        var memProp = systemType.GetProperty("Memory", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(memProp);
        AssertInitOnly(memProp!);
        var memType = memProp!.PropertyType;
        AssertParameterlessInitRecord(memType);
        AssertProperty(memType, "TotalBytes", typeof(long?));
        AssertProperty(memType, "AvailableBytes", typeof(long?));
        AssertProperty(memType, "CommittedBytes", typeof(long?));
        AssertProperty(memType, "PagesPerSec", typeof(double?));

        var diskType = AssertArrayElementInitRecord(systemType, "Disks");
        AssertProperty(diskType, "DriveLetter", typeof(string));
        AssertProperty(diskType, "TotalBytes", typeof(long?));
        AssertProperty(diskType, "FreeBytes", typeof(long?));
        AssertProperty(diskType, "ReadBytesPerSec", typeof(double?));
        AssertProperty(diskType, "WriteBytesPerSec", typeof(double?));
        AssertProperty(diskType, "AvgDiskSecPerTransfer", typeof(double?));

        var osProp = systemType.GetProperty("Os", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(osProp);
        AssertInitOnly(osProp!);
        var osType = osProp!.PropertyType;
        AssertParameterlessInitRecord(osType);
        AssertProperty(osType, "InstallDate", typeof(DateTimeOffset?));
        AssertProperty(osType, "LastBootTime", typeof(DateTimeOffset?));
        AssertProperty(osType, "PendingReboot", typeof(bool?));
        var hotfixType = AssertArrayElementInitRecord(osType, "RecentHotfixes");
        AssertProperty(hotfixType, "KbId", typeof(string));
        AssertProperty(hotfixType, "InstalledOn", typeof(DateTimeOffset?));

        var bugCheckProp = systemType.GetProperty("BugCheck", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(bugCheckProp);
        AssertInitOnly(bugCheckProp!);
        var bugCheckType = bugCheckProp!.PropertyType;
        AssertParameterlessInitRecord(bugCheckType);
        AssertProperty(bugCheckType, "LastBugCheckCode", typeof(string));
        AssertProperty(bugCheckType, "LastBugCheckTime", typeof(DateTimeOffset?));
        AssertProperty(bugCheckType, "DumpFilePresent", typeof(bool?));

        foreach (var type in new[] { systemType, procType, svcType, cpuType, memType, diskType, osType, hotfixType, bugCheckType })
        {
            Assert.DoesNotContain(
                type.GetProperties(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance),
                p => p.Name.Contains("CommandLine", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void SystemOverview_JsonSerialization_OmitsDetails()
    {
        var overview = CreateSampleOverview(CreateFullSampleDetails());
        var json = JsonSerializer.Serialize(overview);

        Assert.DoesNotContain("Details", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("corp.local", json, StringComparison.OrdinalIgnoreCase);

        var deserialized = JsonSerializer.Deserialize<SystemOverview>(json);
        Assert.NotNull(deserialized);
        Assert.Null(deserialized!.Details);
    }

    [Fact]
    public void DetailPolicy_HasRequiredPublicStaticMethods()
    {
        var policyType = RequireType("DetailPolicy");
        Assert.True(policyType.IsAbstract && policyType.IsSealed);

        var projectMethod = policyType.GetMethod(
            "Project",
            BindingFlags.Public | BindingFlags.Static,
            [typeof(DiagnosticDetails), typeof(DiagnosticScopes)]);
        Assert.NotNull(projectMethod);
        Assert.Equal(typeof(DiagnosticDetails), projectMethod!.ReturnType);

        var redactMethod = policyType.GetMethod(
            "Redact",
            BindingFlags.Public | BindingFlags.Static,
            [typeof(string)]);
        Assert.NotNull(redactMethod);
        Assert.Equal(typeof(string), redactMethod!.ReturnType);
    }

    #endregion

    #region Opt-In Consent & Scope Intersection Tests

    [Fact]
    public void Project_NullOrNoIntersection_ReturnsNull()
    {
        var full = CreateFullSampleDetails();

        Assert.Null(DetailPolicy.Project(null, DiagnosticScopes.Identity | DiagnosticScopes.Events));
        Assert.Null(DetailPolicy.Project(full, DiagnosticScopes.None));
        Assert.Null(DetailPolicy.Project(full with { Scopes = DiagnosticScopes.None }, AllKnownScopes));
        Assert.Null(DetailPolicy.Project(full with { Scopes = DiagnosticScopes.Identity }, DiagnosticScopes.Network));
    }

    [Fact]
    public void Project_ComputesStrictTwoSidedIntersection()
    {
        var details = CreateFullSampleDetails() with
        {
            Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Events | DiagnosticScopes.Network,
        };

        var allowed = DiagnosticScopes.Events | DiagnosticScopes.SystemInfo | DiagnosticScopes.Connectivity;
        var projected = DetailPolicy.Project(details, allowed);

        Assert.NotNull(projected);
        Assert.Equal(DiagnosticScopes.Events, projected!.Scopes);
        Assert.Null(projected.DomainName);
        Assert.Null(projected.LastBootTime);
        Assert.NotNull(projected.Events);
        Assert.Single(projected.Events!);
        Assert.Null(projected.Network);
        Assert.Null(projected.SystemInfo);
        Assert.Null(projected.ProbeAliases);
    }

    [Fact]
    public void Project_StripsUnknownScopeBits()
    {
        var allBits = (DiagnosticScopes)0x7FFF_FFFF;
        var details = CreateFullSampleDetails() with { Scopes = allBits };

        var projected = DetailPolicy.Project(details, allBits);
        Assert.NotNull(projected);
        Assert.Equal(AllKnownScopes, projected!.Scopes);

        var unknownOnly = (DiagnosticScopes)0x1000;
        Assert.Null(DetailPolicy.Project(details with { Scopes = unknownOnly }, unknownOnly));
    }

    [Fact]
    public void Project_RefreshScopeOnly_ReturnsScopeWithoutPayloadLeak()
    {
        var details = CreateFullSampleDetails() with { Scopes = DiagnosticScopes.Refresh };
        var projected = DetailPolicy.Project(details, DiagnosticScopes.Refresh | DiagnosticScopes.Events);

        Assert.NotNull(projected);
        Assert.Equal(DiagnosticScopes.Refresh, projected!.Scopes);
        Assert.Null(projected.DomainName);
        Assert.Null(projected.LastBootTime);
        Assert.Null(projected.Events);
        Assert.False(projected.EventsTruncated);
        Assert.Null(projected.Network);
        Assert.Null(projected.SystemInfo);
        Assert.Null(projected.ProbeAliases);
    }

    [Fact]
    public void ProjectOverview_RequiresIdentityScopeForComputerName()
    {
        var overview = CreateSampleOverview(CreateFullSampleDetails() with
        {
            Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Events,
        });

        var withoutIdentity = DetailPolicy.ProjectOverview(overview, DiagnosticScopes.Events);
        Assert.Equal(FieldAvailabilityStatus.RestrictedByPolicy, withoutIdentity.ComputerName.Status);
        Assert.Null(withoutIdentity.ComputerName.Value);
        Assert.NotNull(withoutIdentity.Details);
        Assert.Equal(DiagnosticScopes.Events, withoutIdentity.Details!.Scopes);

        var withIdentity = DetailPolicy.ProjectOverview(overview, DiagnosticScopes.Identity);
        Assert.True(withIdentity.ComputerName.IsAvailable);
        Assert.Equal("TEST-HOST", withIdentity.ComputerName.Value);
        Assert.NotNull(withIdentity.Details);
        Assert.Equal(DiagnosticScopes.Identity, withIdentity.Details!.Scopes);
        Assert.Equal("corp.local", withIdentity.Details.DomainName);
    }

    #endregion

    #region Redaction & UTF-8 2KB Truncation Tests

    [Fact]
    public void Redact_NullAndEmpty_HandledSafely()
    {
        Assert.Null(DetailPolicy.Redact(null));
        Assert.Equal(string.Empty, DetailPolicy.Redact(string.Empty));
    }

    [Fact]
    public void Redact_RedactsPathsUsernamesIpsSecretsAndControlChars()
    {
        var raw =
            "\u001b[31mError\u001b[0m\0\x07 for Account Name: CORP\\alice (alice.wang@corp.local)\r\n" +
            "Path C:\\Users\\alice\\AppData\\Local\\app.log and /home/bob/.config/x and \\\\fs01\\finance$\\payroll.xlsx\r\n" +
            "Peer 10.24.5.18:443 and fe80::1ff:fe23:4567:890a failed at 14:30:55 on build 10.0.26200.10251\r\n" +
            "Binary C:\\Windows\\System32\\svchost.exe under NT AUTHORITY\\SYSTEM\r\n" +
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\r\n" +
            "password=SuperSecret123! api_key=\"sk-proj-abcdef1234567890\" AccountKey=Eby8vdM02xNOcqFlqUwJ==;\r\n" +
            "AWS AKIAIOSFODNN7EXAMPLE GH ghp_1234567890abcdefghijklmnopqrstuv\r\n" +
            "URL https://alice:hunter2@intranet.local/api\r\n" +
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----";

        var redacted = DetailPolicy.Redact(raw);
        Assert.NotNull(redacted);

        // Sensitive values must be removed
        Assert.DoesNotContain("alice", redacted!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bob", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fs01", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("finance$", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("10.24.5.18", redacted);
        Assert.DoesNotContain("fe80::1ff:fe23:4567:890a", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", redacted);
        Assert.DoesNotContain("SuperSecret123!", redacted);
        Assert.DoesNotContain("sk-proj-abcdef1234567890", redacted);
        Assert.DoesNotContain("Eby8vdM02xNOcqFlqUwJ==", redacted);
        Assert.DoesNotContain("AKIAIOSFODNN7EXAMPLE", redacted);
        Assert.DoesNotContain("ghp_1234567890abcdefghijklmnopqrstuv", redacted);
        Assert.DoesNotContain("hunter2", redacted);
        Assert.DoesNotContain("MIIEpAIBAAKCAQEA1234567890", redacted);

        // Control chars and ANSI escape codes must be removed
        Assert.DoesNotContain('\0', redacted);
        Assert.DoesNotContain('\x07', redacted);
        Assert.DoesNotContain('\x1b', redacted);
        Assert.DoesNotContain("[31m", redacted);

        // Safe diagnostic context should remain intact
        Assert.Contains("14:30:55", redacted);
        Assert.Contains("10.0.26200.10251", redacted);
        Assert.Contains("C:\\Windows\\System32\\svchost.exe", redacted);
        Assert.Contains("NT AUTHORITY\\SYSTEM", redacted);
    }

    [Fact]
    public void Redact_EnforcesUtf8TwoKilobyteLimitWithoutSplittingMultibyteOrSurrogates()
    {
        var cjk = new string('测', 1000); // 3000 UTF-8 bytes
        var cjkRedacted = DetailPolicy.Redact(cjk)!;
        Assert.True(Encoding.UTF8.GetByteCount(cjkRedacted) <= DetailLimits.MaxMessageUtf8Bytes);
        Assert.EndsWith("...", cjkRedacted);
        AssertValidUtf16(cjkRedacted);

        var emoji = string.Concat(Enumerable.Repeat("🚀", 700)); // 2800 UTF-8 bytes, surrogate pairs
        var emojiRedacted = DetailPolicy.Redact(emoji)!;
        Assert.True(Encoding.UTF8.GetByteCount(emojiRedacted) <= DetailLimits.MaxMessageUtf8Bytes);
        Assert.EndsWith("...", emojiRedacted);
        AssertValidUtf16(emojiRedacted);

        // Secret straddling the 2048-byte boundary must NOT leak partially
        var straddling = new string('a', 2038) + " password=TopSecretBoundary999";
        var straddlingRedacted = DetailPolicy.Redact(straddling)!;
        Assert.True(Encoding.UTF8.GetByteCount(straddlingRedacted) <= DetailLimits.MaxMessageUtf8Bytes);
        Assert.DoesNotContain("TopSecret", straddlingRedacted);
        Assert.DoesNotContain("Boundary999", straddlingRedacted);
    }

    #endregion

    #region Events, Network, SystemInfo, ProbeAliases Validation & Caps

    [Fact]
    public void Project_Events_RejectsSecurityUnknownLogsAndMalformedItemsAndCapsCount()
    {
        var now = new DateTimeOffset(2026, 12, 22, 10, 0, 0, TimeSpan.FromHours(8));
        var events = new List<DiagnosticEvent>
        {
            new("Security", 1, now, "Microsoft-Windows-Security-Auditing", "Information", 4624, "Logon success"),
            new("security", 2, now, "Microsoft-Windows-Security-Auditing", "Warning", 4625, "Logon failed"),
            new("Windows PowerShell", 3, now, "PowerShell", "Information", 400, "Script"),
            new("System", -1, now, "Service Control Manager", "Error", 7031, "Negative record id"),
            new("System", 4, now, "Service Control Manager", "Error", -5, "Negative event id"),
            new("System", 5, DateTimeOffset.MinValue, "Service Control Manager", "Error", 7031, "Bad time"),
            new("System", 6, now, "   ", "Error", 7031, "Missing provider"),
            new("System", 7, now, "Service Control Manager", "UnknownLevel", 7031, "Bad level"),
        };

        for (var i = 0; i < DetailLimits.MaxEvents + 25; i++)
        {
            var logName = i % 2 == 0 ? "system" : "application";
            events.Add(new DiagnosticEvent(
                logName,
                100 + i,
                now,
                "Service Control Manager",
                "error",
                7031,
                $"Service failed for C:\\Users\\alice\\app.exe connecting to 10.0.0.{i % 250} with password=passval{i}",
                "Service\0Control"));
        }

        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Events,
            Events = events.ToArray(),
        };

        var projected = DetailPolicy.Project(details, DiagnosticScopes.Events);
        Assert.NotNull(projected);
        Assert.NotNull(projected!.Events);
        Assert.Equal(DetailLimits.MaxEvents, projected.Events!.Length);
        Assert.True(projected.EventsTruncated);

        Assert.All(projected.Events, ev =>
        {
            Assert.True(ev.LogName is "System" or "Application");
            Assert.Equal("Error", ev.Level);
            Assert.Equal(TimeSpan.Zero, ev.TimeCreated.Offset);
            Assert.DoesNotContain("alice", ev.Message ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("passval", ev.Message ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("[REDACTED_SECRET]", ev.Message ?? string.Empty);
            Assert.DoesNotContain("10.0.0.", ev.Message ?? string.Empty);
            Assert.DoesNotContain('\0', ev.TaskCategory ?? string.Empty);
        });
    }

    [Fact]
    public void Project_Events_OnlyForbiddenSecurityEvents_ReturnsNullNotEmptyArray()
    {
        var now = DateTimeOffset.UtcNow;
        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Events,
            Events =
            [
                new("Security", 10, now, "Microsoft-Windows-Security-Auditing", "Information", 4624, "Audit"),
            ],
        };

        var projected = DetailPolicy.Project(details, DiagnosticScopes.Events);
        Assert.NotNull(projected);
        Assert.Null(projected!.Events);
        Assert.False(projected.EventsTruncated);
    }

    [Fact]
    public void Project_NetworkDetails_ValidatesUntrustedFieldsAndCapsCollections()
    {
        var adapters = Enumerable.Range(0, DetailLimits.MaxAdapters + 5)
            .Select(i => new NetworkAdapterDetail
            {
                Name = i == 0 ? "Ethernet\0 1" : $"Adapter-{i}",
                InterfaceIndex = i == 0 ? -3 : i,
                Status = "Up",
                LinkSpeedMbps = i == 0 ? double.NaN : 1000.0,
                MacAddress = i == 0 ? "INVALID-MAC" : "aa:bb:cc:dd:ee:ff",
                Ipv4Address = i == 0 ? "10.0.0.1; rm -rf /" : "10.0.0.10",
                SubnetMask = i == 0 ? "fe80::1" : "255.255.255.0",
                DefaultGateway = i == 0 ? "bad-gw" : "10.0.0.1",
                DnsServers = ["10.0.0.53", "not-an-ip", "2001:db8::53"],
                DhcpEnabled = true,
                Mtu = i == 0 ? 0 : 1500,
            })
            .ToArray();

        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Network,
            Network = new NetworkDetails
            {
                Adapters = adapters,
                AdapterStatistics =
                [
                    new NetworkAdapterStatisticsDetail
                    {
                        InterfaceIndex = 1,
                        BytesReceivedPerSec = double.PositiveInfinity,
                        BytesSentPerSec = -10,
                        PacketsReceivedErrors = -1,
                        PacketsOutboundErrors = 5,
                        PacketsReceivedDiscards = 0,
                        PacketsOutboundDiscards = 2,
                    },
                ],
                Routes =
                [
                    new NetworkRouteDetail
                    {
                        DestinationPrefix = "10.0.0.0/99",
                        NextHop = "10.0.0.1",
                        InterfaceIndex = 1,
                        RouteMetric = -5,
                    },
                    new NetworkRouteDetail
                    {
                        DestinationPrefix = "0.0.0.0/0",
                        NextHop = "10.0.0.1",
                        InterfaceIndex = 1,
                        RouteMetric = 25,
                    },
                ],
                TcpConnections =
                [
                    new TcpConnectionDetail
                    {
                        LocalAddress = "10.0.0.10",
                        LocalPort = 70000,
                        RemoteAddress = "10.0.0.20",
                        RemotePort = 443,
                        State = "Established",
                        OwningPid = -1,
                    },
                ],
                Wifi = new WifiDetails
                {
                    Ssid = "OfficeWifi\0",
                    SignalQualityPercent = 150,
                    Band = "5GHz",
                    Channel = 0,
                },
            },
        };

        var projected = DetailPolicy.Project(details, DiagnosticScopes.Network);
        Assert.NotNull(projected?.Network);
        var net = projected!.Network!;

        Assert.True(net.Truncated);
        Assert.Equal(DetailLimits.MaxAdapters, net.Adapters!.Length);

        var first = net.Adapters[0];
        Assert.Equal("Ethernet 1", first.Name);
        Assert.Null(first.InterfaceIndex);
        Assert.Null(first.LinkSpeedMbps);
        Assert.Null(first.MacAddress);
        Assert.Null(first.Ipv4Address);
        Assert.Null(first.SubnetMask);
        Assert.Null(first.DefaultGateway);
        Assert.Null(first.Mtu);
        Assert.NotNull(first.DnsServers);
        Assert.Equal(["10.0.0.53", "2001:db8::53"], first.DnsServers!);

        var second = net.Adapters[1];
        Assert.Equal("AA-BB-CC-DD-EE-FF", second.MacAddress);
        Assert.Equal("10.0.0.10", second.Ipv4Address);
        Assert.Equal(1500, second.Mtu);

        var stat = Assert.Single(net.AdapterStatistics!);
        Assert.Null(stat.BytesReceivedPerSec);
        Assert.Null(stat.BytesSentPerSec);
        Assert.Null(stat.PacketsReceivedErrors);
        Assert.Equal(5, stat.PacketsOutboundErrors);

        Assert.Null(net.Routes![0].DestinationPrefix);
        Assert.Null(net.Routes[0].RouteMetric);
        Assert.Equal("0.0.0.0/0", net.Routes[1].DestinationPrefix);

        var tcp = Assert.Single(net.TcpConnections!);
        Assert.Null(tcp.LocalPort);
        Assert.Equal(443, tcp.RemotePort);
        Assert.Null(tcp.OwningPid);

        Assert.NotNull(net.Wifi);
        Assert.Equal("OfficeWifi", net.Wifi!.Ssid);
        Assert.Null(net.Wifi.SignalQualityPercent);
        Assert.Null(net.Wifi.Channel);
    }

    [Fact]
    public void Project_SystemDetails_ValidatesUntrustedFieldsAndCapsHotfixesAndProcesses()
    {
        var now = DateTimeOffset.UtcNow;
        var hotfixes = Enumerable.Range(1, DetailLimits.MaxRecentHotfixes + 5)
            .Select(i => new HotfixDetail { KbId = $"kb503{i:D4}", InstalledOn = now.AddDays(-i) })
            .Prepend(new HotfixDetail { KbId = "INVALID-KB", InstalledOn = now })
            .ToArray();

        var processes = Enumerable.Range(1, DetailLimits.MaxProcesses + 10)
            .Select(i => new ProcessDetail
            {
                Pid = i,
                Name = i == 1 ? "worker --password=secret123" : $"proc{i}",
                CpuPercent = i == 1 ? double.NaN : 12.5,
                WorkingSetBytes = i == 1 ? -10 : 1024 * i,
                StartTime = now.AddMinutes(-i),
            })
            .ToArray();

        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.SystemInfo,
            SystemInfo = new SystemDetails
            {
                Processes = processes,
                Cpu = new CpuDetails
                {
                    UsagePercent = 120.5,
                    LogicalProcessorCount = 0,
                    PerCoreUsagePercent = [10.0, double.NaN, -5.0, 250.0, 45.5],
                },
                Memory = new MemoryDetails
                {
                    TotalBytes = 0,
                    AvailableBytes = 1024,
                    CommittedBytes = -1,
                    PagesPerSec = double.PositiveInfinity,
                },
                Disks =
                [
                    new DiskDetail
                    {
                        DriveLetter = "c:\\",
                        TotalBytes = 500_000_000_000,
                        FreeBytes = 100_000_000_000,
                        AvgDiskSecPerTransfer = -0.1,
                    },
                    new DiskDetail
                    {
                        DriveLetter = "C:\\Users\\alice",
                        TotalBytes = 0,
                        FreeBytes = -5,
                    },
                ],
                Os = new OsDetails
                {
                    InstallDate = DateTimeOffset.MinValue,
                    LastBootTime = now.AddHours(-3),
                    PendingReboot = true,
                    RecentHotfixes = hotfixes,
                },
                BugCheck = new BugCheckDetails
                {
                    LastBugCheckCode = "0x000000ef",
                    LastBugCheckTime = now.AddDays(-1),
                    DumpFilePresent = true,
                },
            },
        };

        var projected = DetailPolicy.Project(details, DiagnosticScopes.SystemInfo);
        Assert.NotNull(projected?.SystemInfo);
        var sys = projected!.SystemInfo!;

        Assert.True(sys.Truncated);
        Assert.Equal(DetailLimits.MaxProcesses, sys.Processes!.Length);
        Assert.DoesNotContain("secret123", sys.Processes[0].Name ?? string.Empty);
        Assert.Null(sys.Processes[0].CpuPercent);
        Assert.Null(sys.Processes[0].WorkingSetBytes);

        Assert.NotNull(sys.Cpu);
        Assert.Null(sys.Cpu!.UsagePercent);
        Assert.Null(sys.Cpu.LogicalProcessorCount);
        Assert.NotNull(sys.Cpu.PerCoreUsagePercent);
        Assert.Equal([10.0, 45.5], sys.Cpu.PerCoreUsagePercent!);

        Assert.NotNull(sys.Memory);
        Assert.Null(sys.Memory!.TotalBytes);
        Assert.Equal(1024, sys.Memory.AvailableBytes);
        Assert.Null(sys.Memory.CommittedBytes);
        Assert.Null(sys.Memory.PagesPerSec);

        Assert.Equal("C:", sys.Disks![0].DriveLetter);
        Assert.Null(sys.Disks[0].AvgDiskSecPerTransfer);
        // Second disk has all fields invalid/null, so it is dropped
        Assert.Single(sys.Disks);

        Assert.NotNull(sys.Os);
        Assert.Null(sys.Os!.InstallDate);
        Assert.Equal(DetailLimits.MaxRecentHotfixes, sys.Os.RecentHotfixes!.Length);
        Assert.All(sys.Os.RecentHotfixes, hf => Assert.StartsWith("KB", hf.KbId));

        Assert.NotNull(sys.BugCheck);
        Assert.Equal("0x000000EF", sys.BugCheck!.LastBugCheckCode);
    }

    [Fact]
    public void Project_ProbeAliases_AllowsOnlySafePredefinedAliasesAndRejectsScanTargets()
    {
        var input = new List<string>
        {
            "corp-dns",
            "CORP-DNS", // duplicate case-insensitive
            "gw_health.1",
            "10.0.0.1",
            "192.168.1.0/24",
            "::1",
            "https://internal.corp/health",
            "db.local:5432",
            "*.corp.local",
            "a,b",
            "bad alias",
            "../etc/passwd",
            "",
            new string('x', DetailLimits.MaxProbeAliasLength + 10),
        };

        for (var i = 0; i < DetailLimits.MaxProbeAliases + 5; i++)
        {
            input.Add($"probe-{i}");
        }

        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Connectivity,
            ProbeAliases = input.ToArray(),
        };

        var projected = DetailPolicy.Project(details, DiagnosticScopes.Connectivity);
        Assert.NotNull(projected?.ProbeAliases);
        Assert.Equal(DetailLimits.MaxProbeAliases, projected!.ProbeAliases!.Length);
        Assert.Equal("corp-dns", projected.ProbeAliases[0]);
        Assert.Equal("gw_health.1", projected.ProbeAliases[1]);
        Assert.DoesNotContain(projected.ProbeAliases, a => a.Contains('/') || a.Contains(':') || a.Contains('*') || a == "10.0.0.1");

        // When only invalid targets exist, ProbeAliases must be null (not empty array)
        var onlyInvalid = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Connectivity,
            ProbeAliases = ["10.0.0.1", "10.0.0.0/24", "*.local", "host:443"],
        };
        var projectedInvalid = DetailPolicy.Project(onlyInvalid, DiagnosticScopes.Connectivity);
        Assert.NotNull(projectedInvalid);
        Assert.Null(projectedInvalid!.ProbeAliases);
    }

    #endregion

    #region Helpers

    private const DiagnosticScopes AllKnownScopes =
        DiagnosticScopes.Identity |
        DiagnosticScopes.Events |
        DiagnosticScopes.Network |
        DiagnosticScopes.SystemInfo |
        DiagnosticScopes.Refresh |
        DiagnosticScopes.Connectivity |
        DiagnosticScopes.SecurityEvents |
        DiagnosticScopes.ProcessArguments;

    private static DiagnosticDetails CreateFullSampleDetails()
    {
        var now = new DateTimeOffset(2026, 12, 22, 6, 0, 0, TimeSpan.Zero);
        return new DiagnosticDetails
        {
            Scopes = AllKnownScopes,
            DomainName = "corp.local",
            LastBootTime = now.AddHours(-12),
            Events =
            [
                new DiagnosticEvent("System", 101, now, "Service Control Manager", "Error", 7031, "Service restarted"),
            ],
            EventsTruncated = false,
            Network = new NetworkDetails
            {
                Adapters =
                [
                    new NetworkAdapterDetail
                    {
                        Name = "Ethernet",
                        InterfaceIndex = 4,
                        Status = "Up",
                        LinkSpeedMbps = 1000,
                        MacAddress = "AA-BB-CC-DD-EE-FF",
                        Ipv4Address = "10.0.0.10",
                        SubnetMask = "255.255.255.0",
                        DefaultGateway = "10.0.0.1",
                        DnsServers = ["10.0.0.53"],
                        DhcpEnabled = true,
                        Mtu = 1500,
                    },
                ],
            },
            SystemInfo = new SystemDetails
            {
                Processes =
                [
                    new ProcessDetail { Pid = 100, Name = "svchost", CpuPercent = 1.5, WorkingSetBytes = 4096, StartTime = now.AddHours(-10) },
                ],
            },
            ProbeAliases = ["corp-dns"],
        };
    }

    private static SystemOverview CreateSampleOverview(DiagnosticDetails? details)
    {
        return new SystemOverview
        {
            DeviceId = "dev-123",
            ComputerName = OverviewField<string>.FromValue("TEST-HOST"),
            WindowsVersion = OverviewField<string>.FromValue("11"),
            WindowsBuild = OverviewField<string>.FromValue("26200.10251"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(12)),
            ClientVersion = "0.2.0-beta.3",
            CollectedAtUtc = DateTimeOffset.UtcNow,
            Details = details,
        };
    }

    private static void AssertValidUtf16(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            if (char.IsHighSurrogate(value[i]))
            {
                Assert.True(i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]), "Orphaned high surrogate detected.");
                i++;
            }
            else
            {
                Assert.False(char.IsLowSurrogate(value[i]), "Orphaned low surrogate detected.");
            }
        }

        var roundTrip = Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(value));
        Assert.Equal(value, roundTrip);
    }

    private static Type RequireType(string shortName)
    {
        var type = CoreAssembly.GetType($"{OverviewNamespace}.{shortName}");
        Assert.NotNull(type);
        return type!;
    }

    private static void AssertParameterlessInitRecord(Type type)
    {
        Assert.True(type.IsSealed, $"{type.Name} should be sealed.");
        Assert.NotNull(type.GetConstructor(Type.EmptyTypes));
        Assert.NotNull(type.GetMethod("<Clone>$", BindingFlags.Public | BindingFlags.Instance));

        foreach (var prop in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            AssertInitOnly(prop);
        }
    }

    private static Type AssertArrayElementInitRecord(Type ownerType, string propertyName)
    {
        var prop = ownerType.GetProperty(propertyName, BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(prop);
        AssertInitOnly(prop!);
        Assert.True(prop!.PropertyType.IsArray, $"{ownerType.Name}.{propertyName} should be an array.");
        var elementType = prop.PropertyType.GetElementType()!;
        AssertParameterlessInitRecord(elementType);
        return elementType;
    }

    private static void AssertProperty(Type type, string name, Type expectedType)
    {
        var prop = type.GetProperty(name, BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(prop);
        Assert.Equal(expectedType, prop!.PropertyType);
        AssertInitOnly(prop);
    }

    private static void AssertInitOnly(PropertyInfo prop)
    {
        Assert.NotNull(prop.SetMethod);
        var modifiers = prop.SetMethod!.ReturnParameter.GetRequiredCustomModifiers();
        Assert.Contains(typeof(IsExternalInit), modifiers);
    }

    #endregion
}
