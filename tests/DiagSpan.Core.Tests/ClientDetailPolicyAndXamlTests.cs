using System.Net;
using System.Xml.Linq;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class ClientDetailPolicyAndXamlTests
{
    [Fact]
    public async Task DefaultUnauthorized_RejectsAllChecksWithoutOutboundExecution()
    {
        Assert.Equal(0, (int)DiagnosticScopes.None);

        var executor = new MockEndpointProbeExecutor();
        using var checker = new ApprovedEndpointChecker(endpoint: null, executor: executor);

        var results = await checker.CheckAsync(["service"], ["dns", "tcp", "icmp"], CancellationToken.None);

        Assert.NotEmpty(results);
        Assert.All(results, r =>
        {
            Assert.False(r.Success);
            Assert.Null(r.LatencyMs);
            Assert.Equal("ConnectivityNotAuthorized", r.ErrorCode);
        });
        Assert.Equal(0, executor.TotalCalls);
    }

    [Fact]
    public void ApprovedEndpoint_ValidatesExactDomainPrivateIpv4SinglePortAndSeparateSwitches()
    {
        // All method switches off by default -> rejected
        var noneEnabled = ApprovedEndpoint.TryCreate(
            allowDns: false,
            rawDomainName: "app.corp.internal",
            allowTcp: false,
            allowIcmp: false,
            rawPrivateIpv4: "192.168.10.20",
            rawTcpPort: "443");
        Assert.False(noneEnabled.IsValid);
        Assert.Equal(ApprovedEndpointValidationError.NoMethodEnabled, noneEnabled.Error);
        Assert.Null(noneEnabled.Endpoint);

        // Valid DNS only (does not require IP/port)
        var dnsOnly = ApprovedEndpoint.TryCreate(
            allowDns: true,
            rawDomainName: "App.Corp.Internal",
            allowTcp: false,
            allowIcmp: false,
            rawPrivateIpv4: null,
            rawTcpPort: null);
        Assert.True(dnsOnly.IsValid);
        Assert.NotNull(dnsOnly.Endpoint);
        Assert.Equal("app.corp.internal", dnsOnly.Endpoint.ExactDomainName);
        Assert.Null(dnsOnly.Endpoint.PrivateUnicastIpv4);
        Assert.Null(dnsOnly.Endpoint.TcpPort);

        // Rejects invalid DNS targets (IP literals, wildcards, schemes, paths, ports, single labels)
        foreach (var badDomain in new[]
        {
            null, "", "   ", "192.168.1.1", "*.corp.local", "https://app.corp.local",
            "app.corp.local/health", "app.corp.local:443", "localhost", "-bad.corp.local", "app.corp.123"
        })
        {
            var bad = ApprovedEndpoint.TryCreate(true, badDomain, false, false, null, null);
            Assert.False(bad.IsValid, $"Expected invalid domain: {badDomain}");
            Assert.Equal(ApprovedEndpointValidationError.InvalidDomainName, bad.Error);
        }

        // Valid TCP + ICMP with RFC1918 private unicast IPv4 and single fixed port
        foreach (var validIp in new[] { "10.0.1.5", "172.16.4.20", "172.31.255.254", "192.168.1.50" })
        {
            var valid = ApprovedEndpoint.TryCreate(false, null, true, true, validIp, "8443");
            Assert.True(valid.IsValid, $"Expected valid private IPv4: {validIp}");
            Assert.Equal(IPAddress.Parse(validIp), valid.Endpoint!.PrivateUnicastIpv4);
            Assert.Equal(8443, valid.Endpoint.TcpPort);
        }

        // Rejects public, loopback, link-local, CIDR, IPv6, broadcast, shorthand, or network boundary IPs
        foreach (var badIp in new[]
        {
            null, "", "8.8.8.8", "127.0.0.1", "169.254.1.10", "0.0.0.0", "255.255.255.255",
            "224.0.0.1", "192.168.1.0/24", "::1", "10.1", "172.15.0.1", "172.32.0.1",
            "10.0.0.0", "10.255.255.255", "192.168.0.0", "192.168.255.255"
        })
        {
            var bad = ApprovedEndpoint.TryCreate(false, null, false, true, badIp, null);
            Assert.False(bad.IsValid, $"Expected invalid private IPv4: {badIp}");
            Assert.Equal(ApprovedEndpointValidationError.InvalidPrivateIpv4, bad.Error);
        }

        // Rejects invalid/range/list TCP ports
        foreach (var badPort in new[] { null, "", "0", "-1", "65536", "80-443", "80,443", "http" })
        {
            var bad = ApprovedEndpoint.TryCreate(false, null, true, false, "192.168.1.50", badPort);
            Assert.False(bad.IsValid, $"Expected invalid TCP port: {badPort}");
            Assert.Equal(ApprovedEndpointValidationError.InvalidTcpPort, bad.Error);
        }
    }

    [Fact]
    public async Task ApprovedEndpointChecker_RejectsArbitraryTargetsBatchesAndUnauthorizedMethods_AndOnlyProbesLocalEndpoint()
    {
        var created = ApprovedEndpoint.TryCreate(
            allowDns: true,
            rawDomainName: "svc.corp.internal",
            allowTcp: true,
            allowIcmp: false,
            rawPrivateIpv4: "10.20.30.40",
            rawTcpPort: "443");
        Assert.True(created.IsValid);

        var executor = new MockEndpointProbeExecutor();
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 22, 8, 0, 0, TimeSpan.Zero));
        using var checker = new ApprovedEndpointChecker(created.Endpoint, executor, timeProvider: clock);

        // 1. Reject arbitrary IP, hostname, CIDR, wildcard, wrong alias, and batch target lists.
        foreach (var badTargets in new[]
        {
            Array.Empty<string>(),
            new[] { "10.20.30.40" },
            new[] { "svc.corp.internal" },
            new[] { "192.168.1.0/24" },
            new[] { "*" },
            new[] { "SERVICE" },
            new[] { "service", "other" },
        })
        {
            var rejected = await checker.CheckAsync(badTargets, ["dns"], CancellationToken.None);
            Assert.Single(rejected);
            Assert.False(rejected[0].Success);
            Assert.Null(rejected[0].LatencyMs);
            Assert.Equal("TargetNotAllowed", rejected[0].ErrorCode);
        }

        Assert.Equal(0, executor.TotalCalls);

        // 2. Reject disabled method (icmp) and unknown method (http) while running authorized dns + tcp ONLY on local values.
        var mixed = await checker.CheckAsync(["service"], ["dns", "tcp", "icmp", "http"], CancellationToken.None);
        Assert.Equal(4, mixed.Length);

        Assert.Equal("service", mixed[0].Target);
        Assert.Equal("dns", mixed[0].Method);
        Assert.True(mixed[0].Success);
        Assert.Equal(12, mixed[0].LatencyMs);

        Assert.Equal("service", mixed[1].Target);
        Assert.Equal("tcp", mixed[1].Method);
        Assert.True(mixed[1].Success);
        Assert.Equal(7, mixed[1].LatencyMs);

        Assert.Equal("icmp", mixed[2].Method);
        Assert.False(mixed[2].Success);
        Assert.Null(mixed[2].LatencyMs);
        Assert.Equal("MethodNotAuthorized", mixed[2].ErrorCode);

        Assert.False(mixed[3].Success);
        Assert.Null(mixed[3].LatencyMs);
        Assert.Equal("MethodNotAllowed", mixed[3].ErrorCode);

        Assert.Equal(1, executor.DnsCalls);
        Assert.Equal("svc.corp.internal", executor.LastDnsDomain);
        Assert.Equal(1, executor.TcpCalls);
        Assert.Equal(IPAddress.Parse("10.20.30.40"), executor.LastTcpIp);
        Assert.Equal(443, executor.LastTcpPort);
        Assert.Equal(0, executor.IcmpCalls);
    }

    [Fact]
    public async Task ApprovedEndpointChecker_EnforcesBoundedTimeoutAndLocalRateLimit()
    {
        var created = ApprovedEndpoint.TryCreate(
            allowDns: false,
            rawDomainName: null,
            allowTcp: true,
            allowIcmp: false,
            rawPrivateIpv4: "192.168.10.5",
            rawTcpPort: "443");
        Assert.True(created.IsValid);

        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 22, 8, 0, 0, TimeSpan.Zero));
        var executor = new MockEndpointProbeExecutor
        {
            TcpHandler = async (_, _, ct) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                return new EndpointProbeOutcome(true, 1, null);
            },
        };

        var options = new ApprovedEndpointCheckOptions
        {
            ProbeTimeout = TimeSpan.FromMilliseconds(200),
            MaxChecksPerWindow = 2,
            RateLimitWindow = TimeSpan.FromSeconds(60),
        };

        using var checker = new ApprovedEndpointChecker(created.Endpoint, executor, options, clock);

        // Call 1: times out cleanly with null latency (never 0).
        var first = await checker.CheckAsync(["service"], ["tcp"], CancellationToken.None);
        Assert.Single(first);
        Assert.False(first[0].Success);
        Assert.Null(first[0].LatencyMs);
        Assert.Equal("TimedOut", first[0].ErrorCode);

        // Call 2: fast success consumes remaining token in window.
        executor.TcpHandler = null;
        var second = await checker.CheckAsync(["service"], ["tcp"], CancellationToken.None);
        Assert.Single(second);
        Assert.True(second[0].Success);

        // Call 3 within same 60s window: rate limited without invoking executor.
        var callsBeforeRateLimit = executor.TotalCalls;
        var third = await checker.CheckAsync(["service"], ["tcp"], CancellationToken.None);
        Assert.Single(third);
        Assert.False(third[0].Success);
        Assert.Null(third[0].LatencyMs);
        Assert.Equal("RateLimited", third[0].ErrorCode);
        Assert.Equal(callsBeforeRateLimit, executor.TotalCalls);

        // Advancing clock past window permits next check.
        clock.Advance(TimeSpan.FromSeconds(61));
        var fourth = await checker.CheckAsync(["service"], ["tcp"], CancellationToken.None);
        Assert.Single(fourth);
        Assert.True(fourth[0].Success);
    }

    [Fact]
    public void ClientMainWindowXaml_HasAllSixOptionalDetailScopesUncheckedDisabledByDefaultAndBilingualResources()
    {
        var repoRoot = FindRepoRoot();
        var mainWindowPath = Path.Combine(repoRoot, "src", "DiagSpan.Client", "MainWindow.xaml");
        var enStringsPath = Path.Combine(repoRoot, "src", "DiagSpan.Client", "Resources", "Strings.en-US.xaml");
        var zhStringsPath = Path.Combine(repoRoot, "src", "DiagSpan.Client", "Resources", "Strings.zh-CN.xaml");

        var xamlDoc = XDocument.Load(mainWindowPath);
        XNamespace wpfn = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        XNamespace xns = "http://schemas.microsoft.com/winfx/2006/xaml";

        // Scrollable single-window layout preserved
        Assert.NotEmpty(xamlDoc.Descendants(wpfn + "ScrollViewer"));

        var checkBoxesByName = xamlDoc.Descendants(wpfn + "CheckBox")
            .Where(e => e.Attribute(xns + "Name") is not null)
            .ToDictionary(e => e.Attribute(xns + "Name")!.Value, e => e, StringComparer.Ordinal);

        // Per-session detail scopes, HTTP consent and connectivity switches must all exist, unchecked & disabled by default.
        var requiredCheckBoxes = new[]
        {
            "ScopeIdentityCheckBox",
            "ScopeEventsCheckBox",
            "ScopeSecurityEventsCheckBox",
            "ScopeProcessArgumentsCheckBox",
            "AllowLanHttpCheckBox",
            "ScopeNetworkCheckBox",
            "ScopeSystemInfoCheckBox",
            "ScopeRefreshCheckBox",
            "ScopeConnectivityCheckBox",
            "ConnectivityAllowDnsCheckBox",
            "ConnectivityAllowTcpCheckBox",
            "ConnectivityAllowIcmpCheckBox",
        };

        foreach (var name in requiredCheckBoxes)
        {
            Assert.True(checkBoxesByName.TryGetValue(name, out var cb), $"Missing CheckBox x:Name='{name}' in Client MainWindow.xaml");
            Assert.Equal("False", cb!.Attribute("IsChecked")?.Value);
            Assert.Equal("False", cb.Attribute("IsEnabled")?.Value);
        }

        // Local-only Connectivity destination inputs must exist and default disabled.
        var textBoxesByName = xamlDoc.Descendants(wpfn + "TextBox")
            .Where(e => e.Attribute(xns + "Name") is not null)
            .ToDictionary(e => e.Attribute(xns + "Name")!.Value, e => e, StringComparer.Ordinal);

        foreach (var tbName in new[] { "ConnectivityDomainTextBox", "ConnectivityPrivateIpTextBox", "ConnectivityTcpPortTextBox", "AdditionalChecksTextBox", "EventRulesTextBox" })
        {
            Assert.True(textBoxesByName.TryGetValue(tbName, out var tb), $"Missing TextBox x:Name='{tbName}' in Client MainWindow.xaml");
            Assert.Equal("False", tb!.Attribute("IsEnabled")?.Value);
        }

        // Verify all DynamicResource string keys referenced in MainWindow.xaml exist in BOTH en-US and zh-CN dictionaries.
        var enKeys = LoadResourceKeys(enStringsPath, xns);
        var zhKeys = LoadResourceKeys(zhStringsPath, xns);

        var referencedKeys = xamlDoc.Descendants()
            .SelectMany(e => e.Attributes())
            .Select(a => a.Value)
            .Where(v => v.StartsWith("{DynamicResource ", StringComparison.Ordinal) && v.EndsWith("}", StringComparison.Ordinal))
            .Select(v => v["{DynamicResource ".Length..^1].Trim())
            .Where(k => !k.EndsWith("Brush", StringComparison.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        Assert.NotEmpty(referencedKeys);
        foreach (var key in referencedKeys)
        {
            Assert.Contains(key, enKeys);
            Assert.Contains(key, zhKeys);
        }
    }

    private static HashSet<string> LoadResourceKeys(string path, XNamespace xns)
    {
        var doc = XDocument.Load(path);
        return doc.Root!
            .Elements()
            .Select(e => e.Attribute(xns + "Key")?.Value)
            .Where(k => !string.IsNullOrWhiteSpace(k))
            .Select(k => k!)
            .ToHashSet(StringComparer.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "DiagSpan.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate repository root containing DiagSpan.slnx.");
    }

    [Fact]
    public void InternalDiagnostic_AdditionalRedactionIsLiteralBoundedAndCannotDisableDefaults()
    {
        var rules = EventRedactionRules.Parse("team.alpha\nHQ-Lab");
        var value = rules.Apply("TEAM.ALPHA teamXalpha hq-lab password=sampleSensitiveValue");
        Assert.Contains("teamXalpha", value);
        Assert.DoesNotContain("TEAM.ALPHA", value);
        Assert.DoesNotContain("hq-lab", value);
        Assert.DoesNotContain("sampleSensitiveValue", value);
        Assert.Throws<ArgumentException>(() => EventRedactionRules.Parse(new string('x', 129)));
    }

    [Fact]
    public async Task InternalDiagnostic_AdditionalAliasesAreLocalAndShareTheRateLimit()
    {
        var first = ApprovedEndpoint.TryCreate(true, "one.corp.internal", false, false, null, null).Endpoint!;
        var executor = new MockEndpointProbeExecutor();
        var aliases = ApprovedServices.Parse(first, "backup|two.corp.internal||");
        using var checker = new ApprovedEndpointChecker(first, executor,
            new ApprovedEndpointCheckOptions { MaxChecksPerWindow = 1 }, services: aliases);
        Assert.True((await checker.CheckAsync(["backup"], ["dns"], default))[0].Success);
        Assert.Equal("two.corp.internal", executor.LastDnsDomain);
        Assert.Equal("RateLimited", (await checker.CheckAsync(["service"], ["dns"], default))[0].ErrorCode);
        Assert.Equal(1, executor.TotalCalls);
        Assert.Throws<ArgumentException>(() => ApprovedServices.Parse(first, "service|two.corp.internal||"));
        Assert.Throws<ArgumentException>(() => ApprovedServices.Parse(first, "backup|*.internal||"));
        Assert.Throws<ArgumentException>(() => ApprovedServices.Parse(first, "backup|two.corp.internal|10.0.0.1|443"));
    }

    private sealed class MockEndpointProbeExecutor : IEndpointProbeExecutor
    {
        private int _dnsCalls;
        private int _tcpCalls;
        private int _icmpCalls;

        public int DnsCalls => Volatile.Read(ref _dnsCalls);
        public int TcpCalls => Volatile.Read(ref _tcpCalls);
        public int IcmpCalls => Volatile.Read(ref _icmpCalls);
        public int TotalCalls => DnsCalls + TcpCalls + IcmpCalls;

        public string? LastDnsDomain { get; private set; }
        public IPAddress? LastTcpIp { get; private set; }
        public int LastTcpPort { get; private set; }
        public IPAddress? LastIcmpIp { get; private set; }

        public Func<IPAddress, int, CancellationToken, Task<EndpointProbeOutcome>>? TcpHandler { get; set; }

        public Task<EndpointProbeOutcome> CheckDnsAsync(string exactDomainName, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _dnsCalls);
            LastDnsDomain = exactDomainName;
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new EndpointProbeOutcome(true, 12, null));
        }

        public Task<EndpointProbeOutcome> CheckTcpAsync(IPAddress privateIpv4, int port, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _tcpCalls);
            LastTcpIp = privateIpv4;
            LastTcpPort = port;
            if (TcpHandler is not null)
            {
                return TcpHandler(privateIpv4, port, cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new EndpointProbeOutcome(true, 7, null));
        }

        public Task<EndpointProbeOutcome> CheckIcmpAsync(IPAddress privateIpv4, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _icmpCalls);
            LastIcmpIp = privateIpv4;
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(new EndpointProbeOutcome(true, 3, null));
        }
    }

    private sealed class ManualTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }
}
