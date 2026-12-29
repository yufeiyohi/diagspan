using System.Net;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Security;
using DiagSpan.Core.Transport;

namespace DiagSpan.Central.LoadTest;

public static class SelfTests
{
    private const string ValidHexPin =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private const string ValidColonPin =
        "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF";

    public static async Task<int> RunAsync(CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        var passed = 0;

        void Assert(bool condition, string name)
        {
            if (condition)
            {
                passed++;
            }
            else
            {
                failures.Add(name);
            }
        }

        // 1. CLI invalid arguments rejected
        string[][] invalidCases =
        [
            [],
            ["8443"],
            ["8443", "5"],
            ["8443", "5", ValidHexPin, "extra"],
            ["localhost", "8443", "5", ValidHexPin],
            ["0", "5", ValidHexPin],
            ["-1", "5", ValidHexPin],
            ["65536", "5", ValidHexPin],
            ["abc", "5", ValidHexPin],
            ["8443", "0", ValidHexPin],
            ["8443", "-3", ValidHexPin],
            ["8443", "51", ValidHexPin],
            ["8443", "ten", ValidHexPin],
            ["8443", "5", ""],
            ["8443", "5", "not-a-sha256-pin"],
            ["8443", "5", "0123456789abcdef"],
            ["8443", "5", "zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
            ["8443", "5", "012:345:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"]
        ];

        for (var i = 0; i < invalidCases.Length; i++)
        {
            var ok = CliParser.TryParse(invalidCases[i], out var cfg, out var err);
            Assert(!ok && cfg is null && !string.IsNullOrWhiteSpace(err), $"invalid-cli-case-{i}");
        }

        // 2. CLI valid arguments accepted (raw hex & colon-formatted hex)
        var rawOk = CliParser.TryParse(["9443", "25", ValidHexPin.ToUpperInvariant()], out var rawCfg, out _);
        Assert(
            rawOk
            && rawCfg is not null
            && rawCfg.Port == 9443
            && rawCfg.ClientCount == 25
            && rawCfg.ServerSpkiPinHex == ValidHexPin
            && LoadTestConfig.TargetHost == "localhost"
            && LoadTestConfig.ClientVersion == "0.2.0",
            "valid-cli-raw-hex");

        var colonOk = CliParser.TryParse(["1", "1", ValidColonPin], out var colonCfg, out _);
        Assert(
            colonOk
            && colonCfg is not null
            && colonCfg.Port == 1
            && colonCfg.ClientCount == 1
            && colonCfg.ServerSpkiPinHex == ValidHexPin,
            "valid-cli-colon-hex-min-bounds");

        var maxOk = CliParser.TryParse(["65535", "50", ValidHexPin], out var maxCfg, out _);
        Assert(
            maxOk
            && maxCfg is not null
            && maxCfg.Port == 65535
            && maxCfg.ClientCount == 50,
            "valid-cli-max-bounds");

        // 3. Synthetic overview collector produces deterministic unique synthetic data (no live host data)
        try
        {
            var c1 = new SyntheticSystemOverviewCollector(1);
            var c2 = new SyntheticSystemOverviewCollector(2);
            var ov1 = await c1.CollectAsync("dev-test-1", cancellationToken).ConfigureAwait(false);
            var ov2 = await c2.CollectAsync("dev-test-2", cancellationToken).ConfigureAwait(false);

            Assert(ov1.ComputerName.Value == "LOADTEST-001", "synthetic-name-1");
            Assert(ov2.ComputerName.Value == "LOADTEST-002", "synthetic-name-2");
            Assert(ov1.ClientVersion == "0.2.0", "synthetic-version");
            Assert(ov1.Diagnostics is not null, "synthetic-diagnostics-summary");
            Assert(
                ov1.Details is not null
                && ov1.Details.SystemInfo is not null
                && ov1.Details.Network is not null
                && ov1.Details.Events is { Length: > 0 }
                && !ov1.Details.Scopes.HasFlag(DiagnosticScopes.SecurityEvents)
                && !ov1.Details.Scopes.HasFlag(DiagnosticScopes.ProcessArguments)
                && !ov1.Details.Scopes.HasFlag(DiagnosticScopes.Connectivity),
                "synthetic-details-representative-and-safe");
        }
        catch (Exception ex)
        {
            failures.Add($"synthetic-collector-exception:{ex.GetType().Name}");
        }

        // 4. Loopback end-to-end smoke check: wave connect + independent approve -> READY 2 -> reconnect -> OFFLINE -> connect (same identities, no re-approval) -> READY 2 -> stop
        try
        {
            await RunLoopbackSmokeAsync(Assert, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            failures.Add($"loopback-smoke-exception:{ex.GetType().Name}");
        }

        // 5. Nonzero exit when approval is rejected
        try
        {
            await RunRejectedApprovalSmokeAsync(Assert, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            failures.Add($"rejected-approval-exception:{ex.GetType().Name}");
        }

        Console.WriteLine($"SELF_TEST passed={passed} failed={failures.Count}");
        foreach (var f in failures)
        {
            Console.Error.WriteLine($"FAIL: {f}");
        }

        return failures.Count == 0 ? 0 : 1;
    }

    private static async Task RunLoopbackSmokeAsync(
        Action<bool, string> assert,
        CancellationToken cancellationToken)
    {
        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("localhost");
        await using var server = new DiagSpanTlsServer(new DiagSpanServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            ServerCertificate = serverCert,
        });

        var approvedRequestIds = new HashSet<string>(StringComparer.Ordinal);
        var approveSync = new object();

        server.PendingApprovalsChanged += () =>
        {
            foreach (var pending in server.SessionManager.GetPendingApprovals())
            {
                bool shouldApprove;
                lock (approveSync)
                {
                    shouldApprove = approvedRequestIds.Add(pending.RequestId);
                }

                if (shouldApprove)
                {
                    _ = server.ApprovePendingRequestAsync(pending.RequestId, cancellationToken);
                }
            }
        };

        await server.StartAsync(cancellationToken).ConfigureAwait(false);
        var boundPort = server.BoundEndPoint!.Port;

        var config = new LoadTestConfig(boundPort, 2, server.ServerFingerprintHex);
        var stdoutLines = new List<string>();
        string[]? firstConnectedKeys = null;
        string[]? reconnectedKeys = null;
        var stdinStep = 0;

        var exitCode = await LoadTestDriver.RunAsync(
            config,
            readLineAsync: _ =>
            {
                stdinStep++;
                if (stdinStep == 1)
                {
                    firstConnectedKeys = server.SessionManager.GetVisibleSessions()
                        .Select(s => s.ClientKeyId)
                        .OrderBy(k => k, StringComparer.Ordinal)
                        .ToArray();
                    return Task.FromResult<string?>("reconnect");
                }

                if (stdinStep == 2)
                {
                    return Task.FromResult<string?>("connect");
                }

                reconnectedKeys = server.SessionManager.GetVisibleSessions()
                    .Select(s => s.ClientKeyId)
                    .OrderBy(k => k, StringComparer.Ordinal)
                    .ToArray();
                return Task.FromResult<string?>("stop");
            },
            writeLine: line => stdoutLines.Add(line),
            writeError: _ => { },
            cancellationToken: cancellationToken).ConfigureAwait(false);

        int approvalCount;
        lock (approveSync)
        {
            approvalCount = approvedRequestIds.Count;
        }

        assert(exitCode == 0, "loopback-driver-exit-0");
        assert(
            stdoutLines.SequenceEqual(["READY 2", "OFFLINE", "READY 2"]),
            $"loopback-stdout-protocol:{string.Join("|", stdoutLines)}");
        assert(approvalCount == 2, $"loopback-no-reapproval-needed:{approvalCount}");
        assert(
            firstConnectedKeys is { Length: 2 }
            && reconnectedKeys is { Length: 2 }
            && firstConnectedKeys.SequenceEqual(reconnectedKeys),
            "loopback-same-identities-reconnected");

        await server.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task RunRejectedApprovalSmokeAsync(
        Action<bool, string> assert,
        CancellationToken cancellationToken)
    {
        using var serverCert = SelfSignedIdentityFactory.CreateEphemeralServerCertificate("localhost");
        await using var server = new DiagSpanTlsServer(new DiagSpanServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            ServerCertificate = serverCert,
        });

        server.PendingApprovalsChanged += () =>
        {
            foreach (var pending in server.SessionManager.GetPendingApprovals())
            {
                _ = server.RejectPendingRequestAsync(pending.RequestId, cancellationToken);
            }
        };

        await server.StartAsync(cancellationToken).ConfigureAwait(false);
        var boundPort = server.BoundEndPoint!.Port;

        var config = new LoadTestConfig(boundPort, 1, server.ServerFingerprintHex);
        var stdoutLines = new List<string>();
        var stderrLines = new List<string>();

        var exitCode = await LoadTestDriver.RunAsync(
            config,
            readLineAsync: _ => Task.FromResult<string?>("stop"),
            writeLine: line => stdoutLines.Add(line),
            writeError: line => stderrLines.Add(line),
            cancellationToken: cancellationToken).ConfigureAwait(false);

        assert(exitCode != 0, "rejected-approval-nonzero-exit");
        assert(stdoutLines.Count == 0, "rejected-approval-no-ready-line");
        assert(stderrLines.Count > 0, "rejected-approval-error-reported");

        await server.StopAsync(cancellationToken).ConfigureAwait(false);
    }
}
