using System.Buffers.Binary;
using System.Net;
using System.Security;
using System.Text;
using System.Text.Json;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Security;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

/// <summary>
/// Cross-platform synthetic tests for v0.2.0 optional read-only Windows 11 diagnostics summary
/// and protocol v3 framing. Never accesses real machine metrics or event logs.
/// </summary>
public sealed class DiagnosticsCollectionTests
{
    [Fact]
    public async Task AuthorizedOverviewCollector_DefaultDisabled_NeverCollectsDiagnosticsAndLeavesNull()
    {
        var clock = new TestTimeProvider();
        var baseCollector = new SyntheticOverviewCollector(computerName: "BASIC-ONLY-PC", clientVersion: "0.2.0", timeProvider: clock);
        var dataSource = new SyntheticDiagnosticsDataSource();
        using var diagCollector = new BoundedDiagnosticsCollector(dataSource, timeProvider: clock);
        var overviewCollector = new AuthorizedSystemOverviewCollector(baseCollector, diagCollector);

        var overview = await overviewCollector.CollectAsync("dev-basic-01", CancellationToken.None);

        Assert.Equal("BASIC-ONLY-PC", overview.ComputerName.Value);
        Assert.Null(overview.Diagnostics);
        Assert.Equal(0, dataSource.TotalProbeCalls);
    }

    [Fact]
    public async Task AuthorizedOverviewCollector_WhenAuthorized_CollectsAllBoundedReadOnlySections()
    {
        var clock = new TestTimeProvider();
        var baseCollector = new SyntheticOverviewCollector(computerName: "DIAG-AUTH-PC", clientVersion: "0.2.0", timeProvider: clock);
        var dataSource = new SyntheticDiagnosticsDataSource();
        using var diagCollector = new BoundedDiagnosticsCollector(dataSource, timeProvider: clock);
        var overviewCollector = new AuthorizedSystemOverviewCollector(baseCollector, diagCollector, includeDiagnostics: true);

        var overview = await overviewCollector.CollectAsync("dev-diag-01", CancellationToken.None);

        Assert.NotNull(overview.Diagnostics);
        var d = overview.Diagnostics;
        Assert.Equal(clock.GetUtcNow(), d.CollectedAtUtc);

        Assert.True(d.CpuUsage.IsAvailable);
        Assert.Equal(37.5, d.CpuUsage.Value!.UsagePercent);
        Assert.Equal(250, d.CpuUsage.Value.SampleDurationMs);

        Assert.True(d.PhysicalMemory.IsAvailable);
        Assert.Equal(32L * 1024 * 1024 * 1024, d.PhysicalMemory.Value!.TotalBytes);
        Assert.Equal(12L * 1024 * 1024 * 1024, d.PhysicalMemory.Value.AvailableBytes);

        Assert.True(d.SystemDrive.IsAvailable);
        Assert.Equal(512L * 1024 * 1024 * 1024, d.SystemDrive.Value!.TotalBytes);
        Assert.Equal(128L * 1024 * 1024 * 1024, d.SystemDrive.Value.AvailableBytes);

        Assert.True(d.Processes.IsAvailable);
        Assert.Equal(142, d.Processes.Value!.ProcessCount);
        Assert.Equal(5, d.Processes.Value.TopMemoryWorkingSets.Count);
        Assert.Equal(new[] { 1, 2, 3, 4, 5 }, d.Processes.Value.TopMemoryWorkingSets.Select(p => p.Rank).ToArray());
        Assert.True(d.Processes.Value.Truncated);

        Assert.True(d.Services.IsAvailable);
        Assert.Equal(90, d.Services.Value!.RunningCount);
        Assert.Equal(110, d.Services.Value.StoppedCount);
        Assert.Equal(202, d.Services.Value.TotalCount);

        Assert.True(d.NetworkInterfaces.IsAvailable);
        Assert.Equal(4, d.NetworkInterfaces.Value!.TotalCount);
        Assert.Equal(2, d.NetworkInterfaces.Value.OperationalUpCount);

        Assert.True(d.SystemEvents.IsAvailable);
        Assert.Equal(24, d.SystemEvents.Value!.LookbackHours);
        Assert.Equal(1, d.SystemEvents.Value.CriticalCount);
        Assert.Equal(4, d.SystemEvents.Value.ErrorCount);
        Assert.Equal(12, d.SystemEvents.Value.WarningCount);
        Assert.False(d.SystemEvents.Value.Truncated);

        Assert.True(d.ApplicationEvents.IsAvailable);
        Assert.Equal(0, d.ApplicationEvents.Value!.CriticalCount);
        Assert.Equal(3, d.ApplicationEvents.Value.ErrorCount);
        Assert.Equal(8, d.ApplicationEvents.Value.WarningCount);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_SupportsCancellationBeforeAndDuringCollection()
    {
        var dataSource = new SyntheticDiagnosticsDataSource();
        using var collector = new BoundedDiagnosticsCollector(dataSource);

        using var preCancelled = new CancellationTokenSource();
        preCancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => collector.CollectAsync(preCancelled.Token));
        Assert.Equal(0, dataSource.TotalProbeCalls);

        using var midCancelCts = new CancellationTokenSource();
        var slowDataSource = new SyntheticDiagnosticsDataSource
        {
            CpuHandler = async (_, ct) =>
            {
                midCancelCts.Cancel();
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                return OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(10, 250));
            },
        };
        using var collector2 = new BoundedDiagnosticsCollector(slowDataSource);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => collector2.CollectAsync(midCancelCts.Token));
        Assert.Equal(1, slowDataSource.TotalProbeCalls);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_IndividualFieldFailuresReturnNullAndStatus_NotFakeZero()
    {
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            CpuHandler = (_, _) => throw new TimeoutException("CPU sample timed out"),
            MemoryHandler = _ => Task.FromResult(OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(0, 0))),
            DriveHandler = _ => throw new SecurityException("Policy blocked disk query"),
            ServicesHandler = _ => throw new UnauthorizedAccessException("SCManager denied"),
            EventLogHandler = (channel, _, _, _, _) =>
                channel == "System"
                    ? throw new InvalidOperationException("Channel corrupted")
                    : Task.FromResult(OverviewField<EventLogChannelSummary?>.FromValue(
                        new EventLogChannelSummary(24, 0, 2, 5, [new EventIdCount(1000, 2)], 7, false))),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource);
        var summary = await collector.CollectAsync(CancellationToken.None);

        Assert.False(summary.CpuUsage.IsAvailable);
        Assert.Null(summary.CpuUsage.Value);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.CpuUsage.Status);

        Assert.False(summary.PhysicalMemory.IsAvailable);
        Assert.Null(summary.PhysicalMemory.Value);
        Assert.Equal(FieldAvailabilityStatus.Unavailable, summary.PhysicalMemory.Status);

        Assert.False(summary.SystemDrive.IsAvailable);
        Assert.Null(summary.SystemDrive.Value);
        Assert.Equal(FieldAvailabilityStatus.RestrictedByPolicy, summary.SystemDrive.Status);

        Assert.False(summary.Services.IsAvailable);
        Assert.Null(summary.Services.Value);
        Assert.Equal(FieldAvailabilityStatus.InsufficientPermissions, summary.Services.Status);

        Assert.False(summary.SystemEvents.IsAvailable);
        Assert.Null(summary.SystemEvents.Value);
        Assert.Equal(FieldAvailabilityStatus.UnknownError, summary.SystemEvents.Status);

        // Sibling fields remain available
        Assert.True(summary.Processes.IsAvailable);
        Assert.True(summary.NetworkInterfaces.IsAvailable);
        Assert.True(summary.ApplicationEvents.IsAvailable);
        Assert.Equal(2, summary.ApplicationEvents.Value!.ErrorCount);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_EnforcesConcurrencyLimit()
    {
        var active = 0;
        var maxObservedConcurrency = 0;
        var cpuCalls = 0;
        var firstCpuEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstCpu = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var dataSource = new SyntheticDiagnosticsDataSource
        {
            CpuHandler = async (_, ct) =>
            {
                var callNumber = Interlocked.Increment(ref cpuCalls);
                var current = Interlocked.Increment(ref active);
                try
                {
                    int prev;
                    do
                    {
                        prev = Volatile.Read(ref maxObservedConcurrency);
                    }
                    while (current > prev && Interlocked.CompareExchange(ref maxObservedConcurrency, current, prev) != prev);

                    if (callNumber == 1)
                    {
                        firstCpuEntered.TrySetResult();
                        await releaseFirstCpu.Task.WaitAsync(ct);
                    }

                    return OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(25.0, 80));
                }
                finally
                {
                    Interlocked.Decrement(ref active);
                }
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            SectionTimeout = TimeSpan.FromSeconds(5),
            OverallTimeout = TimeSpan.FromSeconds(10),
            MaxConcurrentCollections = 1,
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options);
        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        try
        {
            var t1 = collector.CollectAsync(testCts.Token);
            await firstCpuEntered.Task.WaitAsync(testCts.Token);

            var t2 = collector.CollectAsync(testCts.Token);

            Assert.Equal(1, Volatile.Read(ref cpuCalls));
            Assert.Equal(1, Volatile.Read(ref active));
            Assert.Equal(1, Volatile.Read(ref maxObservedConcurrency));
            Assert.False(t2.IsCompleted);

            releaseFirstCpu.TrySetResult();

            var results = await Task.WhenAll(t1, t2).WaitAsync(testCts.Token);

            Assert.Equal(1, Volatile.Read(ref maxObservedConcurrency));
            Assert.Equal(2, Volatile.Read(ref cpuCalls));
            Assert.Equal(0, Volatile.Read(ref active));
            foreach (var summary in results)
            {
                Assert.True(summary.CpuUsage.IsAvailable);
                Assert.Equal(25.0, summary.CpuUsage.Value!.UsagePercent);
                Assert.True(summary.PhysicalMemory.IsAvailable);
                Assert.True(summary.Services.IsAvailable);
                Assert.True(summary.NetworkInterfaces.IsAvailable);
                Assert.True(summary.ApplicationEvents.IsAvailable);
            }
        }
        finally
        {
            releaseFirstCpu.TrySetResult();
        }
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_EnforcesAsyncSectionTimeoutWithoutExhaustingOverallBudget()
    {
        var servicesEntered = 0;
        var servicesCancelled = 0;
        var servicesCancelledTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var dataSource = new SyntheticDiagnosticsDataSource
        {
            ServicesHandler = async ct =>
            {
                Interlocked.Increment(ref servicesEntered);
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                    return OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(10, 5, 5, 0));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    Interlocked.Increment(ref servicesCancelled);
                    servicesCancelledTcs.TrySetResult();
                    throw;
                }
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            SectionTimeout = TimeSpan.FromMilliseconds(200),
            OverallTimeout = TimeSpan.FromSeconds(5),
            MaxConcurrentCollections = 1,
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options);
        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var summary = await collector.CollectAsync(testCts.Token).WaitAsync(testCts.Token);
        await servicesCancelledTcs.Task.WaitAsync(testCts.Token);

        Assert.False(testCts.IsCancellationRequested);
        Assert.Equal(1, Volatile.Read(ref servicesEntered));
        Assert.Equal(1, Volatile.Read(ref servicesCancelled));

        Assert.True(summary.CpuUsage.IsAvailable);
        Assert.False(summary.Services.IsAvailable);
        Assert.Null(summary.Services.Value);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.Services.Status);
        Assert.Equal("Diagnostics.ServicesTimedOut", summary.Services.SafeReasonCode);
        Assert.True(summary.NetworkInterfaces.IsAvailable);
        Assert.True(summary.SystemEvents.IsAvailable);
        Assert.True(summary.ApplicationEvents.IsAvailable);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_EnforcesTopLimitsTruncationAndPayloadSizeCap()
    {
        var oversizedProcesses = Enumerable.Range(1, 20)
            .Select(i => new RankedProcessMemoryEntry(i, i * 100L * 1024 * 1024))
            .ToArray();
        var oversizedEventIds = Enumerable.Range(1, 40)
            .Select(i => new EventIdCount(1000 + i, i))
            .ToArray();

        var dataSource = new SyntheticDiagnosticsDataSource
        {
            ProcessesHandler = (_, _) => Task.FromResult(
                OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(200, oversizedProcesses, Truncated: false))),
            EventLogHandler = (_, _, _, _, _) => Task.FromResult(
                OverviewField<EventLogChannelSummary?>.FromValue(
                    new EventLogChannelSummary(24, 5, 95, 400, oversizedEventIds, 500, Truncated: false))),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource);
        var summary = await collector.CollectAsync(CancellationToken.None);

        // Top memory processes strictly capped at 5, sorted descending, ranks 1..5, marked truncated
        Assert.True(summary.Processes.IsAvailable);
        var procs = summary.Processes.Value!;
        Assert.Equal(DiagnosticsLimits.MaxTopMemoryProcesses, procs.TopMemoryWorkingSets.Count);
        Assert.Equal(new[] { 1, 2, 3, 4, 5 }, procs.TopMemoryWorkingSets.Select(p => p.Rank).ToArray());
        Assert.Equal(20L * 100 * 1024 * 1024, procs.TopMemoryWorkingSets[0].WorkingSetBytes);
        Assert.True(procs.Truncated);

        // Event IDs strictly capped at 10, sorted by count descending, marked truncated
        Assert.True(summary.SystemEvents.IsAvailable);
        var sysEvents = summary.SystemEvents.Value!;
        Assert.Equal(DiagnosticsLimits.MaxTopEventIdsPerChannel, sysEvents.TopEventIds.Count);
        Assert.Equal(1040, sysEvents.TopEventIds[0].EventId);
        Assert.Equal(40, sysEvents.TopEventIds[0].Count);
        Assert.True(sysEvents.Truncated);

        // Serialized payload fits well below both MaxDiagnosticsPayloadBytes and ProtocolConstants.MaxMessageBytes
        var bytes = JsonSerializer.SerializeToUtf8Bytes(summary);
        Assert.True(bytes.Length <= DiagnosticsLimits.MaxDiagnosticsPayloadBytes);
        Assert.True(bytes.Length < ProtocolConstants.MaxMessageBytes);

        // Tight payload cap triggers graceful bounding instead of exceeding MaxPayloadBytes
        using var tinyCapCollector = new BoundedDiagnosticsCollector(
            dataSource,
            new DiagnosticsCollectionOptions { MaxPayloadBytes = 900 });
        var tinySummary = await tinyCapCollector.CollectAsync(CancellationToken.None);
        var tinyBytes = JsonSerializer.SerializeToUtf8Bytes(tinySummary);
        Assert.True(tinyBytes.Length <= 900);
    }

    [Fact]
    public async Task ProtocolV3_FramingRoundTripsOverviewWithAndWithoutDiagnostics_AndRejectsV1V2()
    {
        Assert.Equal(4, ProtocolConstants.CurrentVersion);

        var clock = new TestTimeProvider();
        var dataSource = new SyntheticDiagnosticsDataSource();
        using var diagCollector = new BoundedDiagnosticsCollector(dataSource, timeProvider: clock);
        var diagSummary = await diagCollector.CollectAsync(CancellationToken.None);

        var baseOverview = await new SyntheticOverviewCollector("WIRE-V3-PC", clientVersion: "0.2.0", timeProvider: clock)
            .CollectAsync("dev-v3-1", CancellationToken.None);

        // 1. Round-trip with Diagnostics == null
        var basicEnvelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(0, baseOverview));
        Assert.Equal(4, basicEnvelope.Version);

        await using (var ms = new MemoryStream())
        {
            await BoundedMessageFramer.WriteEnvelopeAsync(ms, basicEnvelope, TimeSpan.FromSeconds(2), CancellationToken.None);
            ms.Position = 0;
            var read = await BoundedMessageFramer.ReadEnvelopeAsync(ms, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.NotNull(read);
            var payload = BoundedMessageFramer.DeserializePayload<OverviewSnapshotPayload>(read);
            Assert.Null(payload.Overview.Diagnostics);
        }

        // 2. Round-trip with Diagnostics populated
        var extendedOverview = baseOverview with { Diagnostics = diagSummary };
        var extendedEnvelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(1, extendedOverview));

        await using (var ms = new MemoryStream())
        {
            await BoundedMessageFramer.WriteEnvelopeAsync(ms, extendedEnvelope, TimeSpan.FromSeconds(2), CancellationToken.None);
            ms.Position = 0;
            var read = await BoundedMessageFramer.ReadEnvelopeAsync(ms, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.NotNull(read);
            var payload = BoundedMessageFramer.DeserializePayload<OverviewSnapshotPayload>(read);
            Assert.NotNull(payload.Overview.Diagnostics);
            Assert.Equal(37.5, payload.Overview.Diagnostics.CpuUsage.Value!.UsagePercent);
            Assert.Equal(5, payload.Overview.Diagnostics.Processes.Value!.TopMemoryWorkingSets.Count);
        }

        // 3. Reject legacy v1, v2, and v3 frames
        foreach (var legacyVersion in new[] { 1, 2, 3 })
        {
            var json = $$$"""{"Version":{{{legacyVersion}}},"Type":1,"Payload":{"ClientVersion":"0.1.2"}}""";
            var utf8 = Encoding.UTF8.GetBytes(json);
            var frame = new byte[ProtocolConstants.LengthPrefixBytes + utf8.Length];
            BinaryPrimitives.WriteInt32BigEndian(frame, utf8.Length);
            Buffer.BlockCopy(utf8, 0, frame, ProtocolConstants.LengthPrefixBytes, utf8.Length);

            await using var stream = new MemoryStream(frame);
            var ex = await Assert.ThrowsAsync<ProtocolException>(
                () => BoundedMessageFramer.ReadEnvelopeAsync(stream, TimeSpan.FromSeconds(2), CancellationToken.None));
            Assert.Equal(SafeErrorCategory.ProtocolViolation, ex.ErrorCategory);
        }
    }

    [Fact]
    public async Task LoopbackMtls_AuthorizedDiagnosticsOnlyCollectedAfterApprovalAndOnManualRefresh()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var dataSource = new SyntheticDiagnosticsDataSource();
        using var diagCollector = new BoundedDiagnosticsCollector(dataSource, timeProvider: clock);
        var baseCollector = new SyntheticOverviewCollector("TLS-DIAG-PC", clientVersion: "0.2.0", timeProvider: clock);
        var authorizedCollector = new AuthorizedSystemOverviewCollector(baseCollector, diagCollector, includeDiagnostics: true);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0",
                PinStore = pinStore,
            },
            authorizedCollector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();

        var pending = await pendingTask;
        // Zero collection before server approval
        Assert.Equal(0, baseCollector.InvocationCount);
        Assert.Equal(0, dataSource.TotalProbeCalls);

        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(auth.Succeeded);
        Assert.Equal(1, baseCollector.InvocationCount);
        Assert.True(dataSource.TotalProbeCalls > 0);

        var session = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(session?.LatestOverview?.Diagnostics);
        Assert.Equal(37.5, session.LatestOverview.Diagnostics.CpuUsage.Value!.UsagePercent);

        var callsAfterInitial = dataSource.TotalProbeCalls;
        Assert.True(await server.RequestOverviewRefreshAsync(auth.SessionId!));
        Assert.Equal(2, baseCollector.InvocationCount);
        Assert.True(dataSource.TotalProbeCalls > callsAfterInitial);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_OverallTimeBudgetStopsRemainingSectionsWithoutCallingProbes()
    {
        var clock = new MonotonicFakeTimeProvider();
        var driveCalled = 0;
        var networkCalled = 0;
        var eventLogCalled = 0;
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            CpuHandler = (_, _) =>
            {
                clock.Advance(TimeSpan.FromMilliseconds(120));
                return Task.FromResult(OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(20.0, 120)));
            },
            MemoryHandler = _ =>
            {
                clock.Advance(TimeSpan.FromMilliseconds(120));
                return Task.FromResult(OverviewField<PhysicalMemorySummary?>.FromValue(
                    new PhysicalMemorySummary(16L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024)));
            },
            DriveHandler = _ =>
            {
                Interlocked.Increment(ref driveCalled);
                return Task.FromResult(OverviewField<SystemDriveSummary?>.FromValue(
                    new SystemDriveSummary(512L * 1024 * 1024 * 1024, 128L * 1024 * 1024 * 1024)));
            },
            NetworkHandler = _ =>
            {
                Interlocked.Increment(ref networkCalled);
                return Task.FromResult(OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(2, 1)));
            },
            EventLogHandler = (_, _, _, _, _) =>
            {
                Interlocked.Increment(ref eventLogCalled);
                return Task.FromResult(OverviewField<EventLogChannelSummary?>.FromValue(
                    new EventLogChannelSummary(24, 0, 0, 0, Array.Empty<EventIdCount>(), 0, false)));
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            OverallTimeout = TimeSpan.FromMilliseconds(160),
            SectionTimeout = TimeSpan.FromMilliseconds(140),
            CpuSampleDuration = TimeSpan.FromMilliseconds(50),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options, clock);
        var summary = await collector.CollectAsync(CancellationToken.None);

        Assert.True(summary.CpuUsage.IsAvailable);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.PhysicalMemory.Status);
        Assert.Null(summary.PhysicalMemory.Value);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.SystemDrive.Status);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.NetworkInterfaces.Status);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.SystemEvents.Status);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.ApplicationEvents.Status);
        Assert.Null(summary.NetworkInterfaces.Value);
        Assert.Null(summary.SystemEvents.Value);
        Assert.Equal(0, driveCalled);
        Assert.Equal(0, networkCalled);
        Assert.Equal(0, eventLogCalled);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_OverallCappedTimeoutAndSubMillisecondRemaining_NeverLaunchesNextProbe()
    {
        // Simulates CancelAfter flooring 39.6ms -> 39ms so elapsed is 159.4ms (< 160ms) when capped section times out.
        var clock = new MonotonicFakeTimeProvider();
        var driveCalled = 0;
        var networkCalled = 0;
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            CpuHandler = (_, _) =>
            {
                clock.Advance(TimeSpan.FromTicks((long)(120.4 * TimeSpan.TicksPerMillisecond)));
                return Task.FromResult(OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(15.0, 120)));
            },
            MemoryHandler = _ =>
            {
                clock.Advance(TimeSpan.FromMilliseconds(39));
                throw new OperationCanceledException("Simulated CancelAfter floored timer firing slightly before 160ms");
            },
            DriveHandler = _ =>
            {
                Interlocked.Increment(ref driveCalled);
                return Task.FromResult(OverviewField<SystemDriveSummary?>.FromValue(
                    new SystemDriveSummary(512L * 1024 * 1024 * 1024, 128L * 1024 * 1024 * 1024)));
            },
            NetworkHandler = _ =>
            {
                Interlocked.Increment(ref networkCalled);
                return Task.FromResult(OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(2, 1)));
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            OverallTimeout = TimeSpan.FromMilliseconds(160),
            SectionTimeout = TimeSpan.FromMilliseconds(140),
            CpuSampleDuration = TimeSpan.FromMilliseconds(50),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options, clock);
        var summary = await collector.CollectAsync(CancellationToken.None);

        Assert.True(summary.CpuUsage.IsAvailable);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.PhysicalMemory.Status);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.SystemDrive.Status);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.NetworkInterfaces.Status);
        Assert.Equal(0, driveCalled);
        Assert.Equal(0, networkCalled);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_SynchronousSectionTimeout_ReturnsTimedOutWithoutBlockingNextSections()
    {
        var clock = new MonotonicFakeTimeProvider();
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            ServicesHandler = _ =>
            {
                clock.Advance(TimeSpan.FromMilliseconds(150));
                return Task.FromResult(OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(100, 60, 40, 0)));
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            OverallTimeout = TimeSpan.FromSeconds(2),
            SectionTimeout = TimeSpan.FromMilliseconds(100),
            CpuSampleDuration = TimeSpan.FromMilliseconds(50),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options, clock);
        var summary = await collector.CollectAsync(CancellationToken.None);

        Assert.True(summary.CpuUsage.IsAvailable);
        Assert.False(summary.Services.IsAvailable);
        Assert.Null(summary.Services.Value);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.Services.Status);
        Assert.True(summary.NetworkInterfaces.IsAvailable);
        Assert.True(summary.SystemEvents.IsAvailable);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_CallerCancellationTakesPriorityOverSynchronousTimeout()
    {
        var clock = new MonotonicFakeTimeProvider();
        using var callerCts = new CancellationTokenSource();
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            EventLogHandler = (channel, _, _, _, _) =>
            {
                if (channel == "Application")
                {
                    clock.Advance(TimeSpan.FromMilliseconds(500));
                    callerCts.Cancel();
                }

                return Task.FromResult(OverviewField<EventLogChannelSummary?>.FromValue(
                    new EventLogChannelSummary(24, 0, 0, 0, Array.Empty<EventIdCount>(), 0, false)));
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            OverallTimeout = TimeSpan.FromMilliseconds(160),
            SectionTimeout = TimeSpan.FromMilliseconds(100),
            CpuSampleDuration = TimeSpan.FromMilliseconds(50),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options, clock);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => collector.CollectAsync(callerCts.Token));
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_ProbeEarlyTimeoutUnderOverallCap_DoesNotSkipRemainingProbes()
    {
        var clock = new MonotonicFakeTimeProvider();
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            CpuHandler = (_, _) =>
            {
                // Remaining overall budget becomes 110ms (<= SectionTimeout 140ms -> cappedByOverallBudget = true).
                clock.Advance(TimeSpan.FromMilliseconds(50));
                return Task.FromResult(OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(18.0, 50)));
            },
            MemoryHandler = _ =>
            {
                // Probe throws its own TimeoutException early (after 5ms) with 105ms overall budget still left.
                clock.Advance(TimeSpan.FromMilliseconds(5));
                throw new TimeoutException("Probe-internal timeout before budget token fired");
            },
        };

        var options = new DiagnosticsCollectionOptions
        {
            OverallTimeout = TimeSpan.FromMilliseconds(160),
            SectionTimeout = TimeSpan.FromMilliseconds(140),
            CpuSampleDuration = TimeSpan.FromMilliseconds(50),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource, options, clock);
        var summary = await collector.CollectAsync(CancellationToken.None);

        Assert.True(summary.CpuUsage.IsAvailable);
        Assert.Equal(FieldAvailabilityStatus.TimedOut, summary.PhysicalMemory.Status);
        Assert.True(summary.SystemDrive.IsAvailable);
        Assert.True(summary.NetworkInterfaces.IsAvailable);
        Assert.True(summary.SystemEvents.IsAvailable);
    }

    [Fact]
    public async Task LoopbackMtls_BasicClientNeverExpandsScope_OnConnectAndManualRefresh()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
            },
            timeProvider: clock);

        await server.StartAsync();
        Assert.NotNull(server.BoundEndPoint);

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint.Port, pki.ServerFingerprintHex);

        var dataSource = new SyntheticDiagnosticsDataSource();
        using var diagCollector = new BoundedDiagnosticsCollector(dataSource, timeProvider: clock);
        var baseCollector = new SyntheticOverviewCollector("BASIC-TLS-PC", clientVersion: "0.2.0", timeProvider: clock);
        var basicOnlyCollector = new AuthorizedSystemOverviewCollector(baseCollector, diagCollector, includeDiagnostics: false);

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0",
                PinStore = pinStore,
            },
            basicOnlyCollector,
            clock);

        var auth = await EphemeralTestPki.ConnectAndApproveAsync(server, client);
        Assert.True(auth.Succeeded);

        var session = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(session?.LatestOverview);
        Assert.Null(session.LatestOverview.Diagnostics);
        Assert.Equal(0, dataSource.TotalProbeCalls);

        Assert.True(await server.RequestOverviewRefreshAsync(auth.SessionId!));
        var refreshedSession = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(refreshedSession?.LatestOverview);
        Assert.Null(refreshedSession.LatestOverview.Diagnostics);
        Assert.Equal(0, dataSource.TotalProbeCalls);
    }

    [Fact]
    public async Task SystemDiagnosticsSummary_JsonSchemaExcludesSensitiveFieldsAndFitsWireBudget()
    {
        var clock = new TestTimeProvider();
        var dataSource = new SyntheticDiagnosticsDataSource();
        using var diagCollector = new BoundedDiagnosticsCollector(dataSource, timeProvider: clock);
        var summary = await diagCollector.CollectAsync(CancellationToken.None);

        var json = JsonSerializer.Serialize(summary);
        Assert.DoesNotContain("ProcessName", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CommandLine", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("IpAddress", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("MacAddress", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Ssid", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ProviderName", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SourceName", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Message", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Xml", json, StringComparison.OrdinalIgnoreCase);
        Assert.True(Encoding.UTF8.GetByteCount(json) < DiagnosticsLimits.MaxDiagnosticsPayloadBytes);
    }

    [Fact]
    public void EventLogChannelAggregator_RenderFailureOrInvalidLevel_ConsumesLimitAndReturnsUnavailableNeverFakeZero()
    {
        // 1. Render failure on first fetched event -> consumes limit, returns Unavailable (never 0 events)
        var renderFailAgg = new EventLogChannelAggregator("System", 24, maxEventsToInspect: 10, maxTopEventIds: 5);
        Assert.False(renderFailAgg.TryAddFetchedEvent(new RenderedEventRecord(RenderSucceeded: false, EventId: -1, Level: 0)));
        Assert.Equal(1, renderFailAgg.InspectedCount);
        var renderFailResult = renderFailAgg.BuildResult();
        Assert.False(renderFailResult.IsAvailable);
        Assert.Null(renderFailResult.Value);
        Assert.Equal(FieldAvailabilityStatus.Unavailable, renderFailResult.Status);
        Assert.Equal("Diagnostics.SystemEventsRenderFailed", renderFailResult.SafeReasonCode);

        // 2. Render failure after valid events -> still returns Unavailable (no misleading partial/zero summary)
        var partialFailAgg = new EventLogChannelAggregator("Application", 24, maxEventsToInspect: 10, maxTopEventIds: 5);
        Assert.True(partialFailAgg.TryAddFetchedEvent(new RenderedEventRecord(RenderSucceeded: true, EventId: 1000, Level: 2)));
        Assert.False(partialFailAgg.TryAddFetchedEvent(new RenderedEventRecord(RenderSucceeded: false, EventId: -1, Level: 0)));
        Assert.Equal(2, partialFailAgg.InspectedCount);
        var partialFailResult = partialFailAgg.BuildResult();
        Assert.False(partialFailResult.IsAvailable);
        Assert.Null(partialFailResult.Value);
        Assert.Equal(FieldAvailabilityStatus.Unavailable, partialFailResult.Status);

        // 3. Invalid level (e.g., 4 / Informational or 0) -> consumes limit and returns Unavailable
        var badLevelAgg = new EventLogChannelAggregator("System", 24, maxEventsToInspect: 10, maxTopEventIds: 5);
        Assert.False(badLevelAgg.TryAddFetchedEvent(new RenderedEventRecord(RenderSucceeded: true, EventId: 7036, Level: 4)));
        Assert.Equal(1, badLevelAgg.InspectedCount);
        var badLevelResult = badLevelAgg.BuildResult();
        Assert.False(badLevelResult.IsAvailable);
        Assert.Null(badLevelResult.Value);
        Assert.Equal(FieldAvailabilityStatus.Unavailable, badLevelResult.Status);
        Assert.Equal("Diagnostics.SystemEventsInvalidLevel", badLevelResult.SafeReasonCode);

        // 4. Legitimate empty channel -> Available with 0/0/0 and Truncated == false
        var emptyAgg = new EventLogChannelAggregator("System", 24, maxEventsToInspect: 10, maxTopEventIds: 5);
        var emptyResult = emptyAgg.BuildResult();
        Assert.True(emptyResult.IsAvailable);
        Assert.Equal(0, emptyResult.Value!.CriticalCount);
        Assert.Equal(0, emptyResult.Value.ErrorCount);
        Assert.Equal(0, emptyResult.Value.WarningCount);
        Assert.Equal(0, emptyResult.Value.InspectedEventCount);
        Assert.False(emptyResult.Value.Truncated);

        // 5. Hitting cap + sentinel event -> marks Truncated == true
        var capAgg = new EventLogChannelAggregator("System", 24, maxEventsToInspect: 2, maxTopEventIds: 5);
        Assert.True(capAgg.TryAddFetchedEvent(new RenderedEventRecord(true, 100, 2)));
        Assert.True(capAgg.TryAddFetchedEvent(new RenderedEventRecord(true, 100, 3)));
        Assert.False(capAgg.TryAddFetchedEvent(new RenderedEventRecord(true, 101, 2)));
        var capResult = capAgg.BuildResult();
        Assert.True(capResult.IsAvailable);
        Assert.Equal(2, capResult.Value!.InspectedEventCount);
        Assert.True(capResult.Value.Truncated);
    }

    [Fact]
    public async Task BoundedDiagnosticsCollector_RejectsInconsistentEventLogZeroCountsWhenEventsInspected()
    {
        var dataSource = new SyntheticDiagnosticsDataSource
        {
            EventLogHandler = (_, _, _, _, _) => Task.FromResult(
                OverviewField<EventLogChannelSummary?>.FromValue(
                    new EventLogChannelSummary(24, 0, 0, 0, Array.Empty<EventIdCount>(), InspectedEventCount: 5, Truncated: false))),
        };

        using var collector = new BoundedDiagnosticsCollector(dataSource);
        var summary = await collector.CollectAsync(CancellationToken.None);

        Assert.False(summary.SystemEvents.IsAvailable);
        Assert.Null(summary.SystemEvents.Value);
        Assert.Equal(FieldAvailabilityStatus.Unavailable, summary.SystemEvents.Status);
        Assert.Equal("Diagnostics.EventLogInconsistent", summary.SystemEvents.SafeReasonCode);
    }

    [Fact]
    public void ProcessWorkingSetAggregator_MarksIncompleteOnReadFailure_AndUnavailableWhenAllFail()
    {
        // 1. Even with <= 5 processes, a single working-set read failure marks Truncated == true
        var partialAgg = new ProcessWorkingSetAggregator(totalProcessCount: 3, maxTopWorkingSets: 5, scanLimitExceeded: false);
        partialAgg.RecordWorkingSetReadSuccess(100L * 1024 * 1024);
        partialAgg.RecordWorkingSetReadFailure();
        partialAgg.RecordWorkingSetReadSuccess(200L * 1024 * 1024);

        var partialResult = partialAgg.BuildResult();
        Assert.True(partialResult.IsAvailable);
        Assert.Equal(3, partialResult.Value!.ProcessCount);
        Assert.Equal(2, partialResult.Value.TopMemoryWorkingSets.Count);
        Assert.True(partialResult.Value.Truncated);

        // 2. When ALL working-set reads fail, returns Unavailable instead of misleading empty list
        var allFailAgg = new ProcessWorkingSetAggregator(totalProcessCount: 4, maxTopWorkingSets: 5, scanLimitExceeded: false);
        allFailAgg.RecordWorkingSetReadFailure();
        allFailAgg.RecordWorkingSetReadFailure();
        allFailAgg.RecordWorkingSetReadFailure();
        allFailAgg.RecordWorkingSetReadFailure();

        var allFailResult = allFailAgg.BuildResult();
        Assert.False(allFailResult.IsAvailable);
        Assert.Null(allFailResult.Value);
        Assert.Equal(FieldAvailabilityStatus.InsufficientPermissions, allFailResult.Status);
    }

    private sealed class MonotonicFakeTimeProvider : TimeProvider
    {
        private readonly DateTimeOffset _startUtc = new(2026, 12, 21, 6, 0, 0, TimeSpan.Zero);
        private long _elapsedTicks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Volatile.Read(ref _elapsedTicks);

        public override DateTimeOffset GetUtcNow() => _startUtc.AddTicks(Volatile.Read(ref _elapsedTicks));

        public void Advance(TimeSpan delta)
        {
            if (delta < TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(delta));
            }

            Interlocked.Add(ref _elapsedTicks, delta.Ticks);
        }
    }

    private sealed class SyntheticDiagnosticsDataSource : IDiagnosticsDataSource
    {
        private int _totalCalls;

        public int TotalProbeCalls => Volatile.Read(ref _totalCalls);

        public Func<TimeSpan, CancellationToken, Task<OverviewField<CpuUsageSummary?>>>? CpuHandler { get; init; }
        public Func<CancellationToken, Task<OverviewField<PhysicalMemorySummary?>>>? MemoryHandler { get; init; }
        public Func<CancellationToken, Task<OverviewField<SystemDriveSummary?>>>? DriveHandler { get; init; }
        public Func<int, CancellationToken, Task<OverviewField<ProcessSummary?>>>? ProcessesHandler { get; init; }
        public Func<CancellationToken, Task<OverviewField<ServiceSummary?>>>? ServicesHandler { get; init; }
        public Func<CancellationToken, Task<OverviewField<NetworkInterfaceSummary?>>>? NetworkHandler { get; init; }
        public Func<string, int, int, int, CancellationToken, Task<OverviewField<EventLogChannelSummary?>>>? EventLogHandler { get; init; }

        public Task<OverviewField<CpuUsageSummary?>> ReadCpuUsageAsync(TimeSpan sampleDuration, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (CpuHandler is not null)
            {
                return CpuHandler(sampleDuration, cancellationToken);
            }

            return Task.FromResult(OverviewField<CpuUsageSummary?>.FromValue(
                new CpuUsageSummary(37.5, (int)Math.Max(1, sampleDuration.TotalMilliseconds))));
        }

        public Task<OverviewField<PhysicalMemorySummary?>> ReadPhysicalMemoryAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (MemoryHandler is not null)
            {
                return MemoryHandler(cancellationToken);
            }

            return Task.FromResult(OverviewField<PhysicalMemorySummary?>.FromValue(
                new PhysicalMemorySummary(32L * 1024 * 1024 * 1024, 12L * 1024 * 1024 * 1024)));
        }

        public Task<OverviewField<SystemDriveSummary?>> ReadSystemDriveAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (DriveHandler is not null)
            {
                return DriveHandler(cancellationToken);
            }

            return Task.FromResult(OverviewField<SystemDriveSummary?>.FromValue(
                new SystemDriveSummary(512L * 1024 * 1024 * 1024, 128L * 1024 * 1024 * 1024)));
        }

        public Task<OverviewField<ProcessSummary?>> ReadProcessesAsync(int maxTopWorkingSets, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (ProcessesHandler is not null)
            {
                return ProcessesHandler(maxTopWorkingSets, cancellationToken);
            }

            var top = new[]
            {
                new RankedProcessMemoryEntry(1, 900L * 1024 * 1024),
                new RankedProcessMemoryEntry(2, 700L * 1024 * 1024),
                new RankedProcessMemoryEntry(3, 500L * 1024 * 1024),
                new RankedProcessMemoryEntry(4, 300L * 1024 * 1024),
                new RankedProcessMemoryEntry(5, 200L * 1024 * 1024),
            };
            return Task.FromResult(OverviewField<ProcessSummary?>.FromValue(
                new ProcessSummary(142, top, Truncated: true)));
        }

        public Task<OverviewField<ServiceSummary?>> ReadServicesAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (ServicesHandler is not null)
            {
                return ServicesHandler(cancellationToken);
            }

            return Task.FromResult(OverviewField<ServiceSummary?>.FromValue(
                new ServiceSummary(202, 90, 110, 2)));
        }

        public Task<OverviewField<NetworkInterfaceSummary?>> ReadNetworkInterfacesAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (NetworkHandler is not null)
            {
                return NetworkHandler(cancellationToken);
            }

            return Task.FromResult(OverviewField<NetworkInterfaceSummary?>.FromValue(
                new NetworkInterfaceSummary(4, 2)));
        }

        public Task<OverviewField<EventLogChannelSummary?>> ReadEventLogChannelAsync(
            string channelName,
            int lookbackHours,
            int maxEventsToInspect,
            int maxTopEventIds,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _totalCalls);
            if (EventLogHandler is not null)
            {
                return EventLogHandler(channelName, lookbackHours, maxEventsToInspect, maxTopEventIds, cancellationToken);
            }

            return channelName == "System"
                ? Task.FromResult(OverviewField<EventLogChannelSummary?>.FromValue(
                    new EventLogChannelSummary(
                        lookbackHours,
                        CriticalCount: 1,
                        ErrorCount: 4,
                        WarningCount: 12,
                        TopEventIds: [new EventIdCount(7031, 4), new EventIdCount(10016, 3)],
                        InspectedEventCount: 17,
                        Truncated: false)))
                : Task.FromResult(OverviewField<EventLogChannelSummary?>.FromValue(
                    new EventLogChannelSummary(
                        lookbackHours,
                        CriticalCount: 0,
                        ErrorCount: 3,
                        WarningCount: 8,
                        TopEventIds: [new EventIdCount(1000, 3), new EventIdCount(1002, 2)],
                        InspectedEventCount: 11,
                        Truncated: false)));
        }
    }
}
