using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DiagSpan.Core.Audit;
using DiagSpan.Core.Overview;
using DiagSpan.Core.Protocol;
using DiagSpan.Core.Security;
using DiagSpan.Core.Sessions;
using DiagSpan.Core.Storage;
using DiagSpan.Core.Tests.TestSupport;
using DiagSpan.Core.Transport;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class DetailTransportTests
{
    [Fact]
    public void ProtocolVersion_IsV4()
    {
        Assert.Equal(4, ProtocolConstants.CurrentVersion);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task ReadEnvelope_RejectsLegacyVersions_V1_V2_V3(int legacyVersion)
    {
        var envelope = new ProtocolEnvelope(
            legacyVersion,
            ProtocolMessageType.ConnectRequest,
            JsonSerializer.SerializeToElement(new ConnectRequestPayload("0.2.0-beta.3")));
        var body = JsonSerializer.SerializeToUtf8Bytes(envelope);
        var frame = new byte[ProtocolConstants.LengthPrefixBytes + body.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, ProtocolConstants.LengthPrefixBytes), body.Length);
        Buffer.BlockCopy(body, 0, frame, ProtocolConstants.LengthPrefixBytes, body.Length);

        using var ms = new MemoryStream(frame);
        var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
            BoundedMessageFramer.ReadEnvelopeAsync(ms, TimeSpan.FromSeconds(2), CancellationToken.None));

        Assert.Equal(SafeErrorCategory.ProtocolViolation, ex.ErrorCategory);
    }

    [Fact]
    public async Task WriteEnvelope_RejectsOversizedOverviewSnapshot()
    {
        var hugeComputerName = new string('A', ProtocolConstants.MaxMessageBytes + 1024);
        var overview = CreateBasicOverview("dev-oversized", hugeComputerName, DateTimeOffset.UtcNow);

        var envelope = BoundedMessageFramer.CreateEnvelope(
            ProtocolMessageType.OverviewSnapshot,
            new OverviewSnapshotPayload(1, overview));

        using var ms = new MemoryStream();
        var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
            BoundedMessageFramer.WriteEnvelopeAsync(ms, envelope, TimeSpan.FromSeconds(2), CancellationToken.None));

        Assert.Equal(SafeErrorCategory.MessageTooLarge, ex.ErrorCategory);
    }

    [Fact]
    public async Task ReadEnvelope_RejectsFrameExceedingMaxMessageBytes()
    {
        var frame = new byte[ProtocolConstants.LengthPrefixBytes];
        BinaryPrimitives.WriteInt32BigEndian(frame, ProtocolConstants.MaxMessageBytes + 1);

        using var ms = new MemoryStream(frame);
        var ex = await Assert.ThrowsAsync<ProtocolException>(() =>
            BoundedMessageFramer.ReadEnvelopeAsync(ms, TimeSpan.FromSeconds(2), CancellationToken.None));

        Assert.Equal(SafeErrorCategory.MessageTooLarge, ex.ErrorCategory);
    }

    [Fact]
    public async Task DetailsChunkCodec_SplitsLargeDetailsIntoBounded64KiBFrames_AndReassembles()
    {
        var largeDetails = CreateLargeDetails(eventCount: 150, messageLength: 1024);
        var (bounded, utf8Bytes, truncated) = DetailsChunkCodec.PrepareForWire(largeDetails);

        Assert.False(truncated);
        Assert.True(utf8Bytes.Length > ProtocolConstants.MaxMessageBytes);
        Assert.True(utf8Bytes.Length <= ProtocolConstants.MaxDetailsTotalBytes);

        var chunks = DetailsChunkCodec.CreateChunkEnvelopes("sess-abc123", refreshSequence: 3, utf8Bytes);
        Assert.True(chunks.Count >= 3);

        var assembler = new DetailsChunkAssembler("sess-abc123", new TestTimeProvider(), TimeSpan.FromSeconds(10));
        var completed = false;
        foreach (var env in chunks)
        {
            using var ms = new MemoryStream();
            await BoundedMessageFramer.WriteEnvelopeAsync(ms, env, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.True(ms.Length - ProtocolConstants.LengthPrefixBytes <= ProtocolConstants.MaxMessageBytes);

            ms.Position = 0;
            var readEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ms, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.NotNull(readEnv);
            Assert.Equal(ProtocolMessageType.DetailsChunk, readEnv.Type);

            var payload = BoundedMessageFramer.DeserializePayload<DetailsChunkPayload>(readEnv);
            completed = assembler.AcceptChunk(payload);
        }

        Assert.True(completed);
        Assert.True(assembler.TryTakeCompleted(3, out var assembled, out var totalBytes, out var failCategory));
        Assert.Equal(SafeErrorCategory.None, failCategory);
        Assert.Equal(utf8Bytes.Length, totalBytes);
        Assert.NotNull(assembled);
        Assert.Equal(bounded.Events!.Length, assembled.Events!.Length);
    }

    [Fact]
    public void DetailsChunkCodec_LocallyTruncatesAndMarks_WhenExceeding2MiB()
    {
        // Build > 2.4 MiB local DiagnosticDetails (trimmed by message cap first, marked EventsTruncated)
        var hugeDetails = CreateLargeDetails(eventCount: 1600, messageLength: 1600);
        var (bounded, utf8Bytes, locallyTruncated) = DetailsChunkCodec.PrepareForWire(hugeDetails);

        Assert.True(locallyTruncated);
        Assert.True(utf8Bytes.Length <= ProtocolConstants.MaxDetailsTotalBytes);
        Assert.True(bounded.EventsTruncated);
        Assert.NotNull(bounded.Events);
        Assert.True(
            bounded.Events.Length < hugeDetails.Events!.Length
            || bounded.Events.Any(e => (e.Message?.Length ?? 0) < 1600));

        // Build > 3 MiB even after 512-char message cap so event count itself must also be truncated
        var ultraHugeDetails = CreateLargeDetails(eventCount: 5000, messageLength: 600);
        var (bounded2, utf8Bytes2, locallyTruncated2) = DetailsChunkCodec.PrepareForWire(ultraHugeDetails);

        Assert.True(locallyTruncated2);
        Assert.True(utf8Bytes2.Length <= ProtocolConstants.MaxDetailsTotalBytes);
        Assert.True(bounded2.EventsTruncated);
        Assert.NotNull(bounded2.Events);
        Assert.True(bounded2.Events.Length < ultraHugeDetails.Events!.Length);
    }

    [Fact]
    public void DetailsChunkAssembler_RejectsOutOfOrder_Duplicate_CrossSession_Over2MiB_AndTimeout()
    {
        var clock = new TestTimeProvider(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));
        var details = CreateLargeDetails(eventCount: 90, messageLength: 1024);
        var (_, utf8Bytes, _) = DetailsChunkCodec.PrepareForWire(details);
        var chunks = DetailsChunkCodec.CreateChunkEnvelopes("sess-good", 1, utf8Bytes)
            .Select(BoundedMessageFramer.DeserializePayload<DetailsChunkPayload>)
            .ToArray();
        Assert.True(chunks.Length >= 2);

        // 1. Out-of-order starting chunk (index 1 before 0)
        var assembler1 = new DetailsChunkAssembler("sess-good", clock, TimeSpan.FromSeconds(5));
        var exOutOfOrder = Assert.Throws<ProtocolException>(() => assembler1.AcceptChunk(chunks[1]));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, exOutOfOrder.ErrorCategory);

        // 2. Duplicate chunk 0
        var assembler2 = new DetailsChunkAssembler("sess-good", clock, TimeSpan.FromSeconds(5));
        Assert.False(assembler2.AcceptChunk(chunks[0]));
        var exDup = Assert.Throws<ProtocolException>(() => assembler2.AcceptChunk(chunks[0]));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, exDup.ErrorCategory);

        // 3. Cross-session chunk
        var assembler3 = new DetailsChunkAssembler("sess-good", clock, TimeSpan.FromSeconds(5));
        var wrongSessionChunk = chunks[0] with { SessionId = "sess-other" };
        var exCross = Assert.Throws<ProtocolException>(() => assembler3.AcceptChunk(wrongSessionChunk));
        Assert.Equal(SafeErrorCategory.ProtocolViolation, exCross.ErrorCategory);

        // 4. Exceeding 2 MiB total bytes
        var assembler4 = new DetailsChunkAssembler("sess-good", clock, TimeSpan.FromSeconds(5));
        var oversizedChunk = chunks[0] with { TotalBytes = ProtocolConstants.MaxDetailsTotalBytes + 1 };
        var exOver = Assert.Throws<ProtocolException>(() => assembler4.AcceptChunk(oversizedChunk));
        Assert.Equal(SafeErrorCategory.MessageTooLarge, exOver.ErrorCategory);

        // 5. Assembly timeout
        var assembler5 = new DetailsChunkAssembler("sess-good", clock, TimeSpan.FromSeconds(5));
        Assert.False(assembler5.AcceptChunk(chunks[0]));
        clock.Advance(TimeSpan.FromSeconds(6));
        var exTimeout = Assert.Throws<ProtocolException>(() => assembler5.AcceptChunk(chunks[1]));
        Assert.Equal(SafeErrorCategory.Timeout, exTimeout.ErrorCategory);
    }

    [Fact]
    public void SessionManager_NeverPersistsDetailsInOfflineHistory_AndClearsOnOfflineEndExpireRevoke()
    {
        var clock = new TestTimeProvider(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        var sm = new SessionManager(
            store,
            new SessionOptions { SessionLifetime = TimeSpan.FromMinutes(10), DisconnectGracePeriod = TimeSpan.FromSeconds(30) },
            timeProvider: clock);

        const string keyId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        store.UpsertApprovedDevice(keyId, "HOST-A", "127.0.0.1", "0.2.0-beta.3", clock.GetUtcNow());

        var auth = sm.TryConnectTrusted(keyId, "127.0.0.1", "0.2.0-beta.3");
        Assert.True(auth.Succeeded);

        var overviewWithDetails = CreateBasicOverview(keyId, "HOST-A", clock.GetUtcNow()) with
        {
            Details = new DiagnosticDetails
            {
                Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Events,
                DomainName = "corp.local",
                Events = [new DiagnosticEvent("System", 1, clock.GetUtcNow(), "Service Control Manager", "Error", 7031, "Service stopped")],
            },
        };

        Assert.True(sm.TryUpdateOverview(auth.SessionId!, 0, overviewWithDetails));
        Assert.NotNull(sm.GetSession(auth.SessionId!)?.LatestOverview?.Details);

        // Temporarily offline immediately clears sensitive Details from session & managed devices
        Assert.True(sm.MarkTemporarilyOffline(auth.SessionId!));
        Assert.Null(sm.GetSession(auth.SessionId!)?.LatestOverview?.Details);
        var managedOffline = Assert.Single(sm.GetAllManagedDevices());
        Assert.NotNull(managedOffline.LatestOverview);
        Assert.Null(managedOffline.LatestOverview.Details);

        // Resume + re-populate Details, then EndSession -> Details must be stripped
        var resumed = sm.TryResume(keyId, auth.SessionId!, auth.ResumeToken!, "127.0.0.1");
        Assert.True(resumed.Succeeded);
        Assert.Equal(1, sm.GetSession(auth.SessionId!)!.ConnectionGeneration);
        Assert.True(sm.TryUpdateOverview(auth.SessionId!, 1, overviewWithDetails));
        Assert.NotNull(sm.GetSession(auth.SessionId!)?.LatestOverview?.Details);

        Assert.True(sm.EndSession(auth.SessionId!, SessionEndReason.ClientDisconnected));
        Assert.Null(sm.GetSession(auth.SessionId!)?.LatestOverview?.Details);
        var managedEnded = Assert.Single(sm.GetAllManagedDevices());
        Assert.NotNull(managedEnded.LatestOverview);
        Assert.Null(managedEnded.LatestOverview.Details);

        // New connection + expiration -> Details stripped
        var auth2 = sm.TryConnectTrusted(keyId, "127.0.0.1", "0.2.0-beta.3");
        Assert.True(auth2.Succeeded);
        Assert.True(sm.TryUpdateOverview(auth2.SessionId!, 0, overviewWithDetails));
        clock.Advance(TimeSpan.FromMinutes(11));
        sm.CleanupExpired();
        Assert.Null(sm.GetSession(auth2.SessionId!)?.LatestOverview?.Details);
        Assert.Null(Assert.Single(sm.GetAllManagedDevices()).LatestOverview?.Details);

        // New connection + RevokeAndDelete -> Details stripped
        var auth3 = sm.TryConnectTrusted(keyId, "127.0.0.1", "0.2.0-beta.3");
        Assert.True(auth3.Succeeded);
        Assert.True(sm.TryUpdateOverview(auth3.SessionId!, 0, overviewWithDetails));
        sm.RevokeAndDeleteDevice(keyId);
        Assert.Null(sm.GetSession(auth3.SessionId!)?.LatestOverview?.Details);
    }

    [Fact]
    public async Task LoopbackMtls_LargeDetailsChunkedUpload_AtomicallyAssociatedAndSanitized_WithoutAffectingOverview()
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

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var diagSummary = new SystemDiagnosticsSummary
        {
            CollectedAtUtc = clock.GetUtcNow(),
            CpuUsage = OverviewField<CpuUsageSummary?>.FromValue(new CpuUsageSummary(37.5, 250)),
            PhysicalMemory = OverviewField<PhysicalMemorySummary?>.FromValue(new PhysicalMemorySummary(16L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024)),
            SystemDrive = OverviewField<SystemDriveSummary?>.FromValue(new SystemDriveSummary(512L * 1024 * 1024 * 1024, 256L * 1024 * 1024 * 1024)),
            Processes = OverviewField<ProcessSummary?>.FromValue(new ProcessSummary(120, [new RankedProcessMemoryEntry(1, 512L * 1024 * 1024)], false)),
            Services = OverviewField<ServiceSummary?>.FromValue(new ServiceSummary(100, 80, 20, 0)),
            NetworkInterfaces = OverviewField<NetworkInterfaceSummary?>.FromValue(new NetworkInterfaceSummary(2, 1)),
            SystemEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 0, 1, 2, [new EventIdCount(4227, 2)], 10, false)),
            ApplicationEvents = OverviewField<EventLogChannelSummary?>.FromValue(new EventLogChannelSummary(24, 0, 0, 1, [], 5, false)),
        };

        var events = new List<DiagnosticEvent>
        {
            // Must be dropped by server sanitization (Security log prohibited)
            new("Security", 999, clock.GetUtcNow(), "Microsoft-Windows-Security-Auditing", "Information", 4624, "Logon secret"),
            // Must also be dropped by server sanitization (any non-System/Application log prohibited)
            new("Microsoft-Windows-PowerShell/Operational", 998, clock.GetUtcNow(), "Microsoft-Windows-PowerShell", "Information", 4104, "ScriptBlock secret"),
            new("Setup", 997, clock.GetUtcNow(), "Microsoft-Windows-Servicing", "Information", 2, "Setup entry"),
            // Must be redacted & length-capped <= 2048
            new("System", 1000, clock.GetUtcNow(), "NetBT", "Error", 4321,
                @"Failed auth Bearer supersecret123 accessing \\fileserver01\finance\payroll.xlsx for C:\Users\jdoe\doc.txt " + new string('X', 3000)),
        };
        for (var i = 0; i < 120; i++)
        {
            events.Add(new DiagnosticEvent("System", 2000 + i, clock.GetUtcNow(), "Tcpip", "Warning", 4227, new string('M', 900)));
        }

        var details = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Events | DiagnosticScopes.Network | DiagnosticScopes.SystemInfo | DiagnosticScopes.Connectivity,
            DomainName = "corp.internal",
            LastBootTime = clock.GetUtcNow().AddHours(-5),
            Events = events.ToArray(),
            Network = new NetworkDetails
            {
                Adapters = [new NetworkAdapterDetail { Name = "Ethernet0", InterfaceIndex = 1, Status = "Up", Ipv4Address = "10.1.2.3" }],
            },
            SystemInfo = new SystemDetails
            {
                Processes = [new ProcessDetail { Pid = 42, Name = "svchost", WorkingSetBytes = 1024 * 1024 }],
            },
            // Contains invalid IP, remote port, and >3 aliases; server must keep only first 3 safe aliases
            ProbeAliases = ["10.0.0.1", "gw:443", "gw-primary", "dns-core", "app-health", "extra-fourth"],
        };

        var collector = new ConfigurableTestCollector(
            "DETAIL-HOST",
            clock,
            _ => CreateBasicOverview("ignored", "DETAIL-HOST", clock.GetUtcNow()) with
            {
                Diagnostics = diagSummary,
                Details = details,
            });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();

        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);

        var session = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(session?.LatestOverview);
        // Classic overview & diagnostics summary unaffected
        Assert.Equal("DETAIL-HOST", session.LatestOverview.ComputerName.Value);
        Assert.NotNull(session.LatestOverview.Diagnostics);
        Assert.Equal(37.5, session.LatestOverview.Diagnostics.CpuUsage.Value!.UsagePercent);

        // Details atomically attached & sanitized
        var receivedDetails = session.LatestOverview.Details;
        Assert.NotNull(receivedDetails);
        Assert.Equal("corp.internal", receivedDetails.DomainName);
        Assert.NotNull(receivedDetails.Events);
        Assert.DoesNotContain(receivedDetails.Events, e => string.Equals(e.LogName, "Security", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(receivedDetails.Events, e => string.Equals(e.LogName, "Microsoft-Windows-PowerShell/Operational", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(receivedDetails.Events, e => string.Equals(e.LogName, "Setup", StringComparison.OrdinalIgnoreCase));
        Assert.All(receivedDetails.Events, e =>
            Assert.True(
                string.Equals(e.LogName, "System", StringComparison.OrdinalIgnoreCase)
                || string.Equals(e.LogName, "Application", StringComparison.OrdinalIgnoreCase),
                $"Unexpected non-System/Application log retained: {e.LogName}"));

        var redactedEvent = Assert.Single(receivedDetails.Events, e => e.EventRecordId == 1000);
        Assert.NotNull(redactedEvent.Message);
        Assert.True(redactedEvent.Message.Length <= 2048);
        Assert.DoesNotContain("supersecret123", redactedEvent.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("fileserver01", redactedEvent.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("jdoe", redactedEvent.Message, StringComparison.Ordinal);

        Assert.NotNull(receivedDetails.ProbeAliases);
        Assert.Equal(["gw-primary", "dns-core", "app-health"], receivedDetails.ProbeAliases);

        // Disconnect clears sensitive details from offline history while preserving classic overview
        await client.DisconnectAsync();
        await Task.Delay(100);
        var managed = Assert.Single(server.SessionManager.GetAllManagedDevices());
        Assert.NotNull(managed.LatestOverview);
        Assert.Equal("DETAIL-HOST", managed.LatestOverview.ComputerName.Value);
        Assert.Null(managed.LatestOverview.Details);
    }

    [Fact]
    public async Task LoopbackMtls_OversizedLocalDetails_TruncatedMarkedAndTransferredCleanly()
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

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var hugeDetails = CreateLargeDetails(eventCount: 1600, messageLength: 1600);
        var collector = new ConfigurableTestCollector(
            "HUGE-DETAIL-HOST",
            clock,
            _ => CreateBasicOverview("ignored", "HUGE-DETAIL-HOST", clock.GetUtcNow()) with { Details = hugeDetails });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();
        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));

        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(auth.Succeeded);

        var session = server.SessionManager.GetSession(auth.SessionId!);
        Assert.NotNull(session?.LatestOverview?.Details);
        Assert.True(session.LatestOverview.Details.EventsTruncated);
    }

    [Fact]
    public async Task LoopbackMtls_RefreshForMcp_EnforcesRefreshPermission_AndManualRefreshStillWorks()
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

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        // Case 1: Client WITHOUT Refresh permission
        var noRefreshCollector = new ConfigurableTestCollector(
            "NO-REFRESH-PC",
            clock,
            count => CreateBasicOverview("ignored", "NO-REFRESH-PC", clock.GetUtcNow().AddSeconds(count)) with
            {
                Details = new DiagnosticDetails { Scopes = DiagnosticScopes.Identity, DomainName = "no-refresh.local" },
            });

        await using (var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            noRefreshCollector,
            clock))
        {
            var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
            var connectTask = client.ConnectAsync();
            var pending = await pendingTask;
            Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
            var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(auth.Succeeded);
            Assert.Equal(1, noRefreshCollector.InvocationCount);

            var snap = server.SessionManager.GetSession(auth.SessionId!)!;
            var mcpRefreshed = await server.RefreshForMcpAsync(auth.SessionId!, snap.ConnectionGeneration, RequestJournal.NewId());
            Assert.False(mcpRefreshed);
            Assert.Equal(1, noRefreshCollector.InvocationCount);

            // Manual server UI refresh still works
            Assert.True(await server.RequestOverviewRefreshAsync(auth.SessionId!));
            Assert.Equal(2, noRefreshCollector.InvocationCount);
        }

        // Case 2: Client WITH Refresh permission
        var refreshCollector = new ConfigurableTestCollector(
            "REFRESH-PC",
            clock,
            count => CreateBasicOverview("ignored", "REFRESH-PC", clock.GetUtcNow().AddSeconds(count * 10)) with
            {
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Refresh,
                    DomainName = $"gen-{count}.local",
                },
            });

        await using (var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            refreshCollector,
            clock))
        {
            var auth = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(auth.Succeeded);
            Assert.Equal(1, refreshCollector.InvocationCount);

            var snapBefore = server.SessionManager.GetSession(auth.SessionId!)!;
            Assert.Equal("gen-1.local", snapBefore.LatestOverview?.Details?.DomainName);

            var mcpRefreshed = await server.RefreshForMcpAsync(auth.SessionId!, snapBefore.ConnectionGeneration, RequestJournal.NewId());
            Assert.True(mcpRefreshed);
            Assert.Equal(2, refreshCollector.InvocationCount);

            var snapAfter = server.SessionManager.GetSession(auth.SessionId!)!;
            Assert.Equal("gen-2.local", snapAfter.LatestOverview?.Details?.DomainName);
        }
    }

    [Fact]
    public async Task LoopbackMtls_ClientDirectlyRejectsMcpRefreshAndUnauthorizedProbe_OnWire()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", port, pki.ServerFingerprintHex);

        var collector = new ConfigurableTestCollector(
            "DIRECT-CLIENT-PC",
            clock,
            _ => CreateBasicOverview("ignored", "DIRECT-CLIENT-PC", clock.GetUtcNow()) with
            {
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Connectivity, // NO Refresh!
                    ProbeAliases = ["gw-local"],
                },
            });

        McpRefreshResponsePayload? refreshDeny = null;
        EndpointCheckResponsePayload? probeDenyIp = null;
        EndpointCheckResponsePayload? probeDenyPort = null;

        var rawServerTask = Task.Run(async () =>
        {
            using var tcp = await listener.AcceptTcpClientAsync();
            await using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = pki.ServerCert,
                ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            });

            // Complete v4 handshake
            var req = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.Equal(ProtocolMessageType.ConnectRequest, req!.Type);

            await BoundedMessageFramer.WriteEnvelopeAsync(
                ssl,
                BoundedMessageFramer.CreateEnvelope(
                    ProtocolMessageType.ConnectResponse,
                    new ConnectResponsePayload(true, "sess-direct-1", "resume-tok", clock.GetUtcNow().AddHours(1), SafeErrorCategory.None, string.Empty)),
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            var confirm = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.Equal(ProtocolMessageType.ConnectConfirm, confirm!.Type);

            await BoundedMessageFramer.WriteEnvelopeAsync(
                ssl,
                BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectReady, new ConnectReadyPayload("sess-direct-1")),
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            // Drain initial DetailsChunk + OverviewSnapshot(0) and ack
            while (true)
            {
                var env = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
                Assert.NotNull(env);
                if (env.Type == ProtocolMessageType.OverviewSnapshot)
                {
                    await BoundedMessageFramer.WriteEnvelopeAsync(
                        ssl,
                        BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.OverviewAck, new OverviewAckPayload(0, true)),
                        TimeSpan.FromSeconds(5),
                        CancellationToken.None);
                    break;
                }
            }

            // 1. Send McpRefreshRequest directly even though client did NOT grant Refresh
            await BoundedMessageFramer.WriteEnvelopeAsync(
                ssl,
                BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.McpRefreshRequest, new McpRefreshRequestPayload(1, "req-deny-refresh")),
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            var resp1 = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.NotNull(resp1);
            Assert.Equal(ProtocolMessageType.McpRefreshResponse, resp1.Type);
            refreshDeny = BoundedMessageFramer.DeserializePayload<McpRefreshResponsePayload>(resp1);

            // 2. Send EndpointCheckRequest with raw IP directly to client
            await BoundedMessageFramer.WriteEnvelopeAsync(
                ssl,
                BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.EndpointCheckRequest, new EndpointCheckRequestPayload("req-deny-ip", ["127.0.0.1"], ["ICMP"])),
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            var resp2 = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.NotNull(resp2);
            Assert.Equal(ProtocolMessageType.EndpointCheckResponse, resp2.Type);
            probeDenyIp = BoundedMessageFramer.DeserializePayload<EndpointCheckResponsePayload>(resp2);

            // 3. Send EndpointCheckRequest with remote port directly to client
            await BoundedMessageFramer.WriteEnvelopeAsync(
                ssl,
                BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.EndpointCheckRequest, new EndpointCheckRequestPayload("req-deny-port", ["gw-local:443"], ["TCP"])),
                TimeSpan.FromSeconds(5),
                CancellationToken.None);

            var resp3 = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.NotNull(resp3);
            Assert.Equal(ProtocolMessageType.EndpointCheckResponse, resp3.Type);
            probeDenyPort = BoundedMessageFramer.DeserializePayload<EndpointCheckResponsePayload>(resp3);
        });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var auth = await client.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);

        await rawServerTask.WaitAsync(TimeSpan.FromSeconds(10));

        Assert.NotNull(refreshDeny);
        Assert.False(refreshDeny.Accepted);
        Assert.Equal("REFRESH_NOT_AUTHORIZED", refreshDeny.ErrorCode);
        Assert.Equal(1, collector.InvocationCount); // Never re-collected!

        Assert.NotNull(probeDenyIp);
        Assert.False(probeDenyIp.Accepted);
        Assert.Equal("PROBE_NOT_AUTHORIZED", probeDenyIp.ErrorCode);

        Assert.NotNull(probeDenyPort);
        Assert.False(probeDenyPort.Accepted);
        Assert.Equal("PROBE_NOT_AUTHORIZED", probeDenyPort.ErrorCode);
        Assert.Equal(0, collector.ProbeInvocationCount); // Never probed!
    }

    [Fact]
    public async Task LoopbackMtls_CheckForMcp_Enforces3ApprovedAliases_RejectsArbitraryTargetsAndPorts_AndCancelsOnTimeout()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                SessionOptions = new SessionOptions { RequestTimeout = TimeSpan.FromSeconds(3) },
            },
            timeProvider: clock);
        await server.StartAsync();

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var probeCancelledTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var shouldHang = false;

        var collector = new ConfigurableTestCollector(
            "PROBE-HOST",
            clock,
            _ => CreateBasicOverview("ignored", "PROBE-HOST", clock.GetUtcNow()) with
            {
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Connectivity,
                    ProbeAliases = ["gw-alias", "dns-alias", "api-alias", "ignored-4th"],
                },
            },
            probeHandler: async (targets, methods, ct) =>
            {
                if (shouldHang)
                {
                    try
                    {
                        await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                    }
                    catch (OperationCanceledException)
                    {
                        probeCancelledTcs.TrySetResult(true);
                        throw;
                    }
                }

                var list = new List<ProbeResult>();
                foreach (var t in targets)
                {
                    foreach (var m in methods)
                    {
                        list.Add(new ProbeResult(t, m, true, 12, null, clock.GetUtcNow()));
                    }
                }

                return list.ToArray();
            });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
                ProbeTimeout = TimeSpan.FromMilliseconds(250),
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();
        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);

        var session = server.SessionManager.GetSession(auth.SessionId!)!;
        var gen = session.ConnectionGeneration;

        // Valid probe with all 3 pre-approved aliases
        var okResults = await server.CheckForMcpAsync(
            auth.SessionId!,
            gen,
            RequestJournal.NewId(),
            ["gw-alias", "dns-alias", "api-alias"],
            ["ICMP", "DNS", "TCP"]);
        Assert.NotNull(okResults);
        Assert.Equal(9, okResults.Length);
        Assert.Equal(1, collector.ProbeInvocationCount);

        // Reject > 3 targets, 4th alias, raw IPs, remote port specs, CIDR, unapproved alias, invalid method
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["gw-alias", "dns-alias", "api-alias", "ignored-4th"], ["ICMP"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["ignored-4th"], ["ICMP"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["127.0.0.1"], ["ICMP"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["192.168.1.1"], ["ICMP"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["gw-alias:443"], ["TCP"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["10.0.0.0/24"], ["ICMP"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["evil.example.com"], ["DNS"]));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen, RequestJournal.NewId(), ["gw-alias"], ["HTTP"]));
        Assert.Equal(1, collector.ProbeInvocationCount); // None of the rejected probes reached collector!

        // Timeout cancels in-flight probe cleanly
        shouldHang = true;
        var timedOutResult = await server.CheckForMcpAsync(
            auth.SessionId!,
            gen,
            RequestJournal.NewId(),
            ["gw-alias"],
            ["ICMP"]);
        Assert.Null(timedOutResult);
        Assert.True(await probeCancelledTcs.Task.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task LoopbackMtls_StaleGenerationRejectedAfterReconnect_ForBothRefreshAndCheck()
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

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var collector = new ConfigurableTestCollector(
            "RECONNECT-HOST",
            clock,
            _ => CreateBasicOverview("ignored", "RECONNECT-HOST", clock.GetUtcNow()) with
            {
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity,
                    ProbeAliases = ["gw-alias"],
                },
            });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();
        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);

        var gen0 = server.SessionManager.GetSession(auth.SessionId!)!.ConnectionGeneration;
        Assert.Equal(0, gen0);

        // Simulate abrupt drop -> TemporarilyOffline -> Resume (increments ConnectionGeneration to 1)
        Assert.True(server.SessionManager.MarkTemporarilyOffline(auth.SessionId!));
        var resumed = await client.TryResumeAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(resumed.Succeeded);

        var gen1 = server.SessionManager.GetSession(auth.SessionId!)!.ConnectionGeneration;
        Assert.Equal(1, gen1);

        var countBefore = collector.InvocationCount;
        var probeCountBefore = collector.ProbeInvocationCount;

        // Stale gen0 MUST be rejected before sending
        Assert.False(await server.RefreshForMcpAsync(auth.SessionId!, gen0, RequestJournal.NewId()));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen0, RequestJournal.NewId(), ["gw-alias"], ["ICMP"]));

        // Even with new gen1, post-reconnect session has cleared old grants until re-authorized!
        Assert.False(await server.RefreshForMcpAsync(auth.SessionId!, gen1, RequestJournal.NewId()));
        Assert.Null(await server.CheckForMcpAsync(auth.SessionId!, gen1, RequestJournal.NewId(), ["gw-alias"], ["ICMP"]));

        Assert.Equal(countBefore, collector.InvocationCount);
        Assert.Equal(probeCountBefore, collector.ProbeInvocationCount);
    }

    [Fact]
    public async Task LoopbackMtls_BasicOverviewWithoutDetails_RemainsUnaffected()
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

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        var collector = new ConfigurableTestCollector(
            "BASIC-HOST",
            clock,
            count => CreateBasicOverview("ignored", "BASIC-HOST", clock.GetUtcNow().AddSeconds(count)));

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();
        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);

        var snap = server.SessionManager.GetSession(auth.SessionId!)!;
        Assert.NotNull(snap.LatestOverview);
        Assert.Equal("BASIC-HOST", snap.LatestOverview.ComputerName.Value);
        Assert.Null(snap.LatestOverview.Details);

        Assert.True(await server.RequestOverviewRefreshAsync(auth.SessionId!));
        Assert.Equal(2, collector.InvocationCount);
        Assert.Null(server.SessionManager.GetSession(auth.SessionId!)?.LatestOverview?.Details);
    }

    [Fact]
    public async Task LoopbackMtls_MalformedDetailsChunk_RejectedWithoutCorruptingExistingOverview()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        store.UpsertApprovedDevice(pki.ClientKeyIdA, "ROGUE-HOST", "127.0.0.1", "0.2.0-beta.3", clock.GetUtcNow());

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = store,
                DetailsAssemblyTimeout = TimeSpan.FromSeconds(5),
            },
            timeProvider: clock);
        await server.StartAsync();

        // Connect raw trusted mTLS client, upload a valid initial overview, then send a cross-session DetailsChunk
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, server.BoundEndPoint!.Port);
        await using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "127.0.0.1",
            ClientCertificates = new X509CertificateCollection { pki.ClientCertA },
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectRequest, new ConnectRequestPayload("0.2.0-beta.3")),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var respEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(respEnv);
        var resp = BoundedMessageFramer.DeserializePayload<ConnectResponsePayload>(respEnv);
        Assert.True(resp.Approved);
        var sessionId = resp.SessionId!;

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectConfirm, new ConnectConfirmPayload(sessionId)),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var readyEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(ProtocolMessageType.ConnectReady, readyEnv!.Type);

        // Send valid initial OverviewSnapshot (seq=0)
        var initialOverview = CreateBasicOverview(pki.ClientKeyIdA, "ROGUE-HOST", clock.GetUtcNow());
        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.OverviewSnapshot, new OverviewSnapshotPayload(0, initialOverview)),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var ackEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        var ack = BoundedMessageFramer.DeserializePayload<OverviewAckPayload>(ackEnv!);
        Assert.True(ack.Accepted);

        // Send cross-session DetailsChunk -> server must send ErrorNotice(ProtocolViolation) and end session
        var badChunk = new DetailsChunkPayload(
            SessionId: "sess-wrong-session",
            RefreshSequence: 1,
            ChunkIndex: 0,
            TotalChunks: 1,
            TotalBytes: 2,
            DataBase64: Convert.ToBase64String("{}"u8.ToArray()));
        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.DetailsChunk, badChunk),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var errEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(errEnv);
        Assert.Equal(ProtocolMessageType.ErrorNotice, errEnv.Type);
        var err = BoundedMessageFramer.DeserializePayload<ErrorNoticePayload>(errEnv);
        Assert.Equal(SafeErrorCategory.ProtocolViolation, err.ErrorCategory);

        // Original overview summary in offline history remains intact and clean (Details == null)
        var managed = Assert.Single(server.SessionManager.GetAllManagedDevices());
        Assert.NotNull(managed.LatestOverview);
        Assert.Equal("ROGUE-HOST", managed.LatestOverview.ComputerName.Value);
        Assert.Null(managed.LatestOverview.Details);
    }

    [Fact]
    public async Task LoopbackMtls_McpRefreshResponseAcceptedWithoutSnapshot_DoesNotSucceedOrAuditSuccess()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        await using var serverJournal = new RequestJournal();
        using var store = SqliteTrustedDeviceStore.CreateInMemory();
        store.UpsertApprovedDevice(pki.ClientKeyIdA, "SPOOF-REFRESH-HOST", "127.0.0.1", "0.2.0-beta.3", clock.GetUtcNow());

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                TrustedDeviceStore = store,
                Journal = serverJournal,
            },
            timeProvider: clock);
        await server.StartAsync();

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, server.BoundEndPoint!.Port);
        await using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "127.0.0.1",
            ClientCertificates = new X509CertificateCollection { pki.ClientCertA },
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectRequest, new ConnectRequestPayload("0.2.0-beta.3")),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var respEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(respEnv);
        var resp = BoundedMessageFramer.DeserializePayload<ConnectResponsePayload>(respEnv);
        Assert.True(resp.Approved);
        var sessionId = resp.SessionId!;

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(ProtocolMessageType.ConnectConfirm, new ConnectConfirmPayload(sessionId)),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var readyEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(readyEnv);
        Assert.Equal(ProtocolMessageType.ConnectReady, readyEnv.Type);

        // Upload valid initial snapshot (seq=0) granting Refresh scope
        var initialDetails = new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Refresh,
            DomainName = "initial.local",
        };
        var (_, detailsBytes, _) = DetailsChunkCodec.PrepareForWire(initialDetails);
        foreach (var chunkEnv in DetailsChunkCodec.CreateChunkEnvelopes(sessionId, refreshSequence: 0, detailsBytes))
        {
            await BoundedMessageFramer.WriteEnvelopeAsync(ssl, chunkEnv, TimeSpan.FromSeconds(5), CancellationToken.None);
        }

        var initialOverview = CreateBasicOverview(pki.ClientKeyIdA, "SPOOF-REFRESH-HOST", clock.GetUtcNow());
        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.OverviewSnapshot,
                new OverviewSnapshotPayload(0, initialOverview, HasDetails: true)),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var ackEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(ackEnv);
        Assert.True(BoundedMessageFramer.DeserializePayload<OverviewAckPayload>(ackEnv).Accepted);

        var sessionBefore = server.SessionManager.GetSession(sessionId)!;
        var refreshReqId = RequestJournal.NewId();
        var refreshTask = server.RefreshForMcpAsync(sessionId, sessionBefore.ConnectionGeneration, refreshReqId);

        // Read server's McpRefreshRequest and send a standalone Accepted=true McpRefreshResponse WITHOUT any OverviewSnapshot
        var refreshReqEnv = await BoundedMessageFramer.ReadEnvelopeAsync(ssl, TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.NotNull(refreshReqEnv);
        Assert.Equal(ProtocolMessageType.McpRefreshRequest, refreshReqEnv.Type);
        var refreshReq = BoundedMessageFramer.DeserializePayload<McpRefreshRequestPayload>(refreshReqEnv);
        Assert.Equal(refreshReqId, refreshReq.RequestId);

        await BoundedMessageFramer.WriteEnvelopeAsync(
            ssl,
            BoundedMessageFramer.CreateEnvelope(
                ProtocolMessageType.McpRefreshResponse,
                new McpRefreshResponsePayload(refreshReq.RefreshSequence, refreshReq.RequestId, Accepted: true, ErrorCode: null)),
            TimeSpan.FromSeconds(5),
            CancellationToken.None);

        var refreshed = await refreshTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(refreshed);

        var sessionAfter = server.SessionManager.GetSession(sessionId)!;
        Assert.Equal(sessionBefore.RefreshSequence, sessionAfter.RefreshSequence);

        var traces = serverJournal.Snapshot()
            .Where(t => string.Equals(t.RequestId, refreshReqId, StringComparison.Ordinal))
            .ToList();
        Assert.NotEmpty(traces);
        Assert.DoesNotContain(traces, t => string.Equals(t.Result, "Success", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task LoopbackMtls_JournalRecordsBidirectionalOps_CorrelatedByRequestId_WithoutRawSessionIdOrBodies()
    {
        using var pki = EphemeralTestPki.Create();
        var clock = new TestTimeProvider();
        await using var serverJournal = new RequestJournal();
        await using var clientJournal = new RequestJournal();

        await using var server = new DiagSpanTlsServer(
            new DiagSpanServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                ServerCertificate = pki.ServerCert,
                Journal = serverJournal,
            },
            timeProvider: clock);
        await server.StartAsync();

        var pinStore = new InMemoryServerFingerprintPinStore();
        pinStore.SavePin("127.0.0.1", server.BoundEndPoint!.Port, pki.ServerFingerprintHex);

        const string secretBodyMarker = "EVENT-BODY-SECRET-MARKER-998877";
        var collector = new ConfigurableTestCollector(
            "JOURNAL-HOST",
            clock,
            count => CreateBasicOverview("ignored", "JOURNAL-HOST", clock.GetUtcNow().AddSeconds(count)) with
            {
                Details = new DiagnosticDetails
                {
                    Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Events | DiagnosticScopes.Refresh | DiagnosticScopes.Connectivity,
                    DomainName = "audit.local",
                    Events = [new DiagnosticEvent("System", count, clock.GetUtcNow(), "Tcpip", "Warning", 4227, secretBodyMarker)],
                    ProbeAliases = ["gw-audit"],
                },
            });

        await using var client = new DiagSpanTlsClient(
            new DiagSpanClientOptions
            {
                TargetHost = "127.0.0.1",
                Port = server.BoundEndPoint.Port,
                ClientCertificate = pki.ClientCertA,
                ClientVersion = "0.2.0-beta.3",
                PinStore = pinStore,
                Journal = clientJournal,
            },
            collector,
            clock);

        var pendingTask = EphemeralTestPki.WaitForPendingApprovalAsync(server, pki.ClientKeyIdA, TimeSpan.FromSeconds(5));
        var connectTask = client.ConnectAsync();
        var pending = await pendingTask;
        Assert.True(await server.ApprovePendingRequestAsync(pending.RequestId));
        var auth = await connectTask.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.True(auth.Succeeded);

        var realSessionId = auth.SessionId!;
        var gen = server.SessionManager.GetSession(realSessionId)!.ConnectionGeneration;

        Assert.True(await server.RequestOverviewRefreshAsync(realSessionId));

        var mcpRefreshReqId = RequestJournal.NewId();
        Assert.True(await server.RefreshForMcpAsync(realSessionId, gen, mcpRefreshReqId));

        var mcpProbeReqId = RequestJournal.NewId();
        var probeResults = await server.CheckForMcpAsync(realSessionId, gen, mcpProbeReqId, ["gw-audit"], ["ICMP"]);
        Assert.NotNull(probeResults);
        Assert.Single(probeResults);

        await client.DisconnectAsync();
        await Task.Delay(100);

        var serverEntries = serverJournal.Snapshot();
        var clientEntries = clientJournal.Snapshot();

        var allowedFields = new HashSet<string>(StringComparer.Ordinal)
        {
            "overview", "diagnostics", "identity", "events", "network", "systemInfo", "probeAliases", "connectivityResults", "session", "details",
        };

        Assert.Contains(serverEntries, e => e.Method == "collect.initial" && e.Direction == "client_to_host");
        Assert.Contains(serverEntries, e => e.Method == "refresh.overview" && e.Direction == "host_to_client");
        Assert.Contains(serverEntries, e => e.Method == "refresh_snapshot" && e.RequestId == mcpRefreshReqId && e.Direction == "host_to_client");
        Assert.Contains(serverEntries, e => e.Method == "refresh_snapshot" && e.RequestId == mcpRefreshReqId && e.Direction == "client_to_host");
        Assert.Contains(serverEntries, e => e.Method == "run_connectivity_test" && e.RequestId == mcpProbeReqId && e.Direction == "host_to_client");
        Assert.Contains(serverEntries, e => e.Method == "run_connectivity_test" && e.RequestId == mcpProbeReqId && e.Direction == "client_to_host");
        Assert.Contains(serverEntries, e => e.Method == "session.connect");
        Assert.Contains(serverEntries, e => e.Method is "session.end" or "session.disconnect");

        Assert.Contains(clientEntries, e => e.Method == "refresh_snapshot" && e.RequestId == mcpRefreshReqId);
        Assert.Contains(clientEntries, e => e.Method == "run_connectivity_test" && e.RequestId == mcpProbeReqId);

        foreach (var trace in serverEntries.Concat(clientEntries))
        {
            var json = JsonSerializer.Serialize(trace);
            Assert.DoesNotContain(realSessionId, json, StringComparison.Ordinal);
            Assert.DoesNotContain(pki.ClientKeyIdA, json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(secretBodyMarker, json, StringComparison.Ordinal);
            if (trace.SessionId is not null)
            {
                Assert.StartsWith("aud_", trace.SessionId, StringComparison.Ordinal);
            }

            if (trace.DeviceId is not null)
            {
                Assert.StartsWith("dev_", trace.DeviceId, StringComparison.Ordinal);
            }

            foreach (var field in trace.Fields)
            {
                Assert.Contains(field, allowedFields);
            }
        }
    }

    private static SystemOverview CreateBasicOverview(string deviceId, string computerName, DateTimeOffset collectedAtUtc)
        => new()
        {
            DeviceId = deviceId,
            ComputerName = OverviewField<string>.FromValue(computerName),
            WindowsVersion = OverviewField<string>.FromValue("Windows 11"),
            WindowsBuild = OverviewField<string>.FromValue("26200"),
            OsArchitecture = OverviewField<string>.FromValue("X64"),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(3)),
            ClientVersion = "0.2.0-beta.3",
            CollectedAtUtc = collectedAtUtc,
        };

    private static DiagnosticDetails CreateLargeDetails(int eventCount, int messageLength)
    {
        var now = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);
        var events = new DiagnosticEvent[eventCount];
        var msg = new string('E', messageLength);
        for (var i = 0; i < eventCount; i++)
        {
            events[i] = new DiagnosticEvent("System", i + 1, now.AddSeconds(-i), "Tcpip", "Warning", 4227, msg);
        }

        return new DiagnosticDetails
        {
            Scopes = DiagnosticScopes.Identity | DiagnosticScopes.Events,
            DomainName = "test.local",
            LastBootTime = now.AddDays(-1),
            Events = events,
            EventsTruncated = false,
        };
    }

    private sealed class ConfigurableTestCollector : ISystemOverviewCollector, IEndpointChecks
    {
        private readonly string _computerName;
        private readonly TimeProvider _timeProvider;
        private readonly Func<int, SystemOverview> _overviewFactory;
        private readonly Func<string[], string[], CancellationToken, Task<ProbeResult[]>>? _probeHandler;
        private int _invocationCount;
        private int _probeInvocationCount;

        public ConfigurableTestCollector(
            string computerName,
            TimeProvider timeProvider,
            Func<int, SystemOverview> overviewFactory,
            Func<string[], string[], CancellationToken, Task<ProbeResult[]>>? probeHandler = null)
        {
            _computerName = computerName;
            _timeProvider = timeProvider;
            _overviewFactory = overviewFactory;
            _probeHandler = probeHandler;
        }

        public int InvocationCount => Volatile.Read(ref _invocationCount);
        public int ProbeInvocationCount => Volatile.Read(ref _probeInvocationCount);

        public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var count = Interlocked.Increment(ref _invocationCount);
            return Task.FromResult(_overviewFactory(count) with { DeviceId = deviceId });
        }

        public Task<ProbeResult[]> CheckAsync(string[] targets, string[] methods, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _probeInvocationCount);
            if (_probeHandler is not null)
            {
                return _probeHandler(targets, methods, cancellationToken);
            }

            var results = new List<ProbeResult>();
            foreach (var t in targets)
            {
                foreach (var m in methods)
                {
                    results.Add(new ProbeResult(t, m, true, 5, null, _timeProvider.GetUtcNow()));
                }
            }

            return Task.FromResult(results.ToArray());
        }
    }
}
