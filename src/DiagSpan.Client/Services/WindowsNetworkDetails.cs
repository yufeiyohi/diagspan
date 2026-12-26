using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using DiagSpan.Core.Overview;
using Microsoft.Win32;

namespace DiagSpan.Client.Services;

/// <summary>
/// Windows 11 native read-only network diagnostics collector.
/// Uses solely user-mode .NET / Win32 IP Helper / Native Wifi / Firewall policy APIs.
/// Never invokes external scripts/processes, never elevates privileges, and never performs
/// active external network probing. Individual section failures or permission denials return
/// <see langword="null"/> rather than synthetic zeros or empty arrays.
/// </summary>
public static partial class WindowsNetworkDetails
{
    private const int MaxTableAllocationRetries = 3;

    private static readonly (string Name, int ComProfileBit, string RegistrySubKey)[] FirewallProfileSpecs =
    [
        ("Domain", 1, "DomainProfile"),
        ("Private", 2, "StandardProfile"),
        ("Public", 4, "PublicProfile"),
    ];

    private const string FirewallPolicyGpoRoot = @"SOFTWARE\Policies\Microsoft\WindowsFirewall";
    private const string FirewallPolicyLocalRoot = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

    public static async Task<NetworkDetails?> CollectAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        var startTimestamp = Stopwatch.GetTimestamp();
        var overallTimeout = NetworkDetailMetrics.DefaultOverallTimeout;
        var sectionTimeout = NetworkDetailMetrics.DefaultSectionTimeout;
        var truncated = false;

        // 1. Adapter statistics via IP Helper GetIfTable2 dual-sampling (also gives link speed hints).
        var statsResult = await RunSectionAsync(
            startTimestamp,
            overallTimeout,
            sectionTimeout,
            CollectAdapterStatisticsAsync,
            ct).ConfigureAwait(false);

        NetworkAdapterStatisticsDetail[]? adapterStatistics = null;
        IReadOnlyDictionary<int, double>? linkSpeedByIndex = null;
        if (statsResult is not null)
        {
            adapterStatistics = statsResult.Statistics;
            linkSpeedByIndex = statsResult.LinkSpeedByIndex;
            truncated |= statsResult.Truncated;
        }

        // 2. Adapters via .NET NetworkInterface (backed by IP Helper GetAdaptersAddresses).
        var adaptersResult = await RunSectionAsync(
            startTimestamp,
            overallTimeout,
            sectionTimeout,
            sectionCt => Task.Run(() => CollectAdapters(linkSpeedByIndex, sectionCt), sectionCt),
            ct).ConfigureAwait(false);

        NetworkAdapterDetail[]? adapters = null;
        if (adaptersResult is not null)
        {
            adapters = adaptersResult.Items;
            truncated |= adaptersResult.Truncated;
        }

        // 3. Routing table via IP Helper GetIpForwardTable2.
        var routesResult = await RunSectionAsync(
            startTimestamp,
            overallTimeout,
            sectionTimeout,
            sectionCt => Task.Run(() => CollectRoutes(sectionCt), sectionCt),
            ct).ConfigureAwait(false);

        NetworkRouteDetail[]? routes = null;
        if (routesResult is not null)
        {
            routes = routesResult.Items;
            truncated |= routesResult.Truncated;
        }

        // 4 & 5. Active TCP connections & listeners with owning PID via GetExtendedTcpTable.
        var tcpResult = await RunSectionAsync(
            startTimestamp,
            overallTimeout,
            sectionTimeout,
            sectionCt => Task.Run(() => CollectTcpEndpoints(sectionCt), sectionCt),
            ct).ConfigureAwait(false);

        TcpConnectionDetail[]? tcpConnections = null;
        TcpListenerDetail[]? listeners = null;
        if (tcpResult is not null)
        {
            tcpConnections = tcpResult.Connections;
            listeners = tcpResult.Listeners;
            truncated |= tcpResult.Truncated;
        }

        // 6. Windows Firewall profile summary (read-only COM INetFwPolicy2, fallback read-only registry).
        var firewallResult = await RunSectionAsync(
            startTimestamp,
            overallTimeout,
            sectionTimeout,
            sectionCt => Task.Run(() => CollectFirewallProfiles(sectionCt), sectionCt),
            ct).ConfigureAwait(false);

        FirewallProfileDetail[]? firewallProfiles = null;
        if (firewallResult is not null)
        {
            firewallProfiles = firewallResult.Items;
            truncated |= firewallResult.Truncated;
        }

        // 7. Connected Wi-Fi status via Native Wifi API (read-only cached state, no active scan).
        var wifi = await RunSectionAsync(
            startTimestamp,
            overallTimeout,
            sectionTimeout,
            sectionCt => Task.Run(() => CollectWifiDetails(sectionCt), sectionCt),
            ct).ConfigureAwait(false);

        ct.ThrowIfCancellationRequested();

        if (adapters is null
            && adapterStatistics is null
            && routes is null
            && tcpConnections is null
            && listeners is null
            && firewallProfiles is null
            && wifi is null)
        {
            return null;
        }

        return new NetworkDetails
        {
            Adapters = adapters,
            AdapterStatistics = adapterStatistics,
            Routes = routes,
            TcpConnections = tcpConnections,
            Listeners = listeners,
            FirewallProfiles = firewallProfiles,
            Wifi = wifi,
            Truncated = truncated,
        };
    }

    private static async Task<T?> RunSectionAsync<T>(
        long startTimestamp,
        TimeSpan overallTimeout,
        TimeSpan sectionTimeout,
        Func<CancellationToken, Task<T?>> action,
        CancellationToken callerCt)
        where T : class
    {
        callerCt.ThrowIfCancellationRequested();

        var remaining = overallTimeout - Stopwatch.GetElapsedTime(startTimestamp);
        if (remaining < TimeSpan.FromMilliseconds(10))
        {
            return null;
        }

        var budget = remaining < sectionTimeout ? remaining : sectionTimeout;
        using var timeoutCts = new CancellationTokenSource(budget);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(callerCt, timeoutCts.Token);

        try
        {
            var result = await action(linkedCts.Token).WaitAsync(linkedCts.Token).ConfigureAwait(false);
            callerCt.ThrowIfCancellationRequested();
            return result;
        }
        catch (OperationCanceledException) when (callerCt.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (TimeoutException)
        {
            callerCt.ThrowIfCancellationRequested();
            return null;
        }
        catch
        {
            callerCt.ThrowIfCancellationRequested();
            return null;
        }
    }

    private static async Task<AdapterStatisticsResult?> CollectAdapterStatisticsAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var firstSnapshot = await Task.Run(() => ReadIfTable2Snapshot(ct), ct).ConfigureAwait(false);
        if (firstSnapshot is null)
        {
            return null;
        }

        var t0 = Stopwatch.GetTimestamp();
        await Task.Delay(NetworkDetailMetrics.DefaultSampleInterval, ct).ConfigureAwait(false);

        var secondSnapshot = await Task.Run(() => ReadIfTable2Snapshot(ct), ct).ConfigureAwait(false);
        var elapsed = Stopwatch.GetElapsedTime(t0);
        if (secondSnapshot is null)
        {
            return null;
        }

        var stats = NetworkDetailMetrics.BuildAdapterStatistics(
            firstSnapshot.Samples,
            secondSnapshot.Samples,
            elapsed,
            NetworkDetailMetrics.MaxAdapterStatistics,
            out var capped);

        var linkSpeeds = new Dictionary<int, double>(secondSnapshot.Samples.Count);
        foreach (var pair in secondSnapshot.Samples)
        {
            if (pair.Value.LinkSpeedMbps is > 0.0)
            {
                linkSpeeds[pair.Key] = pair.Value.LinkSpeedMbps.Value;
            }
        }

        return new AdapterStatisticsResult(
            stats,
            linkSpeeds,
            firstSnapshot.Truncated || secondSnapshot.Truncated || capped);
    }

    private static IfTableSnapshot? ReadIfTable2Snapshot(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var error = NativeMethods.GetIfTable2(out var tablePtr);
        if (error != NativeMethods.ErrorSuccess || tablePtr == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var rawCount = unchecked((uint)Marshal.ReadInt32(tablePtr, 0));
            var truncated = rawCount > (uint)NetworkDetailMetrics.MaxRawTableEntries;
            var scanCount = (int)Math.Min(rawCount, (uint)NetworkDetailMetrics.MaxRawTableEntries);
            var firstRowPtr = IntPtr.Add(tablePtr, NativeMethods.MibIfTable2TableOffset);

            var samples = new Dictionary<int, AdapterCounterSample>(Math.Min(scanCount, 64));

            for (var i = 0; i < scanCount; i++)
            {
                if ((i & 63) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                var rowPtr = IntPtr.Add(firstRowPtr, i * NativeMethods.MibIfRow2Size);
                var flags = Marshal.ReadByte(rowPtr, NativeMethods.MibIfRow2FlagsOffset);
                if ((flags & NativeMethods.MibIfFlagFilterInterface) != 0)
                {
                    continue;
                }

                var ifIndex = Marshal.ReadInt32(rowPtr, NativeMethods.MibIfRow2InterfaceIndexOffset);
                if (ifIndex <= 0)
                {
                    continue;
                }

                var txSpeed = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2TransmitLinkSpeedOffset));
                var rxSpeed = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2ReceiveLinkSpeedOffset));
                var linkSpeedMbps = NetworkDetailMetrics.BitsPerSecondToMbps(txSpeed)
                    ?? NetworkDetailMetrics.BitsPerSecondToMbps(rxSpeed);

                var inOctets = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2InOctetsOffset));
                var inDiscards = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2InDiscardsOffset));
                var inErrors = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2InErrorsOffset));
                var outOctets = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2OutOctetsOffset));
                var outDiscards = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2OutDiscardsOffset));
                var outErrors = unchecked((ulong)Marshal.ReadInt64(rowPtr, NativeMethods.MibIfRow2OutErrorsOffset));

                samples.TryAdd(
                    ifIndex,
                    new AdapterCounterSample(
                        ifIndex,
                        inOctets,
                        outOctets,
                        inErrors,
                        outErrors,
                        inDiscards,
                        outDiscards,
                        linkSpeedMbps));
            }

            return new IfTableSnapshot(samples, truncated);
        }
        finally
        {
            NativeMethods.FreeMibTable(tablePtr);
        }
    }

    private static BoundedResult<NetworkAdapterDetail>? CollectAdapters(
        IReadOnlyDictionary<int, double>? linkSpeedByIndex,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }

        var truncated = false;
        var entries = new List<(bool IsUp, bool IsLoopback, NetworkAdapterDetail Detail)>(
            Math.Min(interfaces.Length, NetworkDetailMetrics.MaxAdapters));

        for (var i = 0; i < interfaces.Length; i++)
        {
            if ((i & 15) == 0)
            {
                ct.ThrowIfCancellationRequested();
            }

            var nic = interfaces[i];
            var name = TryRead(() => NetworkDetailMetrics.SanitizeText(nic.Name, NetworkDetailMetrics.MaxNameLength));
            var opStatus = TryReadStruct(() => nic.OperationalStatus);
            var status = opStatus.HasValue
                ? NetworkDetailMetrics.SanitizeText(opStatus.Value.ToString(), 32)
                : null;
            var nicType = TryReadStruct(() => nic.NetworkInterfaceType);
            var isLoopback = nicType == NetworkInterfaceType.Loopback;

            var macAddress = TryRead(() =>
            {
                var bytes = nic.GetPhysicalAddress().GetAddressBytes();
                return NetworkDetailMetrics.FormatMacAddress(bytes);
            });

            int? interfaceIndex = null;
            string? ipv4Address = null;
            string? subnetMask = null;
            string? defaultGateway = null;
            string[]? dnsServers = null;
            bool? dhcpEnabled = null;
            int? mtu = null;

            var ipProps = TryRead(nic.GetIPProperties);
            if (ipProps is not null)
            {
                var ipv4Props = TryRead(ipProps.GetIPv4Properties);
                var ipv6Props = TryRead(ipProps.GetIPv6Properties);

                if (ipv4Props is not null && ipv4Props.Index > 0)
                {
                    interfaceIndex = ipv4Props.Index;
                }
                else if (ipv6Props is not null && ipv6Props.Index > 0)
                {
                    interfaceIndex = ipv6Props.Index;
                }

                if (ipv4Props is not null)
                {
                    dhcpEnabled = TryReadStruct(() => ipv4Props.IsDhcpEnabled);
                    var v4Mtu = TryReadStruct(() => ipv4Props.Mtu);
                    if (v4Mtu is > 0)
                    {
                        mtu = v4Mtu;
                    }
                }

                if (mtu is null && ipv6Props is not null)
                {
                    var v6Mtu = TryReadStruct(() => ipv6Props.Mtu);
                    if (v6Mtu is > 0)
                    {
                        mtu = v6Mtu;
                    }
                }

                try
                {
                    foreach (var unicast in ipProps.UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            ipv4Address = unicast.Address.ToString();
                            var mask = unicast.IPv4Mask;
                            if (mask is not null && !mask.Equals(IPAddress.Any))
                            {
                                subnetMask = mask.ToString();
                            }
                            else
                            {
                                subnetMask = NetworkDetailMetrics.PrefixLengthToIpv4Mask(unicast.PrefixLength);
                            }

                            break;
                        }
                    }
                }
                catch
                {
                }

                try
                {
                    string? fallbackV6Gateway = null;
                    foreach (var gw in ipProps.GatewayAddresses)
                    {
                        var addr = gw.Address;
                        if (addr.AddressFamily == AddressFamily.InterNetwork && !addr.Equals(IPAddress.Any))
                        {
                            defaultGateway = addr.ToString();
                            break;
                        }

                        if (fallbackV6Gateway is null
                            && addr.AddressFamily == AddressFamily.InterNetworkV6
                            && !addr.Equals(IPAddress.IPv6Any))
                        {
                            fallbackV6Gateway = addr.ToString();
                        }
                    }

                    defaultGateway ??= fallbackV6Gateway;
                }
                catch
                {
                }

                try
                {
                    var seenDns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var dnsList = new List<string>(4);
                    foreach (var dns in ipProps.DnsAddresses)
                    {
                        var text = dns.ToString();
                        if (string.IsNullOrWhiteSpace(text) || !seenDns.Add(text))
                        {
                            continue;
                        }

                        if (dnsList.Count >= NetworkDetailMetrics.MaxDnsServersPerAdapter)
                        {
                            truncated = true;
                            break;
                        }

                        dnsList.Add(text);
                    }

                    dnsServers = dnsList.ToArray();
                }
                catch
                {
                    dnsServers = null;
                }
            }

            var rawSpeed = TryReadStruct(() => nic.Speed);
            double? linkSpeedMbps = rawSpeed.HasValue
                ? NetworkDetailMetrics.BitsPerSecondToMbps(rawSpeed.Value)
                : null;
            if (linkSpeedMbps is null
                && interfaceIndex.HasValue
                && linkSpeedByIndex is not null
                && linkSpeedByIndex.TryGetValue(interfaceIndex.Value, out var tableSpeedMbps))
            {
                linkSpeedMbps = tableSpeedMbps;
            }

            var detail = new NetworkAdapterDetail
            {
                Name = name,
                InterfaceIndex = interfaceIndex,
                Status = status,
                LinkSpeedMbps = linkSpeedMbps,
                MacAddress = macAddress,
                Ipv4Address = ipv4Address,
                SubnetMask = subnetMask,
                DefaultGateway = defaultGateway,
                DnsServers = dnsServers,
                DhcpEnabled = dhcpEnabled,
                Mtu = mtu,
            };

            entries.Add((opStatus == OperationalStatus.Up, isLoopback, detail));
        }

        var ordered = entries
            .OrderByDescending(e => e.IsUp)
            .ThenBy(e => e.IsLoopback)
            .ThenBy(e => e.Detail.InterfaceIndex ?? int.MaxValue)
            .ThenBy(e => e.Detail.Name, StringComparer.OrdinalIgnoreCase)
            .Select(e => e.Detail);

        var items = NetworkDetailMetrics.TakeBounded(ordered, NetworkDetailMetrics.MaxAdapters, out var listTruncated);
        return new BoundedResult<NetworkAdapterDetail>(items, truncated || listTruncated);
    }

    private static BoundedResult<NetworkRouteDetail>? CollectRoutes(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var error = NativeMethods.GetIpForwardTable2(NativeMethods.AfUnspec, out var tablePtr);
        if (error != NativeMethods.ErrorSuccess || tablePtr == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var rawCount = unchecked((uint)Marshal.ReadInt32(tablePtr, 0));
            var truncated = rawCount > (uint)NetworkDetailMetrics.MaxRawTableEntries;
            var scanCount = (int)Math.Min(rawCount, (uint)NetworkDetailMetrics.MaxRawTableEntries);
            var firstRowPtr = IntPtr.Add(tablePtr, NativeMethods.MibIpForwardTable2TableOffset);

            var routes = new List<NetworkRouteDetail>(Math.Min(scanCount, NetworkDetailMetrics.MaxRoutes));

            for (var i = 0; i < scanCount; i++)
            {
                if ((i & 63) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                var rowPtr = IntPtr.Add(firstRowPtr, i * NativeMethods.MibIpForwardRow2Size);
                var ifIndex = Marshal.ReadInt32(rowPtr, NativeMethods.MibIpForwardRow2InterfaceIndexOffset);

                var destAddr = ReadSockAddrInet(IntPtr.Add(rowPtr, NativeMethods.MibIpForwardRow2DestinationPrefixOffset));
                var prefixLength = Marshal.ReadByte(rowPtr, NativeMethods.MibIpForwardRow2PrefixLengthOffset);
                var destinationPrefix = NetworkDetailMetrics.FormatPrefix(destAddr, prefixLength);

                var nextHopAddr = ReadSockAddrInet(IntPtr.Add(rowPtr, NativeMethods.MibIpForwardRow2NextHopOffset));
                var nextHop = nextHopAddr?.ToString();

                if (destinationPrefix is null && nextHop is null)
                {
                    continue;
                }

                var rawMetric = unchecked((uint)Marshal.ReadInt32(rowPtr, NativeMethods.MibIpForwardRow2MetricOffset));
                var metric = NetworkDetailMetrics.ToSafeNonNegativeInt(rawMetric);

                routes.Add(new NetworkRouteDetail
                {
                    DestinationPrefix = destinationPrefix,
                    NextHop = nextHop,
                    InterfaceIndex = ifIndex > 0 ? ifIndex : null,
                    RouteMetric = metric,
                });
            }

            var ordered = routes
                .OrderByDescending(r => r.DestinationPrefix is "0.0.0.0/0" or "::/0")
                .ThenBy(r => r.RouteMetric ?? int.MaxValue)
                .ThenBy(r => r.InterfaceIndex ?? int.MaxValue)
                .ThenBy(r => r.DestinationPrefix, StringComparer.Ordinal);

            var bounded = NetworkDetailMetrics.TakeBounded(ordered, NetworkDetailMetrics.MaxRoutes, out var capped);
            return new BoundedResult<NetworkRouteDetail>(bounded, truncated || capped);
        }
        finally
        {
            NativeMethods.FreeMibTable(tablePtr);
        }
    }

    private static TcpEndpointsResult? CollectTcpEndpoints(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var connections = new List<TcpConnectionDetail>(64);
        var listeners = new List<TcpListenerDetail>(32);
        var truncated = false;

        var ipv4Ok = TryReadTcpTable(NativeMethods.AfInet, connections, listeners, ref truncated, ct);
        var ipv6Ok = TryReadTcpTable(NativeMethods.AfInet6, connections, listeners, ref truncated, ct);

        if (!ipv4Ok && !ipv6Ok)
        {
            return null;
        }

        var orderedConnections = connections
            .OrderByDescending(c => string.Equals(c.State, "Established", StringComparison.Ordinal))
            .ThenBy(c => c.LocalPort ?? int.MaxValue)
            .ThenBy(c => c.RemoteAddress, StringComparer.Ordinal)
            .ThenBy(c => c.RemotePort ?? int.MaxValue);

        var orderedListeners = listeners
            .OrderBy(l => l.LocalPort ?? int.MaxValue)
            .ThenBy(l => l.LocalAddress, StringComparer.Ordinal)
            .ThenBy(l => l.OwningPid ?? int.MaxValue);

        var boundedConnections = NetworkDetailMetrics.TakeBounded(
            orderedConnections,
            NetworkDetailMetrics.MaxTcpConnections,
            out var connectionsTruncated);
        var boundedListeners = NetworkDetailMetrics.TakeBounded(
            orderedListeners,
            NetworkDetailMetrics.MaxTcpListeners,
            out var listenersTruncated);

        return new TcpEndpointsResult(
            boundedConnections,
            boundedListeners,
            truncated || connectionsTruncated || listenersTruncated);
    }

    private static bool TryReadTcpTable(
        uint addressFamily,
        List<TcpConnectionDetail> connections,
        List<TcpListenerDetail> listeners,
        ref bool truncated,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        uint requiredSize = 0;
        var initialError = NativeMethods.GetExtendedTcpTable(
            IntPtr.Zero,
            ref requiredSize,
            order: true,
            addressFamily,
            NativeMethods.TcpTableOwnerPidAll,
            0);

        if (initialError == NativeMethods.ErrorNotSupported || initialError == NativeMethods.ErrorNoData)
        {
            return false;
        }

        if (initialError != NativeMethods.ErrorInsufficientBuffer && initialError != NativeMethods.ErrorSuccess)
        {
            return false;
        }

        if (requiredSize < NativeMethods.TcpTableEntriesOffset
            || requiredSize > (uint)NetworkDetailMetrics.MaxNativeBufferBytes)
        {
            return false;
        }

        var buffer = IntPtr.Zero;
        var allocatedSize = 0;
        try
        {
            var requestedSize = (int)requiredSize;
            var succeeded = false;

            for (var attempt = 0; attempt < MaxTableAllocationRetries; attempt++)
            {
                ct.ThrowIfCancellationRequested();

                if (requestedSize < NativeMethods.TcpTableEntriesOffset
                    || requestedSize > NetworkDetailMetrics.MaxNativeBufferBytes)
                {
                    return false;
                }

                ReallocateHGlobal(ref buffer, ref allocatedSize, requestedSize);

                var querySize = (uint)allocatedSize;
                var err = NativeMethods.GetExtendedTcpTable(
                    buffer,
                    ref querySize,
                    order: true,
                    addressFamily,
                    NativeMethods.TcpTableOwnerPidAll,
                    0);

                if (err == NativeMethods.ErrorSuccess)
                {
                    succeeded = true;
                    break;
                }

                if (err == NativeMethods.ErrorInsufficientBuffer
                    && querySize > (uint)allocatedSize
                    && querySize <= (uint)NetworkDetailMetrics.MaxNativeBufferBytes)
                {
                    requestedSize = (int)querySize;
                    continue;
                }

                return false;
            }

            if (!succeeded)
            {
                return false;
            }

            var isIpv6 = addressFamily == NativeMethods.AfInet6;
            var rowSize = isIpv6 ? NativeMethods.MibTcp6RowOwnerPidSize : NativeMethods.MibTcpRowOwnerPidSize;
            var rawEntries = unchecked((uint)Marshal.ReadInt32(buffer, 0));
            var maxRowsInBuffer = (allocatedSize - NativeMethods.TcpTableEntriesOffset) / rowSize;
            var validEntries = (int)Math.Min(rawEntries, (uint)Math.Max(0, maxRowsInBuffer));

            if (validEntries > NetworkDetailMetrics.MaxRawTableEntries)
            {
                truncated = true;
                validEntries = NetworkDetailMetrics.MaxRawTableEntries;
            }

            var firstRowPtr = IntPtr.Add(buffer, NativeMethods.TcpTableEntriesOffset);

            for (var i = 0; i < validEntries; i++)
            {
                if ((i & 63) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                var rowPtr = IntPtr.Add(firstRowPtr, i * rowSize);
                if (!isIpv6)
                {
                    var state = unchecked((uint)Marshal.ReadInt32(rowPtr, 0));
                    var localAddress = ReadIpv4Address(rowPtr, 4).ToString();
                    var localPort = NetworkDetailMetrics.NetworkOrderPortToHostPort(
                        unchecked((uint)Marshal.ReadInt32(rowPtr, 8)));
                    var remoteAddress = ReadIpv4Address(rowPtr, 12).ToString();
                    var remotePort = NetworkDetailMetrics.NetworkOrderPortToHostPort(
                        unchecked((uint)Marshal.ReadInt32(rowPtr, 16)));
                    var owningPid = NetworkDetailMetrics.ToSafeNonNegativeInt(
                        unchecked((uint)Marshal.ReadInt32(rowPtr, 20)));

                    if (state == NativeMethods.MibTcpStateListen)
                    {
                        listeners.Add(new TcpListenerDetail
                        {
                            LocalAddress = localAddress,
                            LocalPort = localPort,
                            OwningPid = owningPid,
                        });
                    }
                    else
                    {
                        connections.Add(new TcpConnectionDetail
                        {
                            LocalAddress = localAddress,
                            LocalPort = localPort,
                            RemoteAddress = remoteAddress,
                            RemotePort = remotePort,
                            State = NetworkDetailMetrics.FormatTcpState(state),
                            OwningPid = owningPid,
                        });
                    }
                }
                else
                {
                    var localAddress = ReadIpv6Address(rowPtr, 0).ToString();
                    var localPort = NetworkDetailMetrics.NetworkOrderPortToHostPort(
                        unchecked((uint)Marshal.ReadInt32(rowPtr, 20)));
                    var remoteAddress = ReadIpv6Address(rowPtr, 24).ToString();
                    var remotePort = NetworkDetailMetrics.NetworkOrderPortToHostPort(
                        unchecked((uint)Marshal.ReadInt32(rowPtr, 44)));
                    var state = unchecked((uint)Marshal.ReadInt32(rowPtr, 48));
                    var owningPid = NetworkDetailMetrics.ToSafeNonNegativeInt(
                        unchecked((uint)Marshal.ReadInt32(rowPtr, 52)));

                    if (state == NativeMethods.MibTcpStateListen)
                    {
                        listeners.Add(new TcpListenerDetail
                        {
                            LocalAddress = localAddress,
                            LocalPort = localPort,
                            OwningPid = owningPid,
                        });
                    }
                    else
                    {
                        connections.Add(new TcpConnectionDetail
                        {
                            LocalAddress = localAddress,
                            LocalPort = localPort,
                            RemoteAddress = remoteAddress,
                            RemotePort = remotePort,
                            State = NetworkDetailMetrics.FormatTcpState(state),
                            OwningPid = owningPid,
                        });
                    }
                }
            }

            return true;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static BoundedResult<FirewallProfileDetail>? CollectFirewallProfiles(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var comAttempt = TryCollectFirewallProfilesFromCom(ct, out var accessDenied);
        if (comAttempt is not null)
        {
            return comAttempt;
        }

        if (accessDenied)
        {
            return null;
        }

        return TryCollectFirewallProfilesFromRegistry(ct);
    }

    private static BoundedResult<FirewallProfileDetail>? TryCollectFirewallProfilesFromCom(
        CancellationToken ct,
        out bool accessDenied)
    {
        accessDenied = false;
        object? policy = null;
        try
        {
            var policyType = Type.GetTypeFromCLSID(NativeMethods.NetFwPolicy2Clsid, throwOnError: false);
            if (policyType is null)
            {
                return null;
            }

            policy = Activator.CreateInstance(policyType);
            if (policy is null)
            {
                return null;
            }

            var profiles = new List<FirewallProfileDetail>(FirewallProfileSpecs.Length);
            var anyReadableValue = false;

            foreach (var (name, profileBit, _) in FirewallProfileSpecs)
            {
                ct.ThrowIfCancellationRequested();

                bool? enabled = null;
                string? defaultInboundAction = null;

                try
                {
                    var rawEnabled = policyType.InvokeMember(
                        "FirewallEnabled",
                        BindingFlags.GetProperty,
                        binder: null,
                        target: policy,
                        args: [profileBit]);
                    if (rawEnabled is bool enabledBool)
                    {
                        enabled = enabledBool;
                        anyReadableValue = true;
                    }
                }
                catch (TargetInvocationException tie) when (IsAccessDeniedException(tie.InnerException))
                {
                    accessDenied = true;
                    return null;
                }
                catch (Exception ex) when (IsAccessDeniedException(ex))
                {
                    accessDenied = true;
                    return null;
                }
                catch
                {
                }

                try
                {
                    var rawAction = policyType.InvokeMember(
                        "DefaultInboundAction",
                        BindingFlags.GetProperty,
                        binder: null,
                        target: policy,
                        args: [profileBit]);
                    int? actionInt = rawAction switch
                    {
                        int i => i,
                        uint u when u <= int.MaxValue => (int)u,
                        short s => s,
                        _ => null,
                    };
                    if (actionInt.HasValue)
                    {
                        defaultInboundAction = NetworkDetailMetrics.MapFirewallComAction(actionInt.Value);
                        if (defaultInboundAction is not null)
                        {
                            anyReadableValue = true;
                        }
                    }
                }
                catch (TargetInvocationException tie) when (IsAccessDeniedException(tie.InnerException))
                {
                    accessDenied = true;
                    return null;
                }
                catch (Exception ex) when (IsAccessDeniedException(ex))
                {
                    accessDenied = true;
                    return null;
                }
                catch
                {
                }

                profiles.Add(new FirewallProfileDetail
                {
                    Name = name,
                    Enabled = enabled,
                    DefaultInboundAction = defaultInboundAction,
                });
            }

            if (!anyReadableValue)
            {
                return null;
            }

            var bounded = NetworkDetailMetrics.TakeBounded(profiles, NetworkDetailMetrics.MaxFirewallProfiles, out var truncated);
            return new BoundedResult<FirewallProfileDetail>(bounded, truncated);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (IsAccessDeniedException(ex))
        {
            accessDenied = true;
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (policy is not null && Marshal.IsComObject(policy))
            {
                try
                {
                    Marshal.FinalReleaseComObject(policy);
                }
                catch
                {
                }
            }
        }
    }

    private static BoundedResult<FirewallProfileDetail>? TryCollectFirewallProfilesFromRegistry(CancellationToken ct)
    {
        var profiles = new List<FirewallProfileDetail>(FirewallProfileSpecs.Length);
        var anyReadableValue = false;

        foreach (var (name, _, subKeyName) in FirewallProfileSpecs)
        {
            ct.ThrowIfCancellationRequested();

            int? rawEnable;
            int? rawInbound;
            try
            {
                rawEnable = ReadFirewallDword(subKeyName, "EnableFirewall");
                rawInbound = ReadFirewallDword(subKeyName, "DefaultInboundAction");
            }
            catch (Exception ex) when (IsAccessDeniedException(ex))
            {
                return null;
            }
            catch
            {
                rawEnable = null;
                rawInbound = null;
            }

            bool? enabled = rawEnable switch
            {
                0 => false,
                1 => true,
                _ => null,
            };

            var defaultInboundAction = rawInbound.HasValue
                ? NetworkDetailMetrics.MapFirewallRegistryAction(rawInbound.Value)
                : null;

            if (enabled.HasValue || defaultInboundAction is not null)
            {
                anyReadableValue = true;
            }

            profiles.Add(new FirewallProfileDetail
            {
                Name = name,
                Enabled = enabled,
                DefaultInboundAction = defaultInboundAction,
            });
        }

        if (!anyReadableValue)
        {
            return null;
        }

        var bounded = NetworkDetailMetrics.TakeBounded(profiles, NetworkDetailMetrics.MaxFirewallProfiles, out var truncated);
        return new BoundedResult<FirewallProfileDetail>(bounded, truncated);
    }

    private static int? ReadFirewallDword(string profileSubKey, string valueName)
    {
        // GPO policy overrides local firewall settings when present.
        using (var gpoKey = Registry.LocalMachine.OpenSubKey($@"{FirewallPolicyGpoRoot}\{profileSubKey}", writable: false))
        {
            if (gpoKey?.GetValue(valueName) is int gpoVal)
            {
                return gpoVal;
            }
        }

        using (var localKey = Registry.LocalMachine.OpenSubKey($@"{FirewallPolicyLocalRoot}\{profileSubKey}", writable: false))
        {
            if (localKey?.GetValue(valueName) is int localVal)
            {
                return localVal;
            }
        }

        return null;
    }

    private static WifiDetails? CollectWifiDetails(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        IntPtr clientHandle;
        try
        {
            var openErr = NativeMethods.WlanOpenHandle(
                NativeMethods.WlanClientVersionVista,
                IntPtr.Zero,
                out _,
                out clientHandle);

            if (openErr != NativeMethods.ErrorSuccess || clientHandle == IntPtr.Zero)
            {
                return null;
            }
        }
        catch (DllNotFoundException)
        {
            return null;
        }
        catch (EntryPointNotFoundException)
        {
            return null;
        }

        try
        {
            ct.ThrowIfCancellationRequested();

            var enumErr = NativeMethods.WlanEnumInterfaces(clientHandle, IntPtr.Zero, out var ifaceListPtr);
            if (enumErr != NativeMethods.ErrorSuccess || ifaceListPtr == IntPtr.Zero)
            {
                return null;
            }

            Guid? connectedGuid = null;
            try
            {
                var rawItemCount = unchecked((uint)Marshal.ReadInt32(ifaceListPtr, 0));
                var itemCount = (int)Math.Min(rawItemCount, (uint)NetworkDetailMetrics.MaxAdapters);
                var itemsPtr = IntPtr.Add(ifaceListPtr, NativeMethods.WlanInterfaceListItemsOffset);

                for (var i = 0; i < itemCount; i++)
                {
                    ct.ThrowIfCancellationRequested();

                    var entryPtr = IntPtr.Add(itemsPtr, i * NativeMethods.WlanInterfaceInfoSize);
                    var state = unchecked((uint)Marshal.ReadInt32(entryPtr, NativeMethods.WlanInterfaceInfoStateOffset));
                    if (state == NativeMethods.WlanInterfaceStateConnected)
                    {
                        var guidBytes = new byte[16];
                        Marshal.Copy(entryPtr, guidBytes, 0, 16);
                        connectedGuid = new Guid(guidBytes);
                        break;
                    }
                }
            }
            finally
            {
                NativeMethods.WlanFreeMemory(ifaceListPtr);
            }

            if (!connectedGuid.HasValue)
            {
                return null;
            }

            var ifaceGuid = connectedGuid.Value;
            ct.ThrowIfCancellationRequested();

            var connErr = NativeMethods.WlanQueryInterface(
                clientHandle,
                ref ifaceGuid,
                NativeMethods.WlanIntfOpcodeCurrentConnection,
                IntPtr.Zero,
                out var connDataSize,
                out var connDataPtr,
                IntPtr.Zero);

            if (connErr != NativeMethods.ErrorSuccess || connDataPtr == IntPtr.Zero)
            {
                return null;
            }

            string? ssid;
            int? signalQuality;
            uint phyType;
            byte[] bssid;

            try
            {
                if (connDataSize < NativeMethods.WlanConnectionAttributesMinSize)
                {
                    return null;
                }

                var rawSsidLen = unchecked((uint)Marshal.ReadInt32(connDataPtr, NativeMethods.WlanConnSsidLengthOffset));
                var ssidLen = (int)Math.Min(rawSsidLen, 32U);
                if (ssidLen > 0)
                {
                    var ssidBytes = new byte[ssidLen];
                    Marshal.Copy(IntPtr.Add(connDataPtr, NativeMethods.WlanConnSsidBytesOffset), ssidBytes, 0, ssidLen);
                    ssid = NetworkDetailMetrics.SanitizeSsid(ssidBytes);
                }
                else
                {
                    ssid = null;
                }

                bssid = new byte[6];
                Marshal.Copy(IntPtr.Add(connDataPtr, NativeMethods.WlanConnBssidOffset), bssid, 0, 6);

                phyType = unchecked((uint)Marshal.ReadInt32(connDataPtr, NativeMethods.WlanConnPhyTypeOffset));
                var rawSignal = unchecked((uint)Marshal.ReadInt32(connDataPtr, NativeMethods.WlanConnSignalQualityOffset));
                signalQuality = NetworkDetailMetrics.NormalizeSignalQuality(rawSignal);
            }
            finally
            {
                NativeMethods.WlanFreeMemory(connDataPtr);
            }

            ct.ThrowIfCancellationRequested();

            string? band = null;
            int? channel = null;

            TryReadWifiFrequencyFromBssCache(clientHandle, ref ifaceGuid, bssid, ct, out band, out channel);

            if (!channel.HasValue)
            {
                channel = TryReadWifiChannelOpcode(clientHandle, ref ifaceGuid);
            }

            if (band is null)
            {
                band = NetworkDetailMetrics.InferWifiBandFromPhyAndChannel(phyType, channel);
            }

            if (ssid is null && !signalQuality.HasValue && band is null && !channel.HasValue)
            {
                return null;
            }

            return new WifiDetails
            {
                Ssid = ssid,
                SignalQualityPercent = signalQuality,
                Band = band,
                Channel = channel,
            };
        }
        finally
        {
            NativeMethods.WlanCloseHandle(clientHandle, IntPtr.Zero);
        }
    }

    private static void TryReadWifiFrequencyFromBssCache(
        IntPtr clientHandle,
        ref Guid ifaceGuid,
        byte[] connectedBssid,
        CancellationToken ct,
        out string? band,
        out int? channel)
    {
        band = null;
        channel = null;

        var bssErr = NativeMethods.WlanGetNetworkBssList(
            clientHandle,
            ref ifaceGuid,
            IntPtr.Zero,
            NativeMethods.Dot11BssTypeAny,
            securityEnabled: false,
            IntPtr.Zero,
            out var bssListPtr);

        if (bssErr != NativeMethods.ErrorSuccess || bssListPtr == IntPtr.Zero)
        {
            return;
        }

        try
        {
            var totalSize = unchecked((uint)Marshal.ReadInt32(bssListPtr, 0));
            if (totalSize < NativeMethods.WlanBssListEntriesOffset)
            {
                return;
            }

            var rawCount = unchecked((uint)Marshal.ReadInt32(bssListPtr, 4));
            var maxFitCount = (totalSize - NativeMethods.WlanBssListEntriesOffset) / (uint)NativeMethods.WlanBssEntrySize;
            var count = (int)Math.Min(Math.Min(rawCount, maxFitCount), (uint)NetworkDetailMetrics.MaxRawTableEntries);
            var firstEntryPtr = IntPtr.Add(bssListPtr, NativeMethods.WlanBssListEntriesOffset);
            var entryBssid = new byte[6];

            for (var i = 0; i < count; i++)
            {
                if ((i & 31) == 0)
                {
                    ct.ThrowIfCancellationRequested();
                }

                var entryPtr = IntPtr.Add(firstEntryPtr, i * NativeMethods.WlanBssEntrySize);
                Marshal.Copy(IntPtr.Add(entryPtr, NativeMethods.WlanBssEntryBssidOffset), entryBssid, 0, 6);

                if (entryBssid.AsSpan().SequenceEqual(connectedBssid))
                {
                    var freqKhz = unchecked((uint)Marshal.ReadInt32(entryPtr, NativeMethods.WlanBssEntryChCenterFrequencyOffset));
                    NetworkDetailMetrics.TryConvertWifiFrequencyKhz(freqKhz, out band, out channel);
                    return;
                }
            }
        }
        finally
        {
            NativeMethods.WlanFreeMemory(bssListPtr);
        }
    }

    private static int? TryReadWifiChannelOpcode(IntPtr clientHandle, ref Guid ifaceGuid)
    {
        var chErr = NativeMethods.WlanQueryInterface(
            clientHandle,
            ref ifaceGuid,
            NativeMethods.WlanIntfOpcodeChannelNumber,
            IntPtr.Zero,
            out var dataSize,
            out var dataPtr,
            IntPtr.Zero);

        if (chErr != NativeMethods.ErrorSuccess || dataPtr == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            if (dataSize < 4)
            {
                return null;
            }

            var rawChannel = unchecked((uint)Marshal.ReadInt32(dataPtr, 0));
            return rawChannel is >= 1 and <= 233 ? (int)rawChannel : null;
        }
        finally
        {
            NativeMethods.WlanFreeMemory(dataPtr);
        }
    }

    private static IPAddress? ReadSockAddrInet(IntPtr sockAddrPtr)
    {
        var family = unchecked((ushort)Marshal.ReadInt16(sockAddrPtr, 0));
        return family switch
        {
            NativeMethods.AfInet => ReadIpv4Address(sockAddrPtr, 4),
            NativeMethods.AfInet6 => ReadIpv6Address(sockAddrPtr, 8),
            _ => null,
        };
    }

    private static IPAddress ReadIpv4Address(IntPtr ptr, int offset)
    {
        var bytes = new byte[4];
        Marshal.Copy(IntPtr.Add(ptr, offset), bytes, 0, 4);
        return new IPAddress(bytes);
    }

    private static IPAddress ReadIpv6Address(IntPtr ptr, int offset)
    {
        var bytes = new byte[16];
        Marshal.Copy(IntPtr.Add(ptr, offset), bytes, 0, 16);
        return new IPAddress(bytes);
    }

    private static void ReallocateHGlobal(ref IntPtr buffer, ref int currentSize, int newSize)
    {
        var replacement = Marshal.AllocHGlobal(newSize);
        var previous = buffer;
        buffer = replacement;
        currentSize = newSize;
        if (previous != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(previous);
        }
    }

    private static bool IsAccessDeniedException(Exception? ex)
        => ex is UnauthorizedAccessException or SecurityException
            || (ex is COMException comEx && comEx.HResult == NativeMethods.HResultAccessDenied);

    private static T? TryRead<T>(Func<T?> reader)
        where T : class
    {
        try
        {
            return reader();
        }
        catch
        {
            return null;
        }
    }

    private static T? TryReadStruct<T>(Func<T> reader)
        where T : struct
    {
        try
        {
            return reader();
        }
        catch
        {
            return null;
        }
    }

    private sealed record IfTableSnapshot(
        Dictionary<int, AdapterCounterSample> Samples,
        bool Truncated);

    private sealed record AdapterStatisticsResult(
        NetworkAdapterStatisticsDetail[] Statistics,
        IReadOnlyDictionary<int, double> LinkSpeedByIndex,
        bool Truncated);

    private sealed record BoundedResult<T>(
        T[] Items,
        bool Truncated);

    private sealed record TcpEndpointsResult(
        TcpConnectionDetail[] Connections,
        TcpListenerDetail[] Listeners,
        bool Truncated);
}
