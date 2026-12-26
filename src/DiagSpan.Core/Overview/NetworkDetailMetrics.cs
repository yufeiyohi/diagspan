using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DiagSpan.Core.Overview;

public readonly record struct AdapterCounterSample(
    int InterfaceIndex,
    ulong BytesReceived,
    ulong BytesSent,
    ulong PacketsReceivedErrors,
    ulong PacketsOutboundErrors,
    ulong PacketsReceivedDiscards,
    ulong PacketsOutboundDiscards,
    double? LinkSpeedMbps = null);

/// <summary>
/// Pure calculation, wrap-around, formatting, and bounding helpers for network detail collection.
/// </summary>
public static class NetworkDetailMetrics
{
    public const int MaxAdapters = 64;
    public const int MaxAdapterStatistics = 64;
    public const int MaxDnsServersPerAdapter = 16;
    public const int MaxRoutes = 256;
    public const int MaxTcpConnections = 512;
    public const int MaxTcpListeners = 256;
    public const int MaxFirewallProfiles = 8;
    public const int MaxNameLength = 128;
    public const int MaxSsidLength = 64;
    public const int MaxRawTableEntries = 8192;
    public const int MaxNativeBufferBytes = 16 * 1024 * 1024;

    public const double AbsoluteMaxBytesPerSecond = 1_000_000_000_000.0; // 1 TB/s sanity ceiling
    public const ulong MaxPlausibleLinkSpeedBps = 10_000_000_000_000UL;  // 10 Tbps sanity ceiling

    public static readonly TimeSpan DefaultSampleInterval = TimeSpan.FromMilliseconds(250);
    public static readonly TimeSpan DefaultOverallTimeout = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan DefaultSectionTimeout = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Computes bytes/sec from two 64-bit unsigned byte counters over <paramref name="elapsed"/>.
    /// Supports exact wrap-around across <see cref="ulong.MaxValue"/> while rejecting counter resets
    /// and non-positive intervals by returning <see langword="null"/>.
    /// </summary>
    public static double? CalculateBytesPerSecond(
        ulong firstSample,
        ulong secondSample,
        TimeSpan elapsed,
        double? linkSpeedMbps = null)
    {
        if (!TryGetValidElapsedSeconds(elapsed, out var seconds))
        {
            return null;
        }

        var delta = secondSample >= firstSample
            ? secondSample - firstSample
            : unchecked(secondSample - firstSample);

        return ComputeValidatedRate(delta, seconds, linkSpeedMbps);
    }

    /// <summary>
    /// Computes bytes/sec from two 32-bit unsigned byte counters over <paramref name="elapsed"/>.
    /// Supports exact wrap-around across <see cref="uint.MaxValue"/> while rejecting implausible spikes
    /// or resets via the rate ceiling.
    /// </summary>
    public static double? CalculateUInt32BytesPerSecond(
        uint firstSample,
        uint secondSample,
        TimeSpan elapsed,
        double? linkSpeedMbps = null)
    {
        if (!TryGetValidElapsedSeconds(elapsed, out var seconds))
        {
            return null;
        }

        var delta = secondSample >= firstSample
            ? (ulong)(secondSample - firstSample)
            : (1UL << 32) - firstSample + secondSample;

        return ComputeValidatedRate(delta, seconds, linkSpeedMbps);
    }

    public static long? ToSafeCount(ulong value)
        => value <= (ulong)long.MaxValue ? (long)value : null;

    public static int? ToSafeNonNegativeInt(uint value)
        => value <= int.MaxValue ? (int)value : null;

    public static NetworkAdapterStatisticsDetail[] BuildAdapterStatistics(
        IReadOnlyDictionary<int, AdapterCounterSample>? firstSample,
        IReadOnlyDictionary<int, AdapterCounterSample>? secondSample,
        TimeSpan elapsed,
        int maxItems,
        out bool truncated)
    {
        truncated = false;
        if (secondSample is null || secondSample.Count == 0 || maxItems <= 0)
        {
            truncated = secondSample is not null && secondSample.Count > 0 && maxItems <= 0;
            return [];
        }

        var limit = Math.Min(maxItems, MaxAdapterStatistics);
        var ordered = secondSample.Values
            .Where(s => s.InterfaceIndex > 0)
            .OrderBy(s => s.InterfaceIndex)
            .ToArray();

        if (ordered.Length > limit)
        {
            truncated = true;
        }

        var count = Math.Min(ordered.Length, limit);
        var result = new NetworkAdapterStatisticsDetail[count];

        for (var i = 0; i < count; i++)
        {
            var current = ordered[i];
            double? rxPerSec = null;
            double? txPerSec = null;

            if (firstSample is not null && firstSample.TryGetValue(current.InterfaceIndex, out var baseline))
            {
                var linkSpeedMbps = current.LinkSpeedMbps ?? baseline.LinkSpeedMbps;
                rxPerSec = CalculateBytesPerSecond(baseline.BytesReceived, current.BytesReceived, elapsed, linkSpeedMbps);
                txPerSec = CalculateBytesPerSecond(baseline.BytesSent, current.BytesSent, elapsed, linkSpeedMbps);
            }

            result[i] = new NetworkAdapterStatisticsDetail
            {
                InterfaceIndex = current.InterfaceIndex,
                BytesReceivedPerSec = rxPerSec,
                BytesSentPerSec = txPerSec,
                PacketsReceivedErrors = ToSafeCount(current.PacketsReceivedErrors),
                PacketsOutboundErrors = ToSafeCount(current.PacketsOutboundErrors),
                PacketsReceivedDiscards = ToSafeCount(current.PacketsReceivedDiscards),
                PacketsOutboundDiscards = ToSafeCount(current.PacketsOutboundDiscards),
            };
        }

        return result;
    }

    public static double? BitsPerSecondToMbps(ulong bitsPerSecond)
    {
        if (bitsPerSecond == 0 || bitsPerSecond == ulong.MaxValue || bitsPerSecond > MaxPlausibleLinkSpeedBps)
        {
            return null;
        }

        var mbps = bitsPerSecond / 1_000_000.0;
        return double.IsFinite(mbps) ? Math.Round(mbps, 2, MidpointRounding.AwayFromZero) : null;
    }

    public static double? BitsPerSecondToMbps(long bitsPerSecond)
        => bitsPerSecond > 0 && bitsPerSecond != long.MaxValue
            ? BitsPerSecondToMbps((ulong)bitsPerSecond)
            : null;

    public static string? FormatMacAddress(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 6 || bytes.Length > 32)
        {
            return null;
        }

        var anyNonZero = false;
        for (var i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] != 0)
            {
                anyNonZero = true;
                break;
            }
        }

        if (!anyNonZero)
        {
            return null;
        }

        return BitConverter.ToString(bytes.ToArray());
    }

    public static int NetworkOrderPortToHostPort(uint rawPort)
        => (int)(((rawPort & 0xFFU) << 8) | ((rawPort >> 8) & 0xFFU));

    public static string? PrefixLengthToIpv4Mask(int prefixLength)
    {
        if (prefixLength < 0 || prefixLength > 32)
        {
            return null;
        }

        var mask = prefixLength == 0 ? 0U : uint.MaxValue << (32 - prefixLength);
        return $"{(mask >> 24) & 0xFF}.{(mask >> 16) & 0xFF}.{(mask >> 8) & 0xFF}.{mask & 0xFF}";
    }

    public static string? FormatPrefix(IPAddress? address, int prefixLength)
    {
        if (address is null)
        {
            return null;
        }

        var maxPrefix = address.AddressFamily switch
        {
            AddressFamily.InterNetwork => 32,
            AddressFamily.InterNetworkV6 => 128,
            _ => -1,
        };

        if (maxPrefix < 0 || prefixLength < 0 || prefixLength > maxPrefix)
        {
            return null;
        }

        return $"{address}/{prefixLength}";
    }

    public static string? FormatTcpState(uint rawState)
        => rawState switch
        {
            1 => "Closed",
            2 => "Listen",
            3 => "SynSent",
            4 => "SynReceived",
            5 => "Established",
            6 => "FinWait1",
            7 => "FinWait2",
            8 => "CloseWait",
            9 => "Closing",
            10 => "LastAck",
            11 => "TimeWait",
            12 => "DeleteTcb",
            _ => null,
        };

    public static bool TryConvertWifiFrequencyKhz(uint frequencyKhz, out string? band, out int? channel)
    {
        band = null;
        channel = null;

        if (frequencyKhz == 2_484_000U)
        {
            band = "2.4 GHz";
            channel = 14;
            return true;
        }

        if (frequencyKhz >= 2_412_000U && frequencyKhz <= 2_472_000U && (frequencyKhz - 2_407_000U) % 5_000U == 0)
        {
            band = "2.4 GHz";
            channel = (int)((frequencyKhz - 2_407_000U) / 5_000U);
            return true;
        }

        if (frequencyKhz >= 5_005_000U && frequencyKhz <= 5_920_000U && (frequencyKhz - 5_000_000U) % 5_000U == 0)
        {
            band = "5 GHz";
            channel = (int)((frequencyKhz - 5_000_000U) / 5_000U);
            return true;
        }

        if (frequencyKhz == 5_935_000U)
        {
            band = "6 GHz";
            channel = 2;
            return true;
        }

        if (frequencyKhz >= 5_955_000U && frequencyKhz <= 7_115_000U && (frequencyKhz - 5_950_000U) % 5_000U == 0)
        {
            band = "6 GHz";
            channel = (int)((frequencyKhz - 5_950_000U) / 5_000U);
            return true;
        }

        return false;
    }

    /// <summary>
    /// Infers Wi-Fi band strictly when DOT11_PHY_TYPE + channel combination is unambiguous.
    /// Returns <see langword="null"/> rather than guessing when channels overlap across bands (e.g. 802.11ax/be).
    /// </summary>
    public static string? InferWifiBandFromPhyAndChannel(uint dot11PhyType, int? channel)
    {
        // DOT11_PHY_TYPE values from windot11.h:
        // 4 = ofdm (802.11a -> 5 GHz), 5 = hrdsss (802.11b -> 2.4 GHz),
        // 6 = erp (802.11g -> 2.4 GHz), 7 = ht (802.11n -> 2.4 or 5 GHz only),
        // 8 = vht (802.11ac -> 5 GHz).
        return dot11PhyType switch
        {
            5 or 6 => "2.4 GHz",
            4 or 8 => "5 GHz",
            7 when channel is >= 1 and <= 14 => "2.4 GHz",
            7 when channel is >= 32 and <= 177 => "5 GHz",
            _ => null,
        };
    }

    public static int? NormalizeSignalQuality(uint rawSignalQuality)
        => rawSignalQuality <= 100U ? (int)rawSignalQuality : null;

    /// <summary>
    /// Maps Windows Firewall COM <c>NET_FW_ACTION</c> (0 = Block, 1 = Allow).
    /// </summary>
    public static string? MapFirewallComAction(int action)
        => action switch
        {
            0 => "Block",
            1 => "Allow",
            _ => null,
        };

    /// <summary>
    /// Maps Windows Firewall Registry <c>DefaultInboundAction</c> (0 = Allow, 1 = Block).
    /// </summary>
    public static string? MapFirewallRegistryAction(int action)
        => action switch
        {
            0 => "Allow",
            1 => "Block",
            _ => null,
        };

    public static string? SanitizeSsid(ReadOnlySpan<byte> rawBytes, int maxLength = MaxSsidLength)
    {
        if (rawBytes.IsEmpty || maxLength <= 0)
        {
            return null;
        }

        var boundedLength = Math.Min(rawBytes.Length, 32);
        var decoded = Encoding.UTF8.GetString(rawBytes[..boundedLength]);
        return SanitizeText(decoded, maxLength);
    }

    public static string? SanitizeText(string? value, int maxLength = MaxNameLength)
    {
        if (string.IsNullOrEmpty(value) || maxLength <= 0)
        {
            return null;
        }

        var sb = new StringBuilder(Math.Min(value.Length, maxLength));
        for (var i = 0; i < value.Length && sb.Length < maxLength; i++)
        {
            var ch = value[i];
            if (char.IsControl(ch))
            {
                continue;
            }

            if (sb.Length == 0 && char.IsWhiteSpace(ch))
            {
                continue;
            }

            sb.Append(ch);
        }

        var trimmed = sb.ToString().TrimEnd();
        if (trimmed.Length == 0)
        {
            return null;
        }

        return trimmed.Length > maxLength ? trimmed[..maxLength] : trimmed;
    }

    public static T[] TakeBounded<T>(IEnumerable<T> source, int maxItems, out bool truncated)
    {
        ArgumentNullException.ThrowIfNull(source);

        truncated = false;
        if (maxItems <= 0)
        {
            using var enumerator = source.GetEnumerator();
            truncated = enumerator.MoveNext();
            return [];
        }

        var list = new List<T>(Math.Min(maxItems, 64));
        foreach (var item in source)
        {
            if (list.Count >= maxItems)
            {
                truncated = true;
                break;
            }

            list.Add(item);
        }

        return list.ToArray();
    }

    private static bool TryGetValidElapsedSeconds(TimeSpan elapsed, out double seconds)
    {
        seconds = elapsed.TotalSeconds;
        return elapsed > TimeSpan.Zero && double.IsFinite(seconds) && seconds > 0.0;
    }

    private static double? ComputeValidatedRate(ulong delta, double seconds, double? linkSpeedMbps)
    {
        var rate = delta / seconds;
        if (!double.IsFinite(rate) || rate < 0.0)
        {
            return null;
        }

        var maxRate = ComputeMaxPlausibleBytesPerSecond(linkSpeedMbps);
        if (rate > maxRate)
        {
            return null;
        }

        return Math.Round(rate, 2, MidpointRounding.AwayFromZero);
    }

    private static double ComputeMaxPlausibleBytesPerSecond(double? linkSpeedMbps)
    {
        if (linkSpeedMbps is > 0.0 && double.IsFinite(linkSpeedMbps.Value))
        {
            // 1 Mbps = 125,000 B/s; allow 4x headroom (floor 125 MB/s) for bursty/virtual NICs.
            var headroom = Math.Max(linkSpeedMbps.Value * 125_000.0 * 4.0, 125_000_000.0);
            return Math.Min(headroom, AbsoluteMaxBytesPerSecond);
        }

        return AbsoluteMaxBytesPerSecond;
    }
}
