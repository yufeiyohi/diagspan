using System.Net;
using DiagSpan.Core.Overview;
using Xunit;

namespace DiagSpan.Core.Tests;

public sealed class NetworkDetailMetricsTests
{
    [Fact]
    public void CalculateBytesPerSecond_NormalIncrease_ReturnsRoundedRate()
    {
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: 1_000UL,
            secondSample: 3_500UL,
            elapsed: TimeSpan.FromMilliseconds(500));

        Assert.Equal(5_000.0, rate);
    }

    [Fact]
    public void CalculateBytesPerSecond_ZeroDeltaWithPositiveElapsed_ReturnsZero()
    {
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: 42_000UL,
            secondSample: 42_000UL,
            elapsed: TimeSpan.FromMilliseconds(250));

        Assert.Equal(0.0, rate);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-500)]
    public void CalculateBytesPerSecond_NonPositiveElapsed_ReturnsNull(int elapsedMs)
    {
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: 1_000UL,
            secondSample: 2_000UL,
            elapsed: TimeSpan.FromMilliseconds(elapsedMs));

        Assert.Null(rate);
    }

    [Fact]
    public void CalculateBytesPerSecond_UInt64WrapBoundary_ComputesExactWrappedDelta()
    {
        // Wrap from ulong.MaxValue - 499 to 500 => delta = 500 + 500 = 1000 bytes in 0.5s => 2000 B/s
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: ulong.MaxValue - 499UL,
            secondSample: 500UL,
            elapsed: TimeSpan.FromMilliseconds(500));

        Assert.Equal(2_000.0, rate);
    }

    [Fact]
    public void CalculateBytesPerSecond_UInt64ExactMaxToZeroWrap_ComputesOneByteDelta()
    {
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: ulong.MaxValue,
            secondSample: 0UL,
            elapsed: TimeSpan.FromSeconds(1));

        Assert.Equal(1.0, rate);
    }

    [Fact]
    public void CalculateBytesPerSecond_UInt64CounterResetRegression_ReturnsNull()
    {
        // Interface bounce / counter reset (not a near-MaxValue wrap) must not produce a fake huge rate.
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: 5_000_000UL,
            secondSample: 1_000UL,
            elapsed: TimeSpan.FromMilliseconds(250));

        Assert.Null(rate);
    }

    [Fact]
    public void CalculateBytesPerSecond_ImplausiblyHighRate_ReturnsNull()
    {
        // Exceeds physical ceiling even without wrap.
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: 0UL,
            secondSample: ulong.MaxValue,
            elapsed: TimeSpan.FromSeconds(1));

        Assert.Null(rate);
    }

    [Fact]
    public void CalculateBytesPerSecond_WithLinkSpeedCap_RejectsSpikeAboveHeadroom()
    {
        // 100 Mbps link (~12.5 MB/s). 10 GB/s over 1s is impossible even with burst headroom.
        var rate = NetworkDetailMetrics.CalculateBytesPerSecond(
            firstSample: 0UL,
            secondSample: 10_000_000_000UL,
            elapsed: TimeSpan.FromSeconds(1),
            linkSpeedMbps: 100.0);

        Assert.Null(rate);
    }

    [Fact]
    public void CalculateUInt32BytesPerSecond_WrapBoundary_ComputesExactWrappedDelta()
    {
        // Wrap from uint.MaxValue - 249 to 750 => delta = 250 + 750 = 1000 bytes in 0.25s => 4000 B/s
        var rate = NetworkDetailMetrics.CalculateUInt32BytesPerSecond(
            firstSample: uint.MaxValue - 249U,
            secondSample: 750U,
            elapsed: TimeSpan.FromMilliseconds(250));

        Assert.Equal(4_000.0, rate);
    }

    [Fact]
    public void CalculateUInt32BytesPerSecond_ExactMaxToZeroWrap_ComputesOneByteDelta()
    {
        var rate = NetworkDetailMetrics.CalculateUInt32BytesPerSecond(
            firstSample: uint.MaxValue,
            secondSample: 0U,
            elapsed: TimeSpan.FromSeconds(1));

        Assert.Equal(1.0, rate);
    }

    [Fact]
    public void CalculateUInt32BytesPerSecond_CounterResetOn1GbpsLink_ReturnsNull()
    {
        // Counter resets from 10_000_000 to 500 in 250ms => wrapped delta ~4.28 GB => ~17.1 GB/s, impossible on 1 Gbps link.
        var rate = NetworkDetailMetrics.CalculateUInt32BytesPerSecond(
            firstSample: 10_000_000U,
            secondSample: 500U,
            elapsed: TimeSpan.FromMilliseconds(250),
            linkSpeedMbps: 1_000.0);

        Assert.Null(rate);
    }

    [Fact]
    public void CalculateUInt32BytesPerSecond_NonPositiveElapsed_ReturnsNull()
    {
        var rate = NetworkDetailMetrics.CalculateUInt32BytesPerSecond(
            firstSample: 100U,
            secondSample: 200U,
            elapsed: TimeSpan.Zero);

        Assert.Null(rate);
    }

    [Fact]
    public void BuildAdapterStatistics_DualSampleWithWrapResetAndTruncation_ComputesDeterministicResults()
    {
        var first = new Dictionary<int, AdapterCounterSample>
        {
            [2] = new(2, ulong.MaxValue - 99UL, 1_000UL, 1, 2, 3, 4, LinkSpeedMbps: 1_000),
            [1] = new(1, 50_000UL, 10_000UL, 0, 0, 0, 0, LinkSpeedMbps: 1_000),
            [3] = new(3, 100UL, 200UL, 0, 0, 0, 0, LinkSpeedMbps: 1_000),
        };

        var second = new Dictionary<int, AdapterCounterSample>
        {
            // Adapter 1: Rx reset (50_000 -> 100 => null), Tx normal (+2500 in 0.5s => 5000 B/s), overflow error count => null
            [1] = new(1, 100UL, 12_500UL, (ulong)long.MaxValue + 1UL, 5, 6, 7, LinkSpeedMbps: 1_000),
            // Adapter 2: Rx wrapped (+200 in 0.5s => 400 B/s), Tx unchanged (0 B/s)
            [2] = new(2, 100UL, 1_000UL, 10, 20, 30, 40, LinkSpeedMbps: 1_000),
            // Adapter 3: normal, should be truncated when maxItems == 2
            [3] = new(3, 600UL, 700UL, 0, 0, 0, 0, LinkSpeedMbps: 1_000),
            // Adapter 4: only present in second sample (no baseline rate, but still has cumulative error/discard counters)
            [4] = new(4, 900UL, 900UL, 1, 2, 3, 4, LinkSpeedMbps: 1_000),
        };

        var result = NetworkDetailMetrics.BuildAdapterStatistics(
            first,
            second,
            TimeSpan.FromMilliseconds(500),
            maxItems: 2,
            out var truncated);

        Assert.True(truncated);
        Assert.Equal(2, result.Length);

        Assert.Equal(1, result[0].InterfaceIndex);
        Assert.Null(result[0].BytesReceivedPerSec);
        Assert.Equal(5_000.0, result[0].BytesSentPerSec);
        Assert.Null(result[0].PacketsReceivedErrors);
        Assert.Equal(5L, result[0].PacketsOutboundErrors);
        Assert.Equal(6L, result[0].PacketsReceivedDiscards);
        Assert.Equal(7L, result[0].PacketsOutboundDiscards);

        Assert.Equal(2, result[1].InterfaceIndex);
        Assert.Equal(400.0, result[1].BytesReceivedPerSec);
        Assert.Equal(0.0, result[1].BytesSentPerSec);
        Assert.Equal(10L, result[1].PacketsReceivedErrors);
        Assert.Equal(20L, result[1].PacketsOutboundErrors);
        Assert.Equal(30L, result[1].PacketsReceivedDiscards);
        Assert.Equal(40L, result[1].PacketsOutboundDiscards);
    }

    [Fact]
    public void BuildAdapterStatistics_AdapterAppearsOnlyInSecondSample_RatesAreNullNotZero()
    {
        var first = new Dictionary<int, AdapterCounterSample>();
        var second = new Dictionary<int, AdapterCounterSample>
        {
            [5] = new(5, 1_000UL, 2_000UL, 1, 2, 3, 4),
        };

        var result = NetworkDetailMetrics.BuildAdapterStatistics(
            first,
            second,
            TimeSpan.FromMilliseconds(250),
            maxItems: 10,
            out var truncated);

        Assert.False(truncated);
        var entry = Assert.Single(result);
        Assert.Equal(5, entry.InterfaceIndex);
        Assert.Null(entry.BytesReceivedPerSec);
        Assert.Null(entry.BytesSentPerSec);
        Assert.Equal(1L, entry.PacketsReceivedErrors);
        Assert.Equal(2L, entry.PacketsOutboundErrors);
        Assert.Equal(3L, entry.PacketsReceivedDiscards);
        Assert.Equal(4L, entry.PacketsOutboundDiscards);
    }

    [Theory]
    [InlineData(0UL, null)]
    [InlineData(ulong.MaxValue, null)]
    [InlineData(1_000_000_000UL, 1_000.0)]
    [InlineData(2_500_000_000UL, 2_500.0)]
    [InlineData(54_000_000UL, 54.0)]
    public void BitsPerSecondToMbps_HandlesValidAndSentinelValues(ulong bps, double? expectedMbps)
    {
        Assert.Equal(expectedMbps, NetworkDetailMetrics.BitsPerSecondToMbps(bps));
    }

    [Fact]
    public void FormatMacAddress_FormatsValidAndRejectsEmptyOrAllZero()
    {
        Assert.Equal("AA-BB-CC-01-02-0F", NetworkDetailMetrics.FormatMacAddress([0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x0F]));
        Assert.Null(NetworkDetailMetrics.FormatMacAddress([]));
        Assert.Null(NetworkDetailMetrics.FormatMacAddress([0, 0, 0, 0, 0, 0]));
        Assert.Null(NetworkDetailMetrics.FormatMacAddress([0xAA, 0xBB]));
    }

    [Theory]
    [InlineData(0x5000U, 80)]
    [InlineData(0xBB01U, 443)]
    [InlineData(0xFFFF5000U, 80)] // upper 16 bits garbage must be ignored
    [InlineData(0x0000U, 0)]
    public void NetworkOrderPortToHostPort_ConvertsLow16BitsCorrectly(uint rawPort, int expectedPort)
    {
        Assert.Equal(expectedPort, NetworkDetailMetrics.NetworkOrderPortToHostPort(rawPort));
    }

    [Theory]
    [InlineData(0, "0.0.0.0")]
    [InlineData(8, "255.0.0.0")]
    [InlineData(24, "255.255.255.0")]
    [InlineData(32, "255.255.255.255")]
    [InlineData(-1, null)]
    [InlineData(33, null)]
    public void PrefixLengthToIpv4Mask_HandlesValidAndInvalidPrefixLengths(int prefixLength, string? expected)
    {
        Assert.Equal(expected, NetworkDetailMetrics.PrefixLengthToIpv4Mask(prefixLength));
    }

    [Fact]
    public void FormatPrefix_ValidatesAddressFamilyAndPrefixLength()
    {
        Assert.Equal("192.168.1.0/24", NetworkDetailMetrics.FormatPrefix(IPAddress.Parse("192.168.1.0"), 24));
        Assert.Equal("0.0.0.0/0", NetworkDetailMetrics.FormatPrefix(IPAddress.Any, 0));
        Assert.Equal("fe80::/64", NetworkDetailMetrics.FormatPrefix(IPAddress.Parse("fe80::"), 64));
        Assert.Null(NetworkDetailMetrics.FormatPrefix(IPAddress.Any, 33));
        Assert.Null(NetworkDetailMetrics.FormatPrefix(IPAddress.IPv6Any, 129));
        Assert.Null(NetworkDetailMetrics.FormatPrefix(null, 24));
    }

    [Theory]
    [InlineData(2412000U, "2.4 GHz", 1)]
    [InlineData(2437000U, "2.4 GHz", 6)]
    [InlineData(2462000U, "2.4 GHz", 11)]
    [InlineData(2484000U, "2.4 GHz", 14)]
    [InlineData(5180000U, "5 GHz", 36)]
    [InlineData(5745000U, "5 GHz", 149)]
    [InlineData(5955000U, "6 GHz", 1)]
    [InlineData(6115000U, "6 GHz", 33)]
    [InlineData(5935000U, "6 GHz", 2)]
    [InlineData(0U, null, null)]
    [InlineData(9999999U, null, null)]
    public void TryConvertWifiFrequencyKhz_MapsBandsAndChannels(uint freqKhz, string? expectedBand, int? expectedChannel)
    {
        var ok = NetworkDetailMetrics.TryConvertWifiFrequencyKhz(freqKhz, out var band, out var channel);
        Assert.Equal(expectedBand is not null, ok);
        Assert.Equal(expectedBand, band);
        Assert.Equal(expectedChannel, channel);
    }

    [Fact]
    public void MapFirewallActions_DistinguishesComAndRegistryEncodings()
    {
        // COM NET_FW_ACTION: 0 = Block, 1 = Allow
        Assert.Equal("Block", NetworkDetailMetrics.MapFirewallComAction(0));
        Assert.Equal("Allow", NetworkDetailMetrics.MapFirewallComAction(1));
        Assert.Null(NetworkDetailMetrics.MapFirewallComAction(2));

        // Registry DefaultInboundAction: 0 = Allow, 1 = Block
        Assert.Equal("Allow", NetworkDetailMetrics.MapFirewallRegistryAction(0));
        Assert.Equal("Block", NetworkDetailMetrics.MapFirewallRegistryAction(1));
        Assert.Null(NetworkDetailMetrics.MapFirewallRegistryAction(2));
    }

    [Fact]
    public void SanitizeSsidAndText_StripsControlCharsAndCapsLength()
    {
        Assert.Equal("CorpWiFi", NetworkDetailMetrics.SanitizeSsid("Corp\0Wi\r\nFi"u8));
        Assert.Null(NetworkDetailMetrics.SanitizeSsid("\0\r\n   "u8));
        Assert.Equal("abc", NetworkDetailMetrics.SanitizeText("  a\tb\ncdef  ", maxLength: 3));
        Assert.Null(NetworkDetailMetrics.SanitizeText("   \t\r\n  ", maxLength: 32));
    }

    [Fact]
    public void TakeBounded_CapsItemsAndReportsTruncation()
    {
        var capped = NetworkDetailMetrics.TakeBounded([1, 2, 3, 4], maxItems: 2, out var truncated);
        Assert.True(truncated);
        Assert.Equal([1, 2], capped);

        var exact = NetworkDetailMetrics.TakeBounded([1, 2], maxItems: 2, out var truncatedExact);
        Assert.False(truncatedExact);
        Assert.Equal([1, 2], exact);
    }

    [Theory]
    [InlineData(1U, "Closed")]
    [InlineData(2U, "Listen")]
    [InlineData(5U, "Established")]
    [InlineData(11U, "TimeWait")]
    [InlineData(0U, null)]
    [InlineData(99U, null)]
    public void FormatTcpState_MapsValidAndUnknownStates(uint rawState, string? expected)
    {
        Assert.Equal(expected, NetworkDetailMetrics.FormatTcpState(rawState));
    }

    [Theory]
    [InlineData(5U, 6, "2.4 GHz")]
    [InlineData(6U, 11, "2.4 GHz")]
    [InlineData(4U, 36, "5 GHz")]
    [InlineData(8U, 149, "5 GHz")]
    [InlineData(7U, 1, "2.4 GHz")]
    [InlineData(7U, 36, "5 GHz")]
    [InlineData(9U, 1, null)]   // 802.11ax (HE) channel 1 overlaps 2.4 GHz & 6 GHz -> must not guess
    [InlineData(10U, 37, null)] // 802.11be (EHT) -> must not guess without frequency
    public void InferWifiBandFromPhyAndChannel_OnlyInfersUnambiguousCases(uint phyType, int? channel, string? expected)
    {
        Assert.Equal(expected, NetworkDetailMetrics.InferWifiBandFromPhyAndChannel(phyType, channel));
    }

    [Theory]
    [InlineData(0U, 0)]
    [InlineData(82U, 82)]
    [InlineData(100U, 100)]
    [InlineData(101U, null)]
    public void NormalizeSignalQuality_RejectsOutOfRangeValues(uint rawQuality, int? expected)
    {
        Assert.Equal(expected, NetworkDetailMetrics.NormalizeSignalQuality(rawQuality));
    }

    [Theory]
    [InlineData(-1L, null)]
    [InlineData(0L, null)]
    [InlineData(long.MaxValue, null)]
    [InlineData(1_000_000_000L, 1_000.0)]
    public void BitsPerSecondToMbps_SignedOverload_HandlesSentinels(long bps, double? expected)
    {
        Assert.Equal(expected, NetworkDetailMetrics.BitsPerSecondToMbps(bps));
    }

    [Theory]
    [InlineData(0U, 0)]
    [InlineData((uint)int.MaxValue, int.MaxValue)]
    [InlineData((uint)int.MaxValue + 1U, null)]
    public void ToSafeNonNegativeInt_RejectsOverflow(uint raw, int? expected)
    {
        Assert.Equal(expected, NetworkDetailMetrics.ToSafeNonNegativeInt(raw));
    }
}
