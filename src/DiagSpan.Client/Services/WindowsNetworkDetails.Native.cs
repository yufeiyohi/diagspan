using System.Runtime.InteropServices;

namespace DiagSpan.Client.Services;

public static partial class WindowsNetworkDetails
{
    private static class NativeMethods
    {
        // Address families (ws2def.h)
        internal const ushort AfUnspec = 0;
        internal const ushort AfInet = 2;
        internal const ushort AfInet6 = 23;

        // Win32 / IP Helper error codes
        internal const uint ErrorSuccess = 0;
        internal const uint ErrorAccessDenied = 5;
        internal const uint ErrorNotSupported = 50;
        internal const uint ErrorInsufficientBuffer = 122;
        internal const uint ErrorNoData = 232;

        // TCP_TABLE_CLASS (iprtrmib.h)
        internal const int TcpTableOwnerPidAll = 5;
        internal const uint MibTcpStateListen = 2;

        // MIB_TCPTABLE_OWNER_PID / MIB_TCP6TABLE_OWNER_PID layout (tcpmib.h)
        internal const int TcpTableEntriesOffset = 4;
        internal const int MibTcpRowOwnerPidSize = 24;
        internal const int MibTcp6RowOwnerPidSize = 56;

        // MIB_IF_TABLE2 / MIB_IF_ROW2 verified byte offsets (netioapi.h, /Zp8)
        internal const int MibIfTable2TableOffset = 8;
        internal const int MibIfRow2Size = 1352;
        internal const int MibIfRow2InterfaceIndexOffset = 8;
        internal const int MibIfRow2FlagsOffset = 1152;
        internal const byte MibIfFlagFilterInterface = 0x02;
        internal const int MibIfRow2TransmitLinkSpeedOffset = 1192;
        internal const int MibIfRow2ReceiveLinkSpeedOffset = 1200;
        internal const int MibIfRow2InOctetsOffset = 1208;
        internal const int MibIfRow2InDiscardsOffset = 1232;
        internal const int MibIfRow2InErrorsOffset = 1240;
        internal const int MibIfRow2OutOctetsOffset = 1280;
        internal const int MibIfRow2OutDiscardsOffset = 1304;
        internal const int MibIfRow2OutErrorsOffset = 1312;

        // MIB_IPFORWARD_TABLE2 / MIB_IPFORWARD_ROW2 verified byte offsets (netioapi.h, /Zp8)
        internal const int MibIpForwardTable2TableOffset = 8;
        internal const int MibIpForwardRow2Size = 104;
        internal const int MibIpForwardRow2InterfaceIndexOffset = 8;
        internal const int MibIpForwardRow2DestinationPrefixOffset = 12;
        internal const int MibIpForwardRow2PrefixLengthOffset = 40;
        internal const int MibIpForwardRow2NextHopOffset = 44;
        internal const int MibIpForwardRow2MetricOffset = 84;

        // WLAN API constants & verified byte offsets (wlanapi.h)
        internal const uint WlanClientVersionVista = 2;
        internal const uint WlanInterfaceStateConnected = 1;
        internal const int WlanIntfOpcodeCurrentConnection = 7;
        internal const int WlanIntfOpcodeChannelNumber = 8;
        internal const int Dot11BssTypeAny = 3;

        internal const int WlanInterfaceListItemsOffset = 8;
        internal const int WlanInterfaceInfoSize = 532;
        internal const int WlanInterfaceInfoStateOffset = 528;

        internal const int WlanConnectionAttributesMinSize = 588;
        internal const int WlanConnSsidLengthOffset = 520;
        internal const int WlanConnSsidBytesOffset = 524;
        internal const int WlanConnBssidOffset = 560;
        internal const int WlanConnPhyTypeOffset = 568;
        internal const int WlanConnSignalQualityOffset = 576;

        internal const int WlanBssListEntriesOffset = 8;
        internal const int WlanBssEntrySize = 360;
        internal const int WlanBssEntryBssidOffset = 40;
        internal const int WlanBssEntryChCenterFrequencyOffset = 92;

        // COM Firewall Policy CLSID (HNetCfg.FwPolicy2)
        internal static readonly Guid NetFwPolicy2Clsid = new("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD");
        internal const int HResultAccessDenied = unchecked((int)0x80070005);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        internal static extern uint GetIfTable2(out IntPtr table);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        internal static extern uint GetIpForwardTable2(ushort family, out IntPtr table);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        internal static extern void FreeMibTable(IntPtr memory);

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        internal static extern uint GetExtendedTcpTable(
            IntPtr tcpTable,
            ref uint size,
            [MarshalAs(UnmanagedType.Bool)] bool order,
            uint ulAf,
            int tableClass,
            uint reserved);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        internal static extern uint WlanOpenHandle(
            uint clientVersion,
            IntPtr reserved,
            out uint negotiatedVersion,
            out IntPtr clientHandle);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        internal static extern uint WlanCloseHandle(
            IntPtr clientHandle,
            IntPtr reserved);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        internal static extern uint WlanEnumInterfaces(
            IntPtr clientHandle,
            IntPtr reserved,
            out IntPtr interfaceList);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        internal static extern uint WlanQueryInterface(
            IntPtr clientHandle,
            ref Guid interfaceGuid,
            int opCode,
            IntPtr reserved,
            out uint dataSize,
            out IntPtr data,
            IntPtr opcodeValueType);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        internal static extern uint WlanGetNetworkBssList(
            IntPtr clientHandle,
            ref Guid interfaceGuid,
            IntPtr dot11Ssid,
            int dot11BssType,
            [MarshalAs(UnmanagedType.Bool)] bool securityEnabled,
            IntPtr reserved,
            out IntPtr wlanBssList);

        [DllImport("wlanapi.dll", ExactSpelling = true)]
        internal static extern void WlanFreeMemory(IntPtr memory);
    }
}
