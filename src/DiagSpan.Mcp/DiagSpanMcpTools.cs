using System.ComponentModel;
using DiagSpan.Core.Sessions;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace DiagSpan.Mcp;

internal enum DiagSpanToolErrorKind
{
    DeviceNotAvailable = 1,
    ReadSnapshotsUnavailable = 2,
}

internal static class McpToolErrorMessages
{
    public const string DeviceNotAvailable =
        "Device not found or no longer available. Call list_devices to retrieve current opaque device IDs.";

    public const string ReadSnapshotsUnavailable =
        "Active device snapshots are temporarily unavailable. Retry shortly.";

    public const string InvalidToolRequest =
        "Tool request could not be completed. Verify the tool name and arguments, then call list_devices to refresh available device IDs.";

    public static string FromKind(DiagSpanToolErrorKind kind) => kind switch
    {
        DiagSpanToolErrorKind.DeviceNotAvailable => DeviceNotAvailable,
        DiagSpanToolErrorKind.ReadSnapshotsUnavailable => ReadSnapshotsUnavailable,
        _ => InvalidToolRequest,
    };
}

internal static class DiagSpanToolErrorContext
{
    private static readonly AsyncLocal<Holder?> Current = new();

    public static void BeginScope() => Current.Value = new Holder();

    public static void Set(DiagSpanToolErrorKind kind)
    {
        var holder = Current.Value;
        if (holder is not null)
        {
            holder.Kind = kind;
        }
    }

    public static bool TryTake(out DiagSpanToolErrorKind kind)
    {
        var holder = Current.Value;
        if (holder?.Kind is DiagSpanToolErrorKind recorded)
        {
            holder.Kind = null;
            kind = recorded;
            return true;
        }

        kind = default;
        return false;
    }

    public static void EndScope() => Current.Value = null;

    private sealed class Holder
    {
        public DiagSpanToolErrorKind? Kind;
    }
}

[McpServerToolType]
internal sealed class DiagSpanMcpTools
{
    private readonly OpaqueDeviceSessionRegistry _registry;

    public DiagSpanMcpTools(OpaqueDeviceSessionRegistry registry)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
    }

    [McpServerTool(
        Name = "list_devices",
        Title = "List Connected Devices",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description("List currently connected, unexpired DiagSpan devices with a cached read-only overview snapshot using opaque session-scoped device IDs. Does not trigger a remote refresh.")]
    public McpDeviceListResult ListDevices()
    {
        try
        {
            var eligible = _registry.ListEligibleDevices();
            var summaries = new List<McpDeviceSummary>(eligible.Count);

            foreach (var (deviceId, snapshot) in eligible)
            {
                summaries.Add(OverviewSanitizer.ToDeviceSummary(deviceId, snapshot));
            }

            return new McpDeviceListResult(summaries);
        }
        catch
        {
            DiagSpanToolErrorContext.Set(DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
            throw new McpException(string.Empty);
        }
    }

    [McpServerTool(
        Name = "get_overview",
        Title = "Get Device Overview",
        ReadOnly = true,
        Destructive = false,
        Idempotent = true,
        OpenWorld = false,
        UseStructuredContent = true)]
    [Description(
        "Get the strictly whitelisted, read-only cached overview snapshot for a currently connected opaque deviceId without triggering a remote client refresh. " +
        "Returns sanitized basic fields (clientVersion, windowsMajorVersion, windowsBuild, osArchitecture, uptimeSeconds, collectedAtUtc) and, when provided by the client, a sanitized diagnostics summary (collectedAtUtc, cpuUsage, physicalMemory, systemDrive, processes count and top-5 working-set sizes without process names, services state counts, networkInterfaces counts, and systemEvents/applicationEvents severity counts plus top-10 numeric event IDs without provider/source names or message text). " +
        "Always check collectedAtUtc for snapshot freshness and each field's availability status (unavailable fields have null value and must not be treated as zero). " +
        "Because event IDs omit provider/source names and message text, never determine root cause from an event ID alone.")]
    public McpDeviceOverviewResult GetOverview(
        [Description("Opaque deviceId returned by list_devices for the current MCP host session.")] string deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            DiagSpanToolErrorContext.Set(DiagSpanToolErrorKind.DeviceNotAvailable);
            throw new McpException(string.Empty);
        }

        bool found;
        DeviceSessionSnapshot? snapshot;
        try
        {
            found = _registry.TryResolveEligibleSession(deviceId, out snapshot);
        }
        catch
        {
            DiagSpanToolErrorContext.Set(DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
            throw new McpException(string.Empty);
        }

        if (!found || snapshot is null)
        {
            DiagSpanToolErrorContext.Set(DiagSpanToolErrorKind.DeviceNotAvailable);
            throw new McpException(string.Empty);
        }

        try
        {
            return OverviewSanitizer.ToDeviceOverview(deviceId, snapshot);
        }
        catch
        {
            DiagSpanToolErrorContext.Set(DiagSpanToolErrorKind.ReadSnapshotsUnavailable);
            throw new McpException(string.Empty);
        }
    }
}
