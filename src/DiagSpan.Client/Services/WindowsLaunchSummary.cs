using System.Globalization;
using System.Runtime.InteropServices;
using DiagSpan.Core.Overview;

namespace DiagSpan.Client.Services;

internal static class WindowsLaunchSummary
{
    // A stalled WMI provider must not accumulate new workers across refreshes.
    private static readonly SemaphoreSlim Gate = new(1, 1);

    internal static Task<ProcessDetail[]> CollectAsync(ProcessDetail[] snapshot, CancellationToken ct)
        => Task.Run(() =>
        {
            if (!Gate.Wait(0, ct)) return snapshot;
            try { return Collect(snapshot, ct); }
            finally { Gate.Release(); }
        }, ct);

    private static ProcessDetail[] Collect(ProcessDetail[] snapshot, CancellationToken ct)
    {
        var selected = snapshot.Select((item, index) => (item, index))
            .Where(p => p.item.Pid is > 0 && p.item.StartTime.HasValue)
            .Take(DetailLimits.MaxProcesses).ToDictionary(p => p.item.Pid!.Value);
        if (selected.Count == 0) return snapshot;
        var result = snapshot.ToArray();
        object? locator = null, connection = null, rows = null;
        try
        {
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (type is null) return snapshot;
            locator = Activator.CreateInstance(type);
            if (locator is null) return snapshot;
            connection = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            var where = string.Join(" OR ", selected.Keys.Select(id => $"ProcessId={id.ToString(CultureInfo.InvariantCulture)}"));
            rows = ((dynamic)connection).ExecQuery("SELECT ProcessId, CreationDate, CommandLine FROM Win32_Process WHERE " + where, "WQL", 48);
            foreach (object row in (System.Collections.IEnumerable)rows)
            {
                try
                {
                    ct.ThrowIfCancellationRequested();
                    var pid = (int)((dynamic)row).ProcessId;
                    if (!selected.TryGetValue(pid, out var entry)) continue;
                    // Never attribute arguments to a new process that reused a sampled PID.
                    string? created = ((dynamic)row).CreationDate;
                    if (!MatchesStart(created, entry.item.StartTime!.Value)) continue;
                    string? command = ((dynamic)row).CommandLine;
                    if (string.IsNullOrWhiteSpace(command)) continue;
                    result[entry.index] = entry.item with { SanitizedArguments = SensitiveDiagnostics.ArgumentSummary(command) };
                }
                catch (COMException) { /* Process exited or access denied. */ }
                finally { Release(row); }
            }
            return result;
        }
        finally
        {
            Release(rows);
            Release(connection);
            Release(locator);
        }
    }

    private static bool MatchesStart(string? value, DateTimeOffset start)
    {
        if (value is not { Length: 25 } || value[21] is not ('+' or '-')
            || !int.TryParse(value.AsSpan(22), NumberStyles.None, CultureInfo.InvariantCulture, out var offset)
            || offset > 840 || !DateTime.TryParseExact(value.AsSpan(0, 21), "yyyyMMddHHmmss.ffffff",
                CultureInfo.InvariantCulture, DateTimeStyles.None, out var local)) return false;
        var instant = new DateTimeOffset(local, TimeSpan.FromMinutes(value[21] == '-' ? -offset : offset));
        return (instant - start).Duration() < TimeSpan.FromMilliseconds(1);
    }

    private static void Release(object? instance)
    {
        if (instance is not null && Marshal.IsComObject(instance)) Marshal.ReleaseComObject(instance);
    }
}
