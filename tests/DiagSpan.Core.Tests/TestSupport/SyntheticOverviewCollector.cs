using DiagSpan.Core.Overview;

namespace DiagSpan.Core.Tests.TestSupport;

/// <summary>
/// Synthetic overview collector for isolated tests. Never reads real machine info.
/// </summary>
public sealed class SyntheticOverviewCollector : ISystemOverviewCollector
{
    private readonly Func<string, int, CancellationToken, Task<SystemOverview>> _factory;
    private int _invocationCount;

    public SyntheticOverviewCollector(
        string computerName = "TEST-HOST-01",
        string windowsVersion = "Windows 11 Enterprise (Synthetic)",
        string windowsBuild = "26100.1",
        string osArchitecture = "X64",
        string clientVersion = "0.1.0",
        TimeProvider? timeProvider = null)
    {
        var clock = timeProvider ?? TimeProvider.System;
        _factory = (deviceId, count, _) => Task.FromResult(new SystemOverview
        {
            DeviceId = deviceId,
            ComputerName = OverviewField<string>.FromValue(computerName),
            WindowsVersion = OverviewField<string>.FromValue(windowsVersion),
            WindowsBuild = OverviewField<string>.FromValue(windowsBuild),
            OsArchitecture = OverviewField<string>.FromValue(osArchitecture),
            Uptime = OverviewField<TimeSpan?>.FromValue(TimeSpan.FromHours(12) + TimeSpan.FromMinutes(count)),
            ClientVersion = clientVersion,
            CollectedAtUtc = clock.GetUtcNow(),
        });
    }

    public SyntheticOverviewCollector(Func<string, int, CancellationToken, Task<SystemOverview>> customFactory)
    {
        _factory = customFactory ?? throw new ArgumentNullException(nameof(customFactory));
    }

    public int InvocationCount => Volatile.Read(ref _invocationCount);

    public Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken)
    {
        var sequence = Interlocked.Increment(ref _invocationCount);
        return _factory(deviceId, sequence, cancellationToken);
    }
}
