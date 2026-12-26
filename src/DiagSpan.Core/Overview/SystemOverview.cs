using System.Text.Json.Serialization;

namespace DiagSpan.Core.Overview;

public enum FieldAvailabilityStatus
{
    Available = 0,
    RestrictedByPolicy = 1,
    InsufficientPermissions = 2,
    Unavailable = 3,
    TimedOut = 4,
    UnknownError = 5,
}

public sealed record OverviewField<T>(
    T? Value,
    FieldAvailabilityStatus Status,
    string? SafeReasonCode = null)
{
    public bool IsAvailable => Status == FieldAvailabilityStatus.Available;

    public static OverviewField<T> FromValue(T value)
        => new(value, FieldAvailabilityStatus.Available, null);

    public static OverviewField<T> Unavailable(FieldAvailabilityStatus status, string safeReasonCode)
    {
        if (status == FieldAvailabilityStatus.Available)
        {
            throw new ArgumentException("Unavailable field cannot use Available status.", nameof(status));
        }

        if (string.IsNullOrWhiteSpace(safeReasonCode))
        {
            throw new ArgumentException("Safe reason code is required for unavailable fields.", nameof(safeReasonCode));
        }

        return new OverviewField<T>(default, status, safeReasonCode);
    }
}

public sealed record SystemOverview
{
    public required string DeviceId { get; init; }
    public required OverviewField<string> ComputerName { get; init; }
    public required OverviewField<string> WindowsVersion { get; init; }
    public required OverviewField<string> WindowsBuild { get; init; }
    public required OverviewField<string> OsArchitecture { get; init; }
    public required OverviewField<TimeSpan?> Uptime { get; init; }
    public required string ClientVersion { get; init; }
    public required DateTimeOffset CollectedAtUtc { get; init; }
    public SystemDiagnosticsSummary? Diagnostics { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool RemoteMcpConsent { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool LanHttpConsent { get; init; }

    [JsonIgnore]
    public DiagnosticDetails? Details { get; init; }
}

public interface ISystemOverviewCollector
{
    Task<SystemOverview> CollectAsync(string deviceId, CancellationToken cancellationToken);
}
