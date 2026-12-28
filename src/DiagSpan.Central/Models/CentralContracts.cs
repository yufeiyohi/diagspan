namespace DiagSpan.Central.Models;

public static class CentralRoles
{
    public const string Admin = "admin";
    public const string Lead = "lead";
    public const string Engineer = "engineer";
    public const string Viewer = "viewer";

    public static bool IsValid(string? role) => role is Admin or Lead or Engineer or Viewer;

    public static string DefaultLayoutFor(string role) => role switch
    {
        Engineer => CentralLayouts.Board,
        Admin or Lead or Viewer => CentralLayouts.Table,
        _ => CentralLayouts.Table,
    };
}

public static class CentralLayouts
{
    public const string Table = "table";
    public const string Board = "board";

    public static bool IsValid(string? layout) => layout is Table or Board;
}

public static class CentralAuthProviders
{
    public const string Local = "local";
    public const string Ldap = "ldap";

    public static bool IsValid(string? provider) => provider is Local or Ldap;
}

public sealed record AuthenticatedUser(
    string Provider,
    string UserKey,
    string Username,
    string Role)
{
    public IReadOnlyList<string> DirectoryGroupDns { get; init; } = [];
    public string? ScopeSnapshotHandle { get; init; }
}

public sealed record LoginRequest(
    string? Username,
    string? Password,
    string? Provider);

public sealed record MeResponse(
    string Username,
    string Role,
    string Layout,
    string CsrfToken);

public sealed record UpdateLayoutRequest(string? Layout);

public sealed record UpdateLayoutResponse(string Layout);

public sealed record ErrorResponse(string Error);

public sealed record HealthResponse(string Status);

public sealed record DashboardResponse(
    int ManagedCount,
    int OnlineCount,
    IReadOnlyList<PendingApprovalDto> Pending,
    IReadOnlyList<ActiveSessionDto> Sessions);

public sealed record PendingApprovalDto(
    string RequestId,
    string RemoteAddress,
    string ClientVersion,
    string Fingerprint,
    DateTimeOffset ExpiresAtUtc,
    string? GroupId,
    string? SuggestedGroupId);

public sealed record ActiveSessionDto(
    string SessionId,
    string ComputerName,
    string RemoteAddress,
    string ClientVersion,
    string? Owner,
    DateTimeOffset ConnectedAtUtc,
    string? GroupId);

public sealed record DeviceGroupDto(
    string Id,
    string Name,
    IReadOnlyList<string> Cidrs,
    IReadOnlyList<string> AdGroupDns);

public sealed record UpsertDeviceGroupRequest(
    string? Name,
    IReadOnlyList<string>? Cidrs,
    IReadOnlyList<string>? AdGroupDns);

public sealed record ManagedDeviceDto(
    string DeviceId,
    string ComputerName,
    string LastIp,
    string ClientVersion,
    DateTimeOffset LastSeenAtUtc,
    bool Online,
    string? GroupId,
    string? SuggestedGroupId,
    string? SessionId = null);

public sealed record AssignGroupRequest(string? GroupId);

public sealed record RevokeDeviceRequest(bool? Confirm);
