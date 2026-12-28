namespace DiagSpan.Central.Mcp;

public static class McpTokenScopes
{
    public const string Read = "read";
    public const string Refresh = "refresh";
    public const string Connectivity = "connectivity";
    public const string History = "history";

    public static readonly IReadOnlyList<string> OrderedAll =
        [Read, Refresh, Connectivity, History];

    public static bool IsValid(string? scope)
        => scope is Read or Refresh or Connectivity or History;

    public static string Serialize(IReadOnlyList<string> scopes)
        => string.Join(',', OrderedAll.Where(s => scopes.Contains(s, StringComparer.Ordinal)));

    public static IReadOnlyList<string> Deserialize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [];
        }

        var parts = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return OrderedAll.Where(s => parts.Contains(s, StringComparer.Ordinal)).ToList();
    }
}

public sealed record McpTokenDto(
    string Id,
    string Name,
    string UserId,
    string Username,
    string Provider,
    IReadOnlyList<string> Scopes,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? LastUsedAtUtc,
    DateTimeOffset? RevokedAtUtc);

public sealed record McpUserTokensResponse(
    bool Enabled,
    bool UserEnabled,
    bool AllowHistory,
    IReadOnlyList<McpTokenDto> Tokens);

public sealed record CreateMcpTokenResponse(
    McpTokenDto Token,
    string Secret);

public sealed record McpAdminUserDto(
    string UserId,
    string Username,
    string Provider,
    bool Enabled,
    bool AllowHistory);

public sealed record McpCallLogDto(
    DateTimeOffset AtUtc,
    string Username,
    string TokenId,
    string Tool,
    string Outcome);

public sealed record McpAdminSummaryResponse(
    bool Enabled,
    int RequestsPerMinute,
    IReadOnlyList<McpAdminUserDto> Users,
    IReadOnlyList<McpTokenDto> Tokens,
    IReadOnlyList<McpCallLogDto> Calls);
