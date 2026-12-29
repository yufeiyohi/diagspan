using System.Text.Json;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;

namespace DiagSpan.Central.Mcp;

public static class McpManagementEndpoints
{
    public const int MaxTokenNameLength = 64;
    public const int MinExpiresInDays = 1;
    public const int MaxExpiresInDays = 365;

    public static void MapMcpManagementEndpoints(this WebApplication app)
    {
        app.MapGet("/api/mcp/tokens", HandleGetUserTokensAsync);
        app.MapPost("/api/mcp/tokens", HandleCreateUserTokenAsync);
        app.MapPost("/api/mcp/tokens/{id}/revoke", HandleRevokeOwnTokenAsync);

        app.MapGet("/api/admin/mcp", HandleAdminGetSummaryAsync);
        app.MapPut("/api/admin/mcp/settings", HandleAdminUpdateSettingsAsync);
        app.MapPut("/api/admin/mcp/users/{userId}", HandleAdminUpdateUserAsync);
        app.MapPost("/api/admin/mcp/tokens/{id}/revoke", HandleAdminRevokeTokenAsync);
    }

    private static async Task<IResult> HandleGetUserTokensAsync(
        HttpContext httpContext,
        IMcpStore mcpStore,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var settings = await mcpStore.GetSettingsAsync(ct);
        var mcpUser = await mcpStore.EnsureUserAsync(user!.Provider, user.UserKey, user.Username, timeProvider.GetUtcNow(), ct);
        var tokens = await mcpStore.GetTokensForUserAsync(mcpUser.UserId, ct);

        return Results.Ok(new McpUserTokensResponse(
            Enabled: settings.Enabled,
            UserEnabled: mcpUser.Enabled,
            AllowHistory: mcpUser.AllowHistory,
            Tokens: tokens));
    }

    private static async Task<IResult> HandleCreateUserTokenAsync(
        HttpContext httpContext,
        IMcpStore mcpStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var (parsedOk, name, expiresInDays, scopes) = await TryReadCreateTokenRequestAsync(httpContext.Request, ct);
        if (!parsedOk || name is null || scopes is null)
        {
            return Results.Json(
                new ErrorResponse("Invalid token request; provide name (1..64), expiresInDays (1..365), and unique scopes including 'read'."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);

        var nowUtc = timeProvider.GetUtcNow();
        var settings = await mcpStore.GetSettingsAsync(ct);
        var mcpUser = await mcpStore.EnsureUserAsync(user!.Provider, user.UserKey, user.Username, nowUtc, ct);

        if (!settings.Enabled || !mcpUser.Enabled)
        {
            return Results.Json(new ErrorResponse("MCP access is disabled."), statusCode: StatusCodes.Status403Forbidden);
        }

        if (string.Equals(user.Role, CentralRoles.Viewer, StringComparison.Ordinal)
            && (scopes.Contains(McpTokenScopes.Refresh, StringComparer.Ordinal)
                || scopes.Contains(McpTokenScopes.Connectivity, StringComparer.Ordinal)))
        {
            return Results.Json(new ErrorResponse("Viewers cannot issue refresh or connectivity tokens."), statusCode: StatusCodes.Status403Forbidden);
        }

        if (scopes.Contains(McpTokenScopes.History, StringComparer.Ordinal) && !mcpUser.AllowHistory)
        {
            return Results.Json(new ErrorResponse("History scope is not enabled for this user."), statusCode: StatusCodes.Status403Forbidden);
        }

        var (plaintextSecret, sha256Hex) = McpTokenSecretHelper.GenerateSecret();
        var expiresAtUtc = nowUtc.AddDays(expiresInDays);
        var created = await mcpStore.CreateTokenAsync(
            mcpUser.UserId,
            name,
            sha256Hex,
            scopes,
            nowUtc,
            expiresAtUtc,
            ct);

        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.McpTokenCreate, created.Id, "ok");

        var dto = new McpTokenDto(
            Id: created.Id,
            Name: created.Name,
            UserId: created.UserId,
            Username: mcpUser.Username,
            Provider: mcpUser.Provider,
            Scopes: created.Scopes,
            CreatedAtUtc: created.CreatedAtUtc,
            ExpiresAtUtc: created.ExpiresAtUtc,
            LastUsedAtUtc: created.LastUsedAtUtc,
            RevokedAtUtc: created.RevokedAtUtc);

        return Results.Json(
            new CreateMcpTokenResponse(dto, plaintextSecret),
            statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> HandleRevokeOwnTokenAsync(
        string id,
        HttpContext httpContext,
        IMcpStore mcpStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!await TryReadEmptyJsonObjectAsync(httpContext.Request, ct))
        {
            return Results.Json(new ErrorResponse("Request body must be an empty JSON object {}."), statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);

        var nowUtc = timeProvider.GetUtcNow();
        var mcpUser = await mcpStore.EnsureUserAsync(user!.Provider, user.UserKey, user.Username, nowUtc, ct);
        var status = await mcpStore.RevokeTokenAsync(id, mcpUser.UserId, nowUtc, ct);
        var outcome = status == McpTokenRevokeStatus.Revoked ? "ok" : status == McpTokenRevokeStatus.ForbiddenNotOwner ? "denied" : "not_found";
        await auditLogger.RecordAsync(
            AuditSources.Web,
            user.Username,
            AuditActions.McpTokenRevoke,
            status == McpTokenRevokeStatus.Revoked ? id.Trim() : null,
            outcome);

        return status switch
        {
            McpTokenRevokeStatus.Revoked => Results.NoContent(),
            McpTokenRevokeStatus.ForbiddenNotOwner =>
                Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden),
            _ => Results.Json(new ErrorResponse("Token was not found."), statusCode: StatusCodes.Status404NotFound),
        };
    }

    private static async Task<IResult> HandleAdminGetSummaryAsync(
        HttpContext httpContext,
        IMcpStore mcpStore,
        IHistoryStore historyStore,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        var nowUtc = timeProvider.GetUtcNow();
        await mcpStore.EnsureUserAsync(user!.Provider, user.UserKey, user.Username, nowUtc, ct);

        var settings = await mcpStore.GetSettingsAsync(ct);
        var historySettings = await historyStore.GetSettingsAsync(ct);
        var minMcpAtUtc = nowUtc.AddDays(-historySettings.McpDays);

        var users = (await mcpStore.GetAllUsersAsync(ct))
            .Select(static u => new McpAdminUserDto(u.UserId, u.Username, u.Provider, u.Enabled, u.AllowHistory))
            .ToList();
        var tokens = await mcpStore.GetAllTokensAsync(ct);
        var calls = (await mcpStore.GetRecentCallsAsync(ct, minMcpAtUtc))
            .Where(c => c.AtUtc > minMcpAtUtc)
            .ToList();

        return Results.Ok(new McpAdminSummaryResponse(
            Enabled: settings.Enabled,
            RequestsPerMinute: settings.RequestsPerMinute,
            Users: users,
            Tokens: tokens,
            Calls: calls));
    }

    private static async Task<IResult> HandleAdminUpdateSettingsAsync(
        HttpContext httpContext,
        IMcpStore mcpStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        var (parsedOk, enabled, requestsPerMinute) = await TryReadAdminSettingsRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Request body must provide {\"enabled\": boolean, \"requestsPerMinute\": 1..600}."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);
        await mcpStore.UpdateSettingsAsync(enabled, requestsPerMinute, timeProvider.GetUtcNow(), ct);
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.McpSettingsUpdate, null, "ok");
        return Results.NoContent();
    }

    private static async Task<IResult> HandleAdminUpdateUserAsync(
        string userId,
        HttpContext httpContext,
        IMcpStore mcpStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        var (parsedOk, enabled, allowHistory) = await TryReadAdminUserPolicyRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Request body must provide {\"enabled\": boolean, \"allowHistory\": boolean}."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);
        var updated = await mcpStore.UpdateUserPolicyAsync(userId, enabled, allowHistory, timeProvider.GetUtcNow(), ct);
        if (updated)
        {
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.McpUserUpdate, userId, "ok");
        }

        return updated
            ? Results.NoContent()
            : Results.Json(new ErrorResponse("User was not found."), statusCode: StatusCodes.Status404NotFound);
    }

    private static async Task<IResult> HandleAdminRevokeTokenAsync(
        string id,
        HttpContext httpContext,
        IMcpStore mcpStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!CentralAccessAuthorizer.CanManageGroupsAndDevices(user!))
        {
            return Results.Json(new ErrorResponse("Access denied."), statusCode: StatusCodes.Status403Forbidden);
        }

        if (!await TryReadEmptyJsonObjectAsync(httpContext.Request, ct))
        {
            return Results.Json(new ErrorResponse("Request body must be an empty JSON object {}."), statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);
        var status = await mcpStore.RevokeTokenAsync(id, requiredOwnerUserId: null, timeProvider.GetUtcNow(), ct);
        if (status == McpTokenRevokeStatus.Revoked)
        {
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.McpAdminTokenRevoke, id, "ok");
        }

        return status == McpTokenRevokeStatus.Revoked
            ? Results.NoContent()
            : Results.Json(new ErrorResponse("Token was not found."), statusCode: StatusCodes.Status404NotFound);
    }

    private static async Task<bool> TryReadEmptyJsonObjectAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            foreach (var _ in doc.RootElement.EnumerateObject())
            {
                return false;
            }

            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static async Task<(bool Ok, string? Name, int ExpiresInDays, IReadOnlyList<string>? Scopes)>
        TryReadCreateTokenRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, null, 0, null);
            }

            bool hasName = false, hasDays = false, hasScopes = false;
            string? name = null;
            int days = 0;
            List<string>? scopes = null;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasName
                    && string.Equals(prop.Name, "name", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.String)
                {
                    name = prop.Value.GetString()?.Trim();
                    hasName = true;
                }
                else if (!hasDays
                    && string.Equals(prop.Name, "expiresInDays", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt32(out var parsedDays))
                {
                    days = parsedDays;
                    hasDays = true;
                }
                else if (!hasScopes
                    && string.Equals(prop.Name, "scopes", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Array)
                {
                    scopes = [];
                    var seen = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var item in prop.Value.EnumerateArray())
                    {
                        if (item.ValueKind != JsonValueKind.String)
                        {
                            return (false, null, 0, null);
                        }

                        var s = item.GetString();
                        if (!McpTokenScopes.IsValid(s) || !seen.Add(s!))
                        {
                            return (false, null, 0, null);
                        }

                        scopes.Add(s!);
                    }

                    hasScopes = true;
                }
                else
                {
                    return (false, null, 0, null);
                }
            }

            if (!hasName || !hasDays
                || string.IsNullOrWhiteSpace(name)
                || name.Length > MaxTokenNameLength
                || name.Any(char.IsControl)
                || days < MinExpiresInDays
                || days > MaxExpiresInDays)
            {
                return (false, null, 0, null);
            }

            if (!hasScopes)
            {
                // New tokens default read-only if scopes is omitted.
                scopes = [McpTokenScopes.Read];
            }
            else if (scopes is null || !scopes.Contains(McpTokenScopes.Read, StringComparer.Ordinal))
            {
                return (false, null, 0, null);
            }

            var canonical = McpTokenScopes.OrderedAll.Where(s => scopes.Contains(s, StringComparer.Ordinal)).ToList();
            return (true, name, days, canonical);
        }
        catch (JsonException)
        {
            return (false, null, 0, null);
        }
    }

    private static async Task<(bool Ok, bool Enabled, int RequestsPerMinute)>
        TryReadAdminSettingsRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, false, 0);
            }

            bool hasEnabled = false, hasRpm = false;
            bool enabled = false;
            int rpm = 0;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasEnabled
                    && string.Equals(prop.Name, "enabled", StringComparison.Ordinal)
                    && prop.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    enabled = prop.Value.GetBoolean();
                    hasEnabled = true;
                }
                else if (!hasRpm
                    && string.Equals(prop.Name, "requestsPerMinute", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt32(out var parsedRpm))
                {
                    rpm = parsedRpm;
                    hasRpm = true;
                }
                else
                {
                    return (false, false, 0);
                }
            }

            if (!hasEnabled || !hasRpm
                || rpm < McpSettingsRecord.MinRequestsPerMinute
                || rpm > McpSettingsRecord.MaxRequestsPerMinute)
            {
                return (false, false, 0);
            }

            return (true, enabled, rpm);
        }
        catch (JsonException)
        {
            return (false, false, 0);
        }
    }

    private static async Task<(bool Ok, bool Enabled, bool AllowHistory)>
        TryReadAdminUserPolicyRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, false, false);
            }

            bool hasEnabled = false, hasHistory = false;
            bool enabled = false, allowHistory = false;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasEnabled
                    && string.Equals(prop.Name, "enabled", StringComparison.Ordinal)
                    && prop.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    enabled = prop.Value.GetBoolean();
                    hasEnabled = true;
                }
                else if (!hasHistory
                    && string.Equals(prop.Name, "allowHistory", StringComparison.Ordinal)
                    && prop.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    allowHistory = prop.Value.GetBoolean();
                    hasHistory = true;
                }
                else
                {
                    return (false, false, false);
                }
            }

            return hasEnabled && hasHistory ? (true, enabled, allowHistory) : (false, false, false);
        }
        catch (JsonException)
        {
            return (false, false, false);
        }
    }
}
