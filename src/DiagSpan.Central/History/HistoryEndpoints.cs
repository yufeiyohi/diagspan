using System.Globalization;
using System.Text.Json;
using DiagSpan.Central.Diagnostics;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;

namespace DiagSpan.Central.History;

public static class HistoryEndpoints
{
    public static void MapHistoryAndAuditEndpoints(this WebApplication app)
    {
        app.MapGet("/api/history", HandleListHistoryAsync);
        app.MapGet("/api/history/{id}", HandleGetHistoryDetailAsync);
        app.MapPost("/api/sessions/{sessionId}/history", HandleSaveSessionHistoryAsync);

        app.MapGet("/api/admin/history", HandleAdminGetHistoryAsync);
        app.MapPut("/api/admin/history/settings", HandleAdminUpdateSettingsAsync);
        app.MapPut("/api/admin/history/users/{userId}", HandleAdminUpdateUserGrantAsync);
        app.MapPost("/api/admin/history/cleanup", HandleAdminRunCleanupAsync);
        app.MapGet("/api/admin/audit", HandleAdminQueryAuditAsync);
    }

    private static async Task<IResult> HandleListHistoryAsync(
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        DiagnosticHistoryService historyService,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        if (!TryParsePagination(httpContext.Request.Query, out var offset, out var limit, out var pageError))
        {
            return Results.Json(new ErrorResponse(pageError), statusCode: StatusCodes.Status400BadRequest);
        }

        var deviceId = NormalizeOptionalFilter(httpContext.Request.Query["deviceId"].ToString(), 128);
        var sessionId = NormalizeOptionalFilter(httpContext.Request.Query["sessionId"].ToString(), 128);
        var ticketRaw = httpContext.Request.Query["ticket"].ToString();
        if (ticketRaw.Length > SessionDiagnosticsEndpoints.MaxTicketLength || ticketRaw.Any(char.IsControl))
        {
            return Results.Json(new ErrorResponse("Invalid ticket filter."), statusCode: StatusCodes.Status400BadRequest);
        }

        var ticket = string.IsNullOrWhiteSpace(ticketRaw) ? null : ticketRaw.Trim();

        var result = await historyService.ListWebHistoryAsync(
            user!,
            authorizer,
            deviceId,
            sessionId,
            ticket,
            offset,
            limit,
            ct);

        if (result.Error is not null || result.Response is null)
        {
            var err = result.Error ?? new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied");
            return Results.Json(new ErrorResponse(err.Message), statusCode: err.StatusCode);
        }

        return Results.Ok(result.Response);
    }

    private static async Task<IResult> HandleGetHistoryDetailAsync(
        string id,
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        DiagnosticHistoryService historyService,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var result = await historyService.GetWebSnapshotAsync(id, user!, authorizer, ct);
        if (result.Error is not null || result.Response is null)
        {
            var err = result.Error ?? new DiagnosticsServiceError(StatusCodes.Status404NotFound, "Snapshot was not found.", "not_found");
            return Results.Json(new ErrorResponse(err.Message), statusCode: err.StatusCode);
        }

        return Results.Ok(result.Response);
    }

    private static async Task<IResult> HandleSaveSessionHistoryAsync(
        string sessionId,
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        DiagnosticHistoryService historyService,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var (parsedOk, generation) = await TryReadSaveSnapshotRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Request body must provide {\"generation\": <non-negative integer>, \"confirm\": true}."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await historyService.SaveSessionSnapshotAsync(sessionId, generation, user!, authorizer, ct);
        if (result.Error is not null || result.Snapshot is null)
        {
            var err = result.Error ?? new DiagnosticsServiceError(StatusCodes.Status403Forbidden, "Access denied.", "denied");
            return Results.Json(new ErrorResponse(err.Message), statusCode: err.StatusCode);
        }

        return Results.Json(result.Snapshot, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> HandleAdminGetHistoryAsync(
        HttpContext httpContext,
        IHistoryStore historyStore,
        IAuditStore auditStore,
        IMcpStore mcpStore,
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

        await mcpStore.EnsureUserAsync(user!.Provider, user.UserKey, user.Username, timeProvider.GetUtcNow(), ct);

        var settings = await historyStore.GetSettingsAsync(ct);
        var mcpUsers = await mcpStore.GetAllUsersAsync(ct);
        var grants = await historyStore.GetAllUserGrantsAsync(ct);
        var (snapshotCount, snapshotBytes, lastCleanupAtUtc) = await historyStore.GetUsageAsync(ct);
        var auditCount = await auditStore.GetCountAsync(ct);

        var userDtos = mcpUsers
            .Select(u =>
            {
                var g = grants.TryGetValue(u.UserId, out var existing)
                    ? existing
                    : HistoryUserGrantRecord.DefaultFor(u.UserId);
                return new HistoryUserGrantDto(
                    UserId: u.UserId,
                    Username: u.Username,
                    Provider: u.Provider,
                    CanView: g.CanView,
                    CanSave: g.CanSave);
            })
            .ToList();

        return Results.Ok(new AdminHistorySummaryResponse(
            Settings: settings,
            Users: userDtos,
            Usage: new HistoryUsageDto(snapshotCount, snapshotBytes, auditCount, lastCleanupAtUtc)));
    }

    private static async Task<IResult> HandleAdminUpdateSettingsAsync(
        HttpContext httpContext,
        IHistoryStore historyStore,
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

        var (parsedOk, settings) = await TryReadSettingsRequestAsync(httpContext.Request, ct);
        if (!parsedOk || settings is null || !settings.IsValid())
        {
            return Results.Json(
                new ErrorResponse("Invalid history settings; verify mode (off|latest|timeline), days (1..3650, detailsDays<=overviewDays), and cleanupHourUtc (0..23)."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);
        await historyStore.UpdateSettingsAsync(settings, timeProvider.GetUtcNow(), ct);
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.HistorySettingsUpdate, null, "ok");
        return Results.NoContent();
    }

    private static async Task<IResult> HandleAdminUpdateUserGrantAsync(
        string userId,
        HttpContext httpContext,
        IHistoryStore historyStore,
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

        var (parsedOk, canView, canSave) = await TryReadUserGrantRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Request body must provide boolean canView and canSave."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        var trimmedUserId = userId.Trim();
        using var mutationLock = await mutationGate.AcquireAsync(ct);

        var allUsers = await mcpStore.GetAllUsersAsync(ct);
        if (!allUsers.Any(u => string.Equals(u.UserId, trimmedUserId, StringComparison.Ordinal)))
        {
            return Results.Json(new ErrorResponse("User was not found."), statusCode: StatusCodes.Status404NotFound);
        }

        await historyStore.UpdateUserGrantAsync(trimmedUserId, canView, canSave, timeProvider.GetUtcNow(), ct);
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.HistoryUserUpdate, trimmedUserId, "ok");
        return Results.NoContent();
    }

    private static async Task<IResult> HandleAdminRunCleanupAsync(
        HttpContext httpContext,
        DiagnosticHistoryService historyService,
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

        if (!await TryReadConfirmTrueBodyAsync(httpContext.Request, ct))
        {
            return Results.Json(
                new ErrorResponse("Cleanup requires {\"confirm\": true}."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await historyService.RunCleanupAsync(AuditSources.Web, user!.Username, ct);
        return Results.Ok(result);
    }

    private static async Task<IResult> HandleAdminQueryAuditAsync(
        HttpContext httpContext,
        IHistoryStore historyStore,
        IAuditStore auditStore,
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

        if (!TryParsePagination(httpContext.Request.Query, out var offset, out var limit, out var pageError))
        {
            return Results.Json(new ErrorResponse(pageError), statusCode: StatusCodes.Status400BadRequest);
        }

        var sourceRaw = httpContext.Request.Query["source"].ToString().Trim();
        string? source = null;
        if (sourceRaw.Length > 0)
        {
            if (!AuditSources.IsValid(sourceRaw))
            {
                return Results.Json(new ErrorResponse("source must be web, mcp, or system."), statusCode: StatusCodes.Status400BadRequest);
            }

            source = sourceRaw;
        }

        var actionRaw = httpContext.Request.Query["action"].ToString().Trim();
        string? action = null;
        if (actionRaw.Length > 0)
        {
            if (actionRaw.Length > 64 || actionRaw.Any(char.IsControl) || !AuditActions.IsAllowlisted(actionRaw))
            {
                return Results.Json(new ErrorResponse("action filter must be a valid allowlisted audit action."), statusCode: StatusCodes.Status400BadRequest);
            }

            action = actionRaw;
        }

        var settings = await historyStore.GetSettingsAsync(ct);
        var nowUtc = timeProvider.GetUtcNow();
        var minWebSystemAtUtc = nowUtc.AddDays(-settings.AuditDays);
        var minMcpAtUtc = nowUtc.AddDays(-settings.McpDays);
        var (items, totalCount) = await auditStore.QueryAsync(source, action, minWebSystemAtUtc, minMcpAtUtc, offset, limit, ct);
        int? nextOffset = offset + items.Count < totalCount ? offset + items.Count : null;

        return Results.Ok(new AuditListResponse(items, totalCount, offset, limit, nextOffset));
    }

    private static bool TryParsePagination(IQueryCollection query, out int offset, out int limit, out string error)
    {
        offset = 0;
        limit = DiagnosticHistoryService.DefaultPageLimit;
        error = string.Empty;

        var offsetRaw = query["offset"].ToString().Trim();
        if (offsetRaw.Length > 0)
        {
            if (!int.TryParse(offsetRaw, NumberStyles.None, CultureInfo.InvariantCulture, out offset) || offset < 0)
            {
                error = "offset must be a non-negative integer.";
                return false;
            }
        }

        var limitRaw = query["limit"].ToString().Trim();
        if (limitRaw.Length > 0)
        {
            if (!int.TryParse(limitRaw, NumberStyles.None, CultureInfo.InvariantCulture, out limit)
                || limit < 1
                || limit > DiagnosticHistoryService.MaxPageLimit)
            {
                error = $"limit must be between 1 and {DiagnosticHistoryService.MaxPageLimit}.";
                return false;
            }
        }

        return true;
    }

    private static string? NormalizeOptionalFilter(string raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        return trimmed.Length > maxLen || trimmed.Any(char.IsControl) ? null : trimmed;
    }

    private static async Task<(bool Ok, long Generation)> TryReadSaveSnapshotRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, 0);
            }

            bool hasGen = false, hasConfirm = false, confirm = false;
            long generation = -1;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasGen
                    && string.Equals(prop.Name, "generation", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt64(out var parsedGen)
                    && parsedGen >= 0)
                {
                    generation = parsedGen;
                    hasGen = true;
                }
                else if (!hasConfirm
                    && string.Equals(prop.Name, "confirm", StringComparison.Ordinal)
                    && (prop.Value.ValueKind == JsonValueKind.True || prop.Value.ValueKind == JsonValueKind.False))
                {
                    confirm = prop.Value.GetBoolean();
                    hasConfirm = true;
                }
                else
                {
                    return (false, 0);
                }
            }

            return hasGen && hasConfirm && confirm ? (true, generation) : (false, 0);
        }
        catch (JsonException)
        {
            return (false, 0);
        }
    }

    private static async Task<(bool Ok, HistorySettingsDto? Settings)> TryReadSettingsRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, null);
            }

            bool hasMode = false, hasOverview = false, hasDetails = false, hasAudit = false, hasMcp = false, hasHour = false;
            string mode = string.Empty;
            int overviewDays = 0, detailsDays = 0, auditDays = 0, mcpDays = 0, cleanupHourUtc = -1;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasMode && string.Equals(prop.Name, "mode", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.String)
                {
                    mode = prop.Value.GetString() ?? string.Empty;
                    hasMode = true;
                }
                else if (!hasOverview && string.Equals(prop.Name, "overviewDays", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out overviewDays))
                {
                    hasOverview = true;
                }
                else if (!hasDetails && string.Equals(prop.Name, "detailsDays", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out detailsDays))
                {
                    hasDetails = true;
                }
                else if (!hasAudit && string.Equals(prop.Name, "auditDays", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out auditDays))
                {
                    hasAudit = true;
                }
                else if (!hasMcp && string.Equals(prop.Name, "mcpDays", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out mcpDays))
                {
                    hasMcp = true;
                }
                else if (!hasHour && string.Equals(prop.Name, "cleanupHourUtc", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.Number && prop.Value.TryGetInt32(out cleanupHourUtc))
                {
                    hasHour = true;
                }
                else
                {
                    return (false, null);
                }
            }

            if (!hasMode || !hasOverview || !hasDetails || !hasAudit || !hasMcp || !hasHour)
            {
                return (false, null);
            }

            var dto = new HistorySettingsDto(mode, overviewDays, detailsDays, auditDays, mcpDays, cleanupHourUtc);
            return dto.IsValid() ? (true, dto) : (false, null);
        }
        catch (JsonException)
        {
            return (false, null);
        }
    }

    private static async Task<(bool Ok, bool CanView, bool CanSave)> TryReadUserGrantRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, false, false);
            }

            bool hasView = false, hasSave = false, canView = false, canSave = false;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasView
                    && string.Equals(prop.Name, "canView", StringComparison.Ordinal)
                    && (prop.Value.ValueKind == JsonValueKind.True || prop.Value.ValueKind == JsonValueKind.False))
                {
                    canView = prop.Value.GetBoolean();
                    hasView = true;
                }
                else if (!hasSave
                    && string.Equals(prop.Name, "canSave", StringComparison.Ordinal)
                    && (prop.Value.ValueKind == JsonValueKind.True || prop.Value.ValueKind == JsonValueKind.False))
                {
                    canSave = prop.Value.GetBoolean();
                    hasSave = true;
                }
                else
                {
                    return (false, false, false);
                }
            }

            return hasView && hasSave ? (true, canView, canSave) : (false, false, false);
        }
        catch (JsonException)
        {
            return (false, false, false);
        }
    }

    private static async Task<bool> TryReadConfirmTrueBodyAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            bool hasConfirm = false, confirm = false;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasConfirm
                    && string.Equals(prop.Name, "confirm", StringComparison.Ordinal)
                    && (prop.Value.ValueKind == JsonValueKind.True || prop.Value.ValueKind == JsonValueKind.False))
                {
                    confirm = prop.Value.GetBoolean();
                    hasConfirm = true;
                }
                else
                {
                    return false;
                }
            }

            return hasConfirm && confirm;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
