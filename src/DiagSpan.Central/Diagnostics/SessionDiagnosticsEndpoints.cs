using System.Net;
using System.Text.Json;
using DiagSpan.Central.History;
using DiagSpan.Central.Models;
using DiagSpan.Central.Persistence;
using DiagSpan.Central.Security;
using DiagSpan.Core.Overview;

namespace DiagSpan.Central.Diagnostics;

public static class SessionDiagnosticsEndpoints
{
    public const int MaxTicketLength = 80;
    public const int MaxNotesLength = 2000;

    public static void MapSessionDiagnosticsEndpoints(this WebApplication app)
    {
        app.MapGet("/api/sessions/{sessionId}/diagnostics", HandleGetDiagnosticsAsync);
        app.MapPost("/api/sessions/{sessionId}/diagnostics/refresh", HandleRefreshAsync);
        app.MapPost("/api/sessions/{sessionId}/diagnostics/connectivity", HandleConnectivityCheckAsync);
        app.MapPut("/api/sessions/{sessionId}/diagnostics/work", HandleSaveWorkAsync);
    }

    private static async Task<IResult> HandleGetDiagnosticsAsync(
        string sessionId,
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        SessionDiagnosticsService diagnosticsService,
        CentralAuditLogger auditLogger,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var read = await diagnosticsService.GetLiveScopedSessionAsync(
            sessionId,
            async innerCt => new DiagnosticsActorContext(user!, await authorizer.ResolveScopeAsync(user!, innerCt)),
            ct,
            includeWork: true);
        if (read.Error is not null)
        {
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DiagnosticsView, null, read.Error.OutcomeCode);
            return Results.Json(new ErrorResponse(read.Error.Message), statusCode: read.Error.StatusCode);
        }

        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DiagnosticsView, read.Session!.SessionId, "ok");
        var dto = SessionDiagnosticsProjector.BuildDto(read.Session!, read.GroupId, read.OwnerRecord, user!, read.Work!);
        return Results.Ok(dto);
    }

    private static async Task<IResult> HandleRefreshAsync(
        string sessionId,
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        SessionDiagnosticsService diagnosticsService,
        CentralAuditLogger auditLogger,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var (parsedOk, generation) = await TryReadRefreshRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Request body must provide {\"generation\": <non-negative integer>}."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        var refreshed = await diagnosticsService.ExecuteRefreshAsync(
            sessionId,
            generation,
            async innerCt => new DiagnosticsActorContext(user!, await authorizer.ResolveScopeAsync(user!, innerCt)),
            ct,
            includeWork: true);
        if (refreshed.Error is not null)
        {
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DiagnosticsRefresh, null, refreshed.Error.OutcomeCode);
            return Results.Json(new ErrorResponse(refreshed.Error.Message), statusCode: refreshed.Error.StatusCode);
        }

        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DiagnosticsRefresh, refreshed.Session!.SessionId, "ok");
        var dto = SessionDiagnosticsProjector.BuildDto(
            refreshed.Session!,
            refreshed.GroupId,
            refreshed.OwnerRecord,
            user!,
            refreshed.Work!);
        return Results.Ok(dto);
    }

    private static async Task<IResult> HandleConnectivityCheckAsync(
        string sessionId,
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        SessionDiagnosticsService diagnosticsService,
        CentralAuditLogger auditLogger,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var (parsedOk, generation, requestedAlias, method) = await TryReadConnectivityRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Request body must provide {\"generation\", \"alias\", \"method\" (dns|tcp|icmp)}."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        var result = await diagnosticsService.ExecuteConnectivityCheckAsync(
            sessionId,
            generation,
            requestedAlias!,
            method!,
            async innerCt => new DiagnosticsActorContext(user!, await authorizer.ResolveScopeAsync(user!, innerCt)),
            ct);
        if (result.Error is not null || result.Result is null)
        {
            var err = result.Error ?? new DiagnosticsServiceError(StatusCodes.Status502BadGateway, "Connectivity check failed.", "error");
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DiagnosticsConnectivity, null, err.OutcomeCode);
            return Results.Json(new ErrorResponse(err.Message), statusCode: err.StatusCode);
        }

        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.DiagnosticsConnectivity, sessionId.Trim(), "ok");
        return Results.Ok(result.Result);
    }

    private static async Task<IResult> HandleSaveWorkAsync(
        string sessionId,
        HttpContext httpContext,
        CentralAccessAuthorizer authorizer,
        SessionDiagnosticsService diagnosticsService,
        ISessionWorkStore workStore,
        CentralMutationGate mutationGate,
        CentralAuditLogger auditLogger,
        TimeProvider timeProvider,
        CancellationToken ct)
    {
        if (!CentralAuthSession.TryGetAuthenticatedUser(httpContext.User, out var user, out _))
        {
            return Results.Json(new ErrorResponse("Authentication required."), statusCode: StatusCodes.Status401Unauthorized);
        }

        var (parsedOk, generation, ticket, notes, revision) = await TryReadWorkRequestAsync(httpContext.Request, ct);
        if (!parsedOk)
        {
            return Results.Json(
                new ErrorResponse("Invalid work payload; provide generation, single-line ticket (<=80), notes (<=2000), and revision."),
                statusCode: StatusCodes.Status400BadRequest);
        }

        using var mutationLock = await mutationGate.AcquireAsync(ct);

        var check = await diagnosticsService.ValidateActiveOwnerActionInternalAsync(
            sessionId,
            generation,
            async innerCt => new DiagnosticsActorContext(user!, await authorizer.ResolveScopeAsync(user!, innerCt)),
            ct);
        if (check.Error is not null)
        {
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.SessionWorkSave, null, check.Error.OutcomeCode);
            return Results.Json(new ErrorResponse(check.Error.Message), statusCode: check.Error.StatusCode);
        }

        var (saved, updatedWork) = await workStore.TrySaveAsync(
            check.Session!.SessionId,
            ticket!,
            notes!,
            revision,
            user!.Username,
            timeProvider.GetUtcNow(),
            ct);

        if (!saved || updatedWork is null)
        {
            await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.SessionWorkSave, check.Session.SessionId, "conflict");
            return Results.Json(new ErrorResponse("Session work revision conflict."), statusCode: StatusCodes.Status409Conflict);
        }

        // Never store ticket or notes in audit entries.
        await auditLogger.RecordAsync(AuditSources.Web, user!.Username, AuditActions.SessionWorkSave, check.Session.SessionId, "ok");
        return Results.Ok(updatedWork);
    }

    private static async Task<(bool Ok, long Generation)> TryReadRefreshRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, 0);
            }

            var hasGen = false;
            long generation = -1;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasGen
                    && string.Equals(prop.Name, "generation", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt64(out var parsed)
                    && parsed >= 0)
                {
                    hasGen = true;
                    generation = parsed;
                }
                else
                {
                    return (false, 0);
                }
            }

            return hasGen ? (true, generation) : (false, 0);
        }
        catch (JsonException)
        {
            return (false, 0);
        }
    }

    private static async Task<(bool Ok, long Generation, string? Alias, string? Method)>
        TryReadConnectivityRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, 0, null, null);
            }

            bool hasGen = false, hasAlias = false, hasMethod = false;
            long generation = -1;
            string? alias = null;
            string? method = null;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasGen
                    && string.Equals(prop.Name, "generation", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt64(out var parsed)
                    && parsed >= 0)
                {
                    hasGen = true;
                    generation = parsed;
                }
                else if (!hasAlias
                    && string.Equals(prop.Name, "alias", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.String)
                {
                    alias = prop.Value.GetString()?.Trim();
                    hasAlias = true;
                }
                else if (!hasMethod
                    && string.Equals(prop.Name, "method", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.String)
                {
                    method = prop.Value.GetString();
                    hasMethod = true;
                }
                else
                {
                    return (false, 0, null, null);
                }
            }

            if (!hasGen || !hasAlias || !hasMethod
                || string.IsNullOrWhiteSpace(alias)
                || alias.Length > DetailLimits.MaxProbeAliasLength
                || alias.Contains(':')
                || alias.Contains('/')
                || IPAddress.TryParse(alias, out _)
                || method is not ("dns" or "tcp" or "icmp"))
            {
                return (false, 0, null, null);
            }

            return (true, generation, alias, method);
        }
        catch (JsonException)
        {
            return (false, 0, null, null);
        }
    }

    private static async Task<(bool Ok, long Generation, string? Ticket, string? Notes, int Revision)>
        TryReadWorkRequestAsync(HttpRequest request, CancellationToken ct)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (false, 0, null, null, 0);
            }

            bool hasGen = false, hasTicket = false, hasNotes = false, hasRev = false;
            long generation = -1;
            string? ticket = null;
            string? notes = null;
            int revision = -1;

            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (!hasGen
                    && string.Equals(prop.Name, "generation", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt64(out var g)
                    && g >= 0)
                {
                    hasGen = true;
                    generation = g;
                }
                else if (!hasTicket
                    && string.Equals(prop.Name, "ticket", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.String)
                {
                    ticket = prop.Value.GetString();
                    hasTicket = true;
                }
                else if (!hasNotes
                    && string.Equals(prop.Name, "notes", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.String)
                {
                    notes = prop.Value.GetString();
                    hasNotes = true;
                }
                else if (!hasRev
                    && string.Equals(prop.Name, "revision", StringComparison.Ordinal)
                    && prop.Value.ValueKind == JsonValueKind.Number
                    && prop.Value.TryGetInt32(out var r)
                    && r >= 0)
                {
                    hasRev = true;
                    revision = r;
                }
                else
                {
                    return (false, 0, null, null, 0);
                }
            }

            if (!hasGen || !hasTicket || !hasNotes || !hasRev || ticket is null || notes is null)
            {
                return (false, 0, null, null, 0);
            }

            if (ticket.Length > MaxTicketLength || ticket.Any(char.IsControl))
            {
                return (false, 0, null, null, 0);
            }

            if (notes.Length > MaxNotesLength
                || notes.Any(static ch => char.IsControl(ch) && ch is not ('\n' or '\r' or '\t')))
            {
                return (false, 0, null, null, 0);
            }

            return (true, generation, ticket, notes, revision);
        }
        catch (JsonException)
        {
            return (false, 0, null, null, 0);
        }
    }
}
