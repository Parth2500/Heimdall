using System.Text.Json;
using System.Text.Json.Serialization;
using Heimdall.Api.Hosting;
using Heimdall.Application.Common;
using Heimdall.Application.Sessions;
using Heimdall.Domain.Sessions;
using Microsoft.AspNetCore.Antiforgery;

namespace Heimdall.Api.Endpoints;

/// <summary>The session list and "sign out everywhere" (#192, D98 to D100).</summary>
internal static partial class SessionEndpoints
{
    private static void MapSessions(RouteGroupBuilder group)
    {
        group.MapGet("/sessions", SessionsAsync)
            .WithSummary("Returns the live sessions of each signed-in account of this browser, on every device (D98).")
            .Produces<SessionsBody>();
        group.MapPost("/sessions/end", EndSessionAsync)
            .WithSummary("Ends one session of a signed-in account of this browser, with its tokens (D100).")
            .Accepts<EndSessionBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType);
        group.MapPost("/sessions/end-all", EndAllSessionsAsync)
            .WithSummary("Ends every session of a signed-in account, with the tokens of every sign-in. It can keep the session of this browser (D99).")
            .Accepts<EndAllSessionsBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType);
    }

    private static async Task<IResult> SessionsAsync(HttpContext context, SessionManagement sessions)
    {
        OAuthResponses.NoStore(context.Response);
        var accounts = await sessions.ListAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            context.RequestAborted).ConfigureAwait(false);

        return Results.Json(
            new SessionsBody([.. accounts.Select(a => new AccountSessionsBody(
                a.Sid,
                a.Email,
                [.. a.Sessions.Select(s => new UserSessionBody(
                    s.Sid,
                    s.Current,
                    s.Device,
                    s.Method == SignInMethod.Passkey ? "passkey" : "password",
                    s.AuthTime.ToUnixTimeSeconds(),
                    s.LastSeenAt.ToUnixTimeSeconds()))],
                a.AppsFromEarlierSignIns))]),
            Json);
    }

    private static Task<IResult> EndSessionAsync(HttpContext context, IAntiforgery antiforgery, SessionManagement sessions, ILoggerFactory loggers) =>
        EndSessionsAsync<EndSessionBody>(
            context,
            antiforgery,
            loggers,
            (request, cookie, body) => sessions.EndAsync(request, cookie, body.Sid, body.EndSid, context.RequestAborted));

    // A body with no keep_current is refused. Heimdall does not guess whether the user wants to stay signed in here.
    private static Task<IResult> EndAllSessionsAsync(HttpContext context, IAntiforgery antiforgery, SessionManagement sessions, ILoggerFactory loggers) =>
        EndSessionsAsync<EndAllSessionsBody>(
            context,
            antiforgery,
            loggers,
            (request, cookie, body) => body.KeepCurrent is { } keep
                ? sessions.EndAllAsync(request, cookie, body.Sid, keep, context.RequestAborted)
                : Task.FromResult(false));

    /// <summary>The CSRF checks and the body of both calls. Every refusal of the use case has one answer.</summary>
    private static async Task<IResult> EndSessionsAsync<TBody>(
        HttpContext context,
        IAntiforgery antiforgery,
        ILoggerFactory loggers,
        Func<RequestContext, string?, TBody, Task<bool>> end)
        where TBody : class
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        if (await RefuseBrowserRequestAsync(context, antiforgery, logger).ConfigureAwait(false) is { } refused)
        {
            return refused;
        }

        TBody? body;
        try
        {
            body = await context.Request.ReadFromJsonAsync<TBody>(Json, context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is JsonException or BadHttpRequestException)
        {
            LogRefused(logger, "malformed or oversized body");
            return Error(StatusCodes.Status400BadRequest, "invalid_request");
        }

        var done = body is not null
            && await end(TenantResolutionMiddleware.GetRequestContext(context), context.Request.Cookies[SessionCookie], body).ConfigureAwait(false);
        if (!done)
        {
            LogRefused(logger, "no signed-in account or no session with this sid, or keep_current missing");
            return Error(StatusCodes.Status400BadRequest, "invalid_request");
        }

        // The cookie stays, also when this session ended: the picker shows the account as "Signed out" (D55).
        return Results.NoContent();
    }

    private sealed record EndSessionBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("end_sid")] string? EndSid);

    private sealed record EndAllSessionsBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("keep_current")] bool? KeepCurrent);

    private sealed record UserSessionBody(
        [property: JsonPropertyName("sid")] string Sid,
        [property: JsonPropertyName("current")] bool Current,
        [property: JsonPropertyName("device")] string? Device,
        [property: JsonPropertyName("method")] string Method,
        [property: JsonPropertyName("auth_time")] long AuthTime,
        [property: JsonPropertyName("last_seen_at")] long LastSeenAt);

    private sealed record AccountSessionsBody(
        [property: JsonPropertyName("sid")] string Sid,
        [property: JsonPropertyName("email")] string Email,
        [property: JsonPropertyName("sessions")] IReadOnlyList<UserSessionBody> Sessions,
        [property: JsonPropertyName("apps_from_earlier_sign_ins")] int AppsFromEarlierSignIns);

    private sealed record SessionsBody([property: JsonPropertyName("accounts")] IReadOnlyList<AccountSessionsBody> Accounts);
}
