using System.Text.Json;
using System.Text.Json.Serialization;
using Heimdall.Api.Hosting;
using Heimdall.Application.Passkeys;
using Heimdall.Infrastructure.Telemetry;
using Microsoft.AspNetCore.Antiforgery;

namespace Heimdall.Api.Endpoints;

/// <summary>The passkey endpoints of the session API (docs/passkey-design.md, section 5).</summary>
internal static partial class SessionEndpoints
{
    private static void MapPasskeys(RouteGroupBuilder group)
    {
        group.MapGet("/passkeys", ListPasskeysAsync)
            .WithSummary("Returns the passkeys of each signed-in account of this browser.")
            .Produces<PasskeyListBody>();
        group.MapPost("/passkeys/remove", RemovePasskeyAsync)
            .WithSummary("Removes one passkey. The sign-in must be recent (D85).")
            .Accepts<RemovePasskeyBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests);
        group.MapPost("/passkeys/options", PasskeyOptionsAsync)
            .WithSummary("Starts a passkey registration for a signed-in account of this browser. The sign-in must be recent (D85).")
            .Accepts<PasskeyOptionsBody>("application/json")
            .Produces<PasskeyChallengeBody>()
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status409Conflict)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests);
        group.MapPost("/passkeys", RegisterPasskeyAsync)
            .WithSummary("Finishes a passkey registration with the answer of the authenticator.")
            .Accepts<RegisterPasskeyBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status409Conflict)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests);
        group.MapPost("/passkey-login/options", PasskeyLoginOptionsAsync)
            .WithSummary("Starts a passkey sign-in. The answer names no account and no credential (D83).")
            .Accepts<PasskeyLoginOptionsBody>("application/json")
            .Produces<PasskeyChallengeBody>()
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests);
        group.MapPost("/passkey-login", PasskeyLoginAsync)
            .WithSummary("Signs the user in with a passkey and sets the session cookie. With sid, the passkey must belong to that account (D90).")
            .Accepts<PasskeyLoginBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status401Unauthorized)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status409Conflict)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests);
    }

    private static async Task<IResult> ListPasskeysAsync(HttpContext context, PasskeyManagement passkeys)
    {
        OAuthResponses.NoStore(context.Response);
        var accounts = await passkeys.ListAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            context.RequestAborted).ConfigureAwait(false);

        // The public key and the credential ID stay on the server: the page needs neither.
        return Results.Json(
            new PasskeyListBody([.. accounts.Select(a => new AccountPasskeysBody(
                a.Sid,
                a.Email,
                [.. a.Passkeys.Select(p => new PasskeyBody(p.Id, p.Name, p.CreatedAt.ToUnixTimeSeconds(), p.LastUsedAt?.ToUnixTimeSeconds(), p.BackedUp))]))]),
            Json);
    }

    private static async Task<IResult> RemovePasskeyAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        PasskeyManagement passkeys,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var (refused, body) = await ReadPasskeyRequestAsync<RemovePasskeyBody>(context, antiforgery, limiter, loggers).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var failure = await passkeys.RemoveAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            body?.Sid,
            body?.Id ?? Guid.Empty,
            context.RequestAborted).ConfigureAwait(false);
        return failure == PasskeyFailure.None ? Results.NoContent() : PasskeyError(failure);
    }

    private static async Task<IResult> PasskeyLoginOptionsAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        PasskeySignIn passkeys,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var (refused, _) = await ReadPasskeyRequestAsync<PasskeyLoginOptionsBody>(context, antiforgery, limiter, loggers).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var result = await passkeys.StartAsync(TenantResolutionMiddleware.GetRequestContext(context), context.RequestAborted).ConfigureAwait(false);
        using var options = JsonDocument.Parse(result.OptionsJson);
        return Results.Json(new PasskeyChallengeBody(result.ChallengeId, options.RootElement.Clone()), Json);
    }

    private static async Task<IResult> PasskeyLoginAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        PasskeySignIn passkeys,
        ClientRateLimiter limiter,
        HeimdallMetrics metrics,
        ILoggerFactory loggers)
    {
        var (refused, body) = await ReadPasskeyRequestAsync<PasskeyLoginBody>(context, antiforgery, limiter, loggers, signIn: true).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var result = await passkeys.FinishAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            body?.ChallengeId,
            body?.Credential?.GetRawText(),
            body?.Sid,
            context.RequestAborted).ConfigureAwait(false);

        metrics.LoginAttempt(result.Succeeded ? "success" : result.ListFull ? "limit" : "failure");
        if (result.ListFull)
        {
            return Error(StatusCodes.Status409Conflict, "session_limit");
        }

        if (!result.Succeeded)
        {
            return Error(StatusCodes.Status401Unauthorized, "invalid_credentials");
        }

        context.Response.Cookies.Append(SessionCookie, result.Cookie!, SessionCookieOptions());
        return Results.NoContent();
    }

    private static async Task<IResult> PasskeyOptionsAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        PasskeyRegistration passkeys,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var (refused, body) = await ReadPasskeyRequestAsync<PasskeyOptionsBody>(context, antiforgery, limiter, loggers).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var result = await passkeys.StartAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            body?.Sid,
            context.RequestAborted).ConfigureAwait(false);
        if (result.Failure != PasskeyFailure.None)
        {
            return PasskeyError(result.Failure);
        }

        using var options = JsonDocument.Parse(result.OptionsJson!);
        return Results.Json(new PasskeyChallengeBody(result.ChallengeId!, options.RootElement.Clone()), Json);
    }

    private static async Task<IResult> RegisterPasskeyAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        PasskeyRegistration passkeys,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var (refused, body) = await ReadPasskeyRequestAsync<RegisterPasskeyBody>(context, antiforgery, limiter, loggers).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var failure = await passkeys.FinishAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            body?.Sid,
            body?.ChallengeId,
            body?.Name,
            body?.Credential?.GetRawText(),
            context.RequestAborted).ConfigureAwait(false);
        return failure == PasskeyFailure.None ? Results.NoContent() : PasskeyError(failure);
    }

    /// <summary>The CSRF checks, then the per-IP limit, then the body.</summary>
    /// <param name="signIn">True for the check of a passkey sign-in. It counts as a sign-in attempt (DR-024).</param>
    private static async Task<(IResult? Refused, T? Body)> ReadPasskeyRequestAsync<T>(
        HttpContext context, IAntiforgery antiforgery, ClientRateLimiter limiter, ILoggerFactory loggers, bool signIn = false)
        where T : class
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        if (await RefuseBrowserRequestAsync(context, antiforgery, logger).ConfigureAwait(false) is { } refused)
        {
            return (refused, null);
        }

        TimeSpan retryAfter;
        if (!(signIn ? limiter.TryAcquireLogin(context, out retryAfter) : limiter.TryAcquirePasskey(context, out retryAfter)))
        {
            await RateLimits.WriteRejectedAsync(context, retryAfter).ConfigureAwait(false);
            return (Results.Empty, null);
        }

        try
        {
            return (null, await context.Request.ReadFromJsonAsync<T>(Json, context.RequestAborted).ConfigureAwait(false));
        }
        catch (Exception exception) when (exception is JsonException or BadHttpRequestException)
        {
            LogRefused(logger, "malformed or oversized body");
            return (Error(StatusCodes.Status400BadRequest, "invalid_request"), null);
        }
    }

    private static IResult PasskeyError(PasskeyFailure failure) => failure switch
    {
        PasskeyFailure.ReauthenticationRequired => Error(StatusCodes.Status403Forbidden, "reauthentication_required"),
        PasskeyFailure.LimitReached => Error(StatusCodes.Status409Conflict, "passkey_limit"),
        _ => Error(StatusCodes.Status400BadRequest, "invalid_request"),
    };

    private sealed record PasskeyBody(
        [property: JsonPropertyName("id")] Guid Id,
        [property: JsonPropertyName("name")] string Name,
        [property: JsonPropertyName("created_at")] long CreatedAt,
        [property: JsonPropertyName("last_used_at")] long? LastUsedAt,
        [property: JsonPropertyName("backed_up")] bool BackedUp);

    private sealed record AccountPasskeysBody(
        [property: JsonPropertyName("sid")] string Sid,
        [property: JsonPropertyName("email")] string Email,
        [property: JsonPropertyName("passkeys")] IReadOnlyList<PasskeyBody> Passkeys);

    private sealed record PasskeyListBody([property: JsonPropertyName("accounts")] IReadOnlyList<AccountPasskeysBody> Accounts);

    private sealed record RemovePasskeyBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("id")] Guid? Id);

    private sealed record PasskeyLoginOptionsBody;

    private sealed record PasskeyLoginBody(
        [property: JsonPropertyName("challenge_id")] string? ChallengeId,
        [property: JsonPropertyName("credential")] JsonElement? Credential,
        [property: JsonPropertyName("sid")] string? Sid);

    private sealed record PasskeyOptionsBody([property: JsonPropertyName("sid")] string? Sid);

    private sealed record PasskeyChallengeBody(
        [property: JsonPropertyName("challenge_id")] string ChallengeId,
        [property: JsonPropertyName("options")] JsonElement Options);

    private sealed record RegisterPasskeyBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("challenge_id")] string? ChallengeId,
        [property: JsonPropertyName("name")] string? Name,
        [property: JsonPropertyName("credential")] JsonElement? Credential);
}
