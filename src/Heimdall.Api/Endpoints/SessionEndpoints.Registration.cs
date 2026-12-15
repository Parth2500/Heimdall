using System.Text.Json;
using System.Text.Json.Serialization;
using Heimdall.Api.Hosting;
using Heimdall.Application.Registration;
using Heimdall.Application.Users;
using Microsoft.AspNetCore.Antiforgery;

namespace Heimdall.Api.Endpoints;

/// <summary>
/// Sign-up (D57 to D64). Every <c>POST</c> has the three CSRF layers of the login API. The two steps after the start work
/// only with the challenge cookie (D58). Each step gives one generic answer for every cause, so no answer shows a fact
/// about an account (D59).
/// </summary>
internal static partial class SessionEndpoints
{
    /// <summary>D58: binds a challenge to the browser that started it. The value is a random secret. Heimdall keeps only its hash.</summary>
    public const string ChallengeCookie = "__Host-Heimdall.Challenge";

    private static void MapRegistration(RouteGroupBuilder group)
    {
        group.MapPost("/signup", SignUpAsync)
            .WithSummary("Starts a sign-up: sends a code by email and sets the challenge cookie. The answer is the same for every address.")
            .Accepts<SignUpBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests)
            .Produces<ErrorBody>(StatusCodes.Status503ServiceUnavailable);
        group.MapPost("/reset", ResetAsync)
            .WithSummary("Starts a password reset: sends a code by email and sets the challenge cookie. The answer is the same for every address.")
            .Accepts<ResetBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests)
            .Produces<ErrorBody>(StatusCodes.Status503ServiceUnavailable);
        group.MapPost("/challenge/code", ChallengeCodeAsync)
            .WithSummary("Checks the code of the challenge cookie.")
            .Accepts<CodeBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType);
        group.MapPost("/challenge/password", ChallengePasswordAsync)
            .WithSummary("Sets the password of a verified sign-up or reset. Creates the user or changes the password, and signs the user in.")
            .Accepts<PasswordBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status409Conflict)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces<ErrorBody>(StatusCodes.Status503ServiceUnavailable);
    }

    private static CookieOptions ChallengeCookieOptions() => new()
    {
        HttpOnly = true,
        Secure = true,

        // Strict: only pages of this origin call the challenge steps.
        SameSite = SameSiteMode.Strict,
        Path = "/",
        MaxAge = TimeSpan.FromMinutes(25),
    };

    private static async Task<(T? Body, IResult? Refused)> ReadRegistrationBodyAsync<T>(
        HttpContext context,
        IAntiforgery antiforgery,
        ILogger logger)
        where T : class
    {
        if (await RefuseBrowserRequestAsync(context, antiforgery, logger).ConfigureAwait(false) is { } refused)
        {
            return (null, refused);
        }

        try
        {
            return (await context.Request.ReadFromJsonAsync<T>(Json, context.RequestAborted).ConfigureAwait(false), null);
        }
        catch (Exception exception) when (exception is JsonException or BadHttpRequestException)
        {
            LogRefused(logger, "malformed or oversized body");
            return (null, Error(StatusCodes.Status400BadRequest, "invalid_request"));
        }
    }

    private static async Task<IResult> SignUpAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        RegistrationService registration,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<SignUpBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        // After the CSRF checks, so a refused cross-site request takes no permit (#137). It is about the network only (D61).
        if (!limiter.TryAcquireChallenge(context, out var retryAfter))
        {
            await RateLimits.WriteRejectedAsync(context, retryAfter).ConfigureAwait(false);
            return Results.Empty;
        }

        var result = await registration.StartSignUpAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            body?.Name,
            body?.Email,
            body?.RequestId,
            context.RequestAborted).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            LogRefused(logger, "sign-up not started");
            return result.Failure switch
            {
                RegistrationFailure.Unavailable => Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable"),
                RegistrationFailure.Closed => Error(StatusCodes.Status403Forbidden, "registration_closed"),
                _ => Error(StatusCodes.Status400BadRequest, "invalid_request"),
            };
        }

        context.Response.Cookies.Append(ChallengeCookie, result.Secret!, ChallengeCookieOptions());
        return Results.NoContent();
    }

    private static async Task<IResult> ResetAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        RegistrationService registration,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<ResetBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        if (!limiter.TryAcquireChallenge(context, out var retryAfter))
        {
            await RateLimits.WriteRejectedAsync(context, retryAfter).ConfigureAwait(false);
            return Results.Empty;
        }

        var result = await registration.StartResetAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            body?.Email,
            body?.RequestId,
            context.RequestAborted).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            LogRefused(logger, "reset not started");
            return result.Failure switch
            {
                RegistrationFailure.Unavailable => Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable"),
                _ => Error(StatusCodes.Status400BadRequest, "invalid_request"),
            };
        }

        context.Response.Cookies.Append(ChallengeCookie, result.Secret!, ChallengeCookieOptions());
        return Results.NoContent();
    }

    private static async Task<IResult> ChallengeCodeAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        RegistrationService registration,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<CodeBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var ok = await registration.VerifyCodeAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[ChallengeCookie],
            body?.Code,
            context.RequestAborted).ConfigureAwait(false);
        if (!ok)
        {
            LogRefused(logger, "code refused");
            return Error(StatusCodes.Status400BadRequest, "invalid_request");
        }

        return Results.NoContent();
    }

    private static async Task<IResult> ChallengePasswordAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        RegistrationService registration,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<PasswordBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        CompleteResult result;
        try
        {
            result = await registration.CompleteAsync(
                TenantResolutionMiddleware.GetRequestContext(context),
                context.Request.Cookies[ChallengeCookie],
                body?.Password,
                context.Request.Cookies[SessionCookie],
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (PasswordHasherBusyException)
        {
            context.Response.Headers.RetryAfter = "5";
            return Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable");
        }

        if (result.Failure == RegistrationFailure.SessionLimit)
        {
            // The user exists now, so the challenge cookie is of no use. The user signs out of an account and signs in.
            context.Response.Cookies.Delete(ChallengeCookie, ChallengeCookieOptions());
            return Error(StatusCodes.Status409Conflict, "session_limit");
        }

        if (!result.Succeeded)
        {
            LogRefused(logger, "sign-up not completed");
            return result.Failure switch
            {
                RegistrationFailure.Unavailable => Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable"),
                RegistrationFailure.WeakPassword => Error(StatusCodes.Status400BadRequest, "invalid_password"),
                RegistrationFailure.BreachedPassword => Error(StatusCodes.Status400BadRequest, "breached_password"),
                RegistrationFailure.CheckUnavailable => Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable"),
                _ => Error(StatusCodes.Status400BadRequest, "invalid_request"),
            };
        }

        context.Response.Cookies.Delete(ChallengeCookie, ChallengeCookieOptions());
        context.Response.Cookies.Append(SessionCookie, result.SignIn!.Cookie!, SessionCookieOptions());
        return Results.NoContent();
    }

    private sealed record SignUpBody(
        [property: JsonPropertyName("name")] string? Name,
        [property: JsonPropertyName("email")] string? Email,
        [property: JsonPropertyName("request_id")] string? RequestId);

    private sealed record ResetBody(
        [property: JsonPropertyName("email")] string? Email,
        [property: JsonPropertyName("request_id")] string? RequestId);

    private sealed record CodeBody([property: JsonPropertyName("code")] string? Code);

    private sealed record PasswordBody([property: JsonPropertyName("password")] string? Password);
}
