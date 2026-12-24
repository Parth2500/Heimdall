using System.Text.Json.Serialization;
using Heimdall.Api.Hosting;
using Heimdall.Application.Credentials;
using Heimdall.Application.Users;
using Microsoft.AspNetCore.Antiforgery;

namespace Heimdall.Api.Endpoints;

/// <summary>A signed-in user changes the password or the email address (#191, D105 to D108).</summary>
internal static partial class SessionEndpoints
{
    private static void MapCredentials(RouteGroupBuilder group)
    {
        group.MapPost("/password", ChangePasswordAsync)
            .WithSummary("Changes the password of a signed-in account. It ends every other session and all tokens of the user (D106).")
            .Accepts<ChangePasswordBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status401Unauthorized)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests)
            .Produces<ErrorBody>(StatusCodes.Status503ServiceUnavailable);
        group.MapPost("/email", StartEmailChangeAsync)
            .WithSummary("Starts an email change: sends a code to the new address and sets the challenge cookie (D107). The answer is the same for every address.")
            .Accepts<StartEmailChangeBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status401Unauthorized)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType)
            .Produces(StatusCodes.Status429TooManyRequests)
            .Produces<ErrorBody>(StatusCodes.Status503ServiceUnavailable);
        group.MapPost("/email/confirm", ConfirmEmailChangeAsync)
            .WithSummary("Checks the code and changes the address. Only the session that started the change can finish it (D107).")
            .Accepts<ConfirmEmailChangeBody>("application/json")
            .Produces(StatusCodes.Status204NoContent)
            .Produces<ErrorBody>(StatusCodes.Status400BadRequest)
            .Produces<ErrorBody>(StatusCodes.Status403Forbidden)
            .Produces<ErrorBody>(StatusCodes.Status415UnsupportedMediaType);
    }

    private static async Task<IResult> ChangePasswordAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        CredentialManagement credentials,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<ChangePasswordBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        // The current password costs an Argon2id hash, as at sign-in, so it takes a sign-in permit.
        if (!limiter.TryAcquireLogin(context, out var retryAfter))
        {
            await RateLimits.WriteRejectedAsync(context, retryAfter).ConfigureAwait(false);
            return Results.Empty;
        }

        PasswordChangeResult result;
        try
        {
            result = await credentials.ChangePasswordAsync(
                TenantResolutionMiddleware.GetRequestContext(context),
                context.Request.Cookies[SessionCookie],
                body?.Sid,
                body?.CurrentPassword,
                body?.NewPassword,
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (PasswordHasherBusyException)
        {
            return HasherBusy(context);
        }

        if (result.Failure != CredentialFailure.None)
        {
            return CredentialError(result.Failure, logger);
        }

        if (result.Cookie is { } cookie)
        {
            context.Response.Cookies.Append(SessionCookie, cookie, SessionCookieOptions());
        }

        return Results.NoContent();
    }

    private static async Task<IResult> StartEmailChangeAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        CredentialManagement credentials,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<StartEmailChangeBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        // It costs a password hash and can send an email, so it takes a permit of both limits.
        if (!limiter.TryAcquireLogin(context, out var retryAfter) || !limiter.TryAcquireChallenge(context, out retryAfter))
        {
            await RateLimits.WriteRejectedAsync(context, retryAfter).ConfigureAwait(false);
            return Results.Empty;
        }

        EmailChangeStart result;
        try
        {
            result = await credentials.StartEmailChangeAsync(
                TenantResolutionMiddleware.GetRequestContext(context),
                context.Request.Cookies[SessionCookie],
                body?.Sid,
                body?.Password,
                body?.NewEmail,
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (PasswordHasherBusyException)
        {
            return HasherBusy(context);
        }

        if (result.Failure != CredentialFailure.None)
        {
            return CredentialError(result.Failure, logger);
        }

        context.Response.Cookies.Append(ChallengeCookie, result.Secret!, ChallengeCookieOptions());
        return Results.NoContent();
    }

    private static async Task<IResult> ConfirmEmailChangeAsync(
        HttpContext context,
        IAntiforgery antiforgery,
        CredentialManagement credentials,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(SessionEndpoints));
        OAuthResponses.NoStore(context.Response);

        var (body, refused) = await ReadRegistrationBodyAsync<ConfirmEmailChangeBody>(context, antiforgery, logger).ConfigureAwait(false);
        if (refused is not null)
        {
            return refused;
        }

        var failure = await credentials.ConfirmEmailChangeAsync(
            TenantResolutionMiddleware.GetRequestContext(context),
            context.Request.Cookies[SessionCookie],
            body?.Sid,
            context.Request.Cookies[ChallengeCookie],
            body?.Code,
            context.RequestAborted).ConfigureAwait(false);
        if (failure != CredentialFailure.None)
        {
            return CredentialError(failure, logger);
        }

        context.Response.Cookies.Delete(ChallengeCookie, ChallengeCookieOptions());
        return Results.NoContent();
    }

    private static IResult HasherBusy(HttpContext context)
    {
        context.Response.Headers.RetryAfter = "5";
        return Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable");
    }

    private static IResult CredentialError(CredentialFailure failure, ILogger logger)
    {
        LogRefused(logger, "password or email not changed");
        return failure switch
        {
            CredentialFailure.WrongPassword => Error(StatusCodes.Status401Unauthorized, "invalid_credentials"),
            CredentialFailure.WeakPassword => Error(StatusCodes.Status400BadRequest, "invalid_password"),
            CredentialFailure.SamePassword => Error(StatusCodes.Status400BadRequest, "same_password"),
            CredentialFailure.BreachedPassword => Error(StatusCodes.Status400BadRequest, "breached_password"),
            CredentialFailure.CheckUnavailable => Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable"),
            CredentialFailure.SameEmail => Error(StatusCodes.Status400BadRequest, "same_email"),
            CredentialFailure.EmailUnavailable => Error(StatusCodes.Status403Forbidden, "email_unavailable"),
            _ => Error(StatusCodes.Status400BadRequest, "invalid_request"),
        };
    }

    private sealed record ChangePasswordBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("current_password")] string? CurrentPassword,
        [property: JsonPropertyName("new_password")] string? NewPassword);

    private sealed record StartEmailChangeBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("password")] string? Password,
        [property: JsonPropertyName("new_email")] string? NewEmail);

    private sealed record ConfirmEmailChangeBody(
        [property: JsonPropertyName("sid")] string? Sid,
        [property: JsonPropertyName("code")] string? Code);
}
