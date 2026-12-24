using System.Buffers.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Net.Http.Headers;

namespace Heimdall.AspNetCore;

/// <summary>Checks a <c>logout_token</c> (Back-Channel Logout 1.0, section 2.6) and ends the session that it names.</summary>
internal sealed partial class LogoutTokenReceiver(
    string[] cookieSchemes,
    EndedSessions ended,
    IOptionsMonitor<OpenIdConnectOptions> openIdConnect,
    IOptionsMonitor<CookieAuthenticationOptions> cookies,
    ILogger<LogoutTokenReceiver> logger)
{
    private const string TokenType = "logout+jwt";
    private const string LogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    // A sign-in that began just before the sign-out can write its cookie just after it. The hour covers that and the clocks.
    private static readonly TimeSpan Margin = TimeSpan.FromHours(1);

    private static readonly JsonWebTokenHandler Handler = new() { MapInboundClaims = false };

    // Anyone can call the endpoint. A token of Heimdall has less than 2 KB.
    private static readonly FormOptions Limits = new() { ValueCountLimit = 8, KeyLengthLimit = 128, ValueLengthLimit = 8192 };

    public async Task ReceiveAsync(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store"; // Section 2.8.

        var sid = await ReadTokenAsync(context.Request).ConfigureAwait(false) is { } token ? await SidAsync(token).ConfigureAwait(false) : null;
        if (sid is null)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsJsonAsync(new { error = "invalid_request" }, context.RequestAborted).ConfigureAwait(false);
            return;
        }

        // A failed cache throws, and the 500 makes Heimdall send the sign-out again. A second token for the same sid
        // changes nothing, so the endpoint does not remember each jti.
        var lifetime = cookieSchemes.Max(scheme => cookies.Get(scheme).ExpireTimeSpan) + Margin;
        await ended.EndAsync(sid, lifetime, context.RequestAborted).ConfigureAwait(false);
        LogEnded(logger);
    }

    private async Task<string?> ReadTokenAsync(HttpRequest request)
    {
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var type)
            || !type.MediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
        {
            LogRefused(logger, "The body is not a form.", null);
            return null;
        }

        try
        {
            var form = await request.ReadFormAsync(Limits, request.HttpContext.RequestAborted).ConfigureAwait(false);
            if (form["logout_token"] is [{ Length: > 0 } token])
            {
                return token;
            }

            LogRefused(logger, "The form needs one logout_token.", null);
        }
        catch (Exception e) when (e is InvalidDataException or BadHttpRequestException)
        {
            LogRefused(logger, "The form cannot be read.", e);
        }

        return null;
    }

    /// <summary>The <c>sid</c> of a valid token, or null.</summary>
    private async Task<string?> SidAsync(string token)
    {
        // The issuer, the client, and the keys are those of the sign-in.
        var options = openIdConnect.Get(OpenIdConnectDefaults.AuthenticationScheme);
        var signIn = options.TokenValidationParameters;
        var checks = TokenChecks.For(signIn, signIn.ValidIssuer, signIn.ValidAudience);
        checks.ValidTypes = [TokenType]; // An ID token has the type JWT.
        checks.ConfigurationManager = options.ConfigurationManager as BaseConfigurationManager
            ?? throw new InvalidOperationException("The ConfigurationManager of the OpenIdConnect scheme must be a BaseConfigurationManager.");

        var result = await Handler.ValidateTokenAsync(token, checks).ConfigureAwait(false);
        if (!result.IsValid)
        {
            LogRefused(logger, "The logout token is not valid.", result.Exception);
            return null;
        }

        // The payload itself, because the library changes the type of some values.
        using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(((JsonWebToken)result.SecurityToken).EncodedPayload));
        var claims = payload.RootElement;
        if (claims.TryGetProperty("events", out var events)
            && events.ValueKind == JsonValueKind.Object
            && events.TryGetProperty(LogoutEvent, out var logout)
            && logout.ValueKind == JsonValueKind.Object
            && !claims.TryGetProperty("nonce", out _)
            && claims.TryGetProperty("sid", out var sid)
            && sid.ValueKind == JsonValueKind.String
            && sid.GetString() is { Length: > 0 } value)
        {
            return value;
        }

        LogRefused(logger, "The logout token needs the logout event and a sid, and no nonce.", null);
        return null;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Heimdall ended a session. The app now refuses its cookies.")]
    private static partial void LogEnded(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "A back-channel logout was refused: {Reason}")]
    private static partial void LogRefused(ILogger logger, string reason, Exception? exception);
}
