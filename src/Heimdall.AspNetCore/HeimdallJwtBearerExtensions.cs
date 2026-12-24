using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Heimdall.AspNetCore;

/// <summary>Sets up an API that accepts Heimdall access tokens (RFC 9068).</summary>
public static class HeimdallJwtBearerExtensions
{
    /// <summary>The <c>max-age</c> that Heimdall sends with its JWKS. The handler's default is 12 hours.</summary>
    private static readonly TimeSpan KeyRefresh = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Adds JWT bearer authentication for one Heimdall tenant. A DPoP-bound token needs the <c>DPoP</c> scheme and a
    /// proof of its key (RFC 9449). A token with no key is a bearer token. An API on more than one server also
    /// registers an <see cref="IDpopReplayStore"/> that the servers share.
    /// </summary>
    /// <param name="builder">The authentication builder.</param>
    /// <param name="issuer">The issuer of the tenant, exactly as discovery gives it.</param>
    /// <param name="audience">The audience of this API.</param>
    /// <param name="configure">
    /// More settings. It cannot change the token checks: issuer, audience, type, algorithm, lifetime, and signature. Of
    /// <c>TokenValidationParameters</c>, only the names of the claims and of the identity stay. It can change where the
    /// keys come from (<c>MetadataAddress</c>, <c>Configuration</c>, and the back channel).
    /// </param>
    public static AuthenticationBuilder AddHeimdallJwtBearer(
        this AuthenticationBuilder builder, string issuer, string audience, Action<JwtBearerOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);

        builder.AddJwtBearer(options =>
        {
            options.Authority = issuer;
            options.AutomaticRefreshInterval = KeyRefresh;
            options.TokenValidationParameters.NameClaimType = "sub";
            configure?.Invoke(options);
        });

        builder.Services.AddHttpContextAccessor();
        builder.Services.AddSingleton(services => new DpopCheck(services.GetService<TimeProvider>() ?? TimeProvider.System));
        builder.Services.TryAddSingleton<IDpopReplayStore>(services => new InMemoryDpopReplayStore(services.GetService<TimeProvider>() ?? TimeProvider.System));

        // Runs after the caller's settings.
        builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .PostConfigure<IHttpContextAccessor, DpopCheck>((options, http, dpop) =>
            {
                Enforce(options, issuer, audience, http, dpop);
                ReadDpopScheme(options);
                RethrowStoreFailure(options.Events);
            });
        return builder;
    }

    private static void Enforce(JwtBearerOptions options, string issuer, string audience, IHttpContextAccessor http, DpopCheck dpop)
    {
        options.TokenValidationParameters = TokenChecks.For(options.TokenValidationParameters, issuer, audience);
        options.TokenValidationParameters.ValidTypes = ["at+jwt"];

        options.MapInboundClaims = false;
#pragma warning disable CS0618 // The old validator list would bypass the handler below.
        options.UseSecurityTokenValidators = false;
#pragma warning restore CS0618
        options.TokenHandlers.Clear();
        options.TokenHandlers.Add(new KeyBindingTokenHandler(http, dpop) { MapInboundClaims = false });

        // The handler would keep a removed key for an hour as "last known good". A removed key can be a stolen key.
        if (options.ConfigurationManager is BaseConfigurationManager manager)
        {
            manager.UseLastKnownGoodConfiguration = false;
        }
    }

    /// <summary>The handler reads the <c>Bearer</c> scheme only. This adds the <c>DPoP</c> scheme and its challenge.</summary>
    private static void ReadDpopScheme(JwtBearerOptions options)
    {
        var events = options.Events ??= new JwtBearerEvents();
        var received = events.OnMessageReceived;
        events.OnMessageReceived = async context =>
        {
            await received(context).ConfigureAwait(false);
            var authorization = context.Request.Headers.Authorization.ToString();
            if (context.Result is null && string.IsNullOrEmpty(context.Token)
                && authorization.StartsWith(DpopCheck.Scheme, StringComparison.OrdinalIgnoreCase))
            {
                context.Token = authorization[DpopCheck.Scheme.Length..].Trim();
            }
        };

        var challenge = events.OnChallenge;
        events.OnChallenge = context =>
        {
            context.Response.Headers.Append("WWW-Authenticate", "DPoP algs=\"ES256 RS256\"");
            return challenge(context);
        };
    }

    /// <summary>
    /// A failed store is an error of the API, not of the token. A 401 would tell the client to get a new token, which
    /// does not help. The request fails before the caller's event, so that event cannot accept it.
    /// </summary>
    private static void RethrowStoreFailure(JwtBearerEvents events)
    {
        var failed = events.OnAuthenticationFailed;
        events.OnAuthenticationFailed = context =>
        {
            // The JWT handler catches this and raises the event once more with the same exception. So throw the wrapper
            // and not its cause: the second time, the cause would reach the caller's event.
            return context.Exception is DpopReplayStoreException failure ? throw failure : failed(context);
        };
    }

    /// <summary>
    /// Checks the key of a token (RFC 9449, section 7). The check is here and not in an event, so a caller's events
    /// cannot replace it.
    /// </summary>
    private sealed class KeyBindingTokenHandler(IHttpContextAccessor http, DpopCheck dpop) : JsonWebTokenHandler
    {
        public override async Task<TokenValidationResult> ValidateTokenAsync(string token, TokenValidationParameters validationParameters)
        {
            var result = await base.ValidateTokenAsync(token, validationParameters).ConfigureAwait(false);
            if (!result.IsValid)
            {
                return result;
            }

            var confirmation = result.ClaimsIdentity.FindFirst("cnf")?.Value;
            var refusal = http.HttpContext is { } context
                ? await dpop.RefusalAsync(context.Request, token, confirmation, context.RequestServices.GetRequiredService<IDpopReplayStore>()).ConfigureAwait(false)
                : "There is no request to check.";
            return refusal is null
                ? result
                : new TokenValidationResult { IsValid = false, Exception = new SecurityTokenValidationException(refusal) };
        }
    }
}
