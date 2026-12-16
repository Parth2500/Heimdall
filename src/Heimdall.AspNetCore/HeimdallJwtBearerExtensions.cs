using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Heimdall.AspNetCore;

/// <summary>Sets up an API that accepts Heimdall access tokens (RFC 9068).</summary>
public static class HeimdallJwtBearerExtensions
{
    /// <summary>The <c>max-age</c> that Heimdall sends with its JWKS. The handler's default is 12 hours.</summary>
    private static readonly TimeSpan KeyRefresh = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Adds the <c>Bearer</c> scheme for one Heimdall tenant. It refuses a DPoP-bound token, because a bearer request
    /// carries no proof of the key.
    /// </summary>
    /// <param name="builder">The authentication builder.</param>
    /// <param name="issuer">The issuer of the tenant, exactly as discovery gives it.</param>
    /// <param name="audience">The audience of this API.</param>
    /// <param name="configure">
    /// More settings. It cannot change the token checks: issuer, audience, type, algorithm, lifetime, and signature.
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

        // Runs after the caller's settings.
        builder.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options => Enforce(options, issuer, audience));
        return builder;
    }

    private static void Enforce(JwtBearerOptions options, string issuer, string audience)
    {
        var checks = options.TokenValidationParameters;
        checks.ValidateIssuer = true;
        checks.ValidIssuer = issuer;
        checks.ValidIssuers = null;
        checks.ValidateAudience = true;
        checks.ValidAudience = audience;
        checks.ValidAudiences = null;
        checks.ValidateLifetime = true;
        checks.RequireExpirationTime = true;
        checks.RequireSignedTokens = true;
        checks.ValidateIssuerSigningKey = true;
        checks.ValidTypes = ["at+jwt"];
        checks.ValidAlgorithms = [SecurityAlgorithms.RsaSha256];
        checks.ClockSkew = TimeSpan.FromMinutes(5);

        options.MapInboundClaims = false;
#pragma warning disable CS0618 // The old validator list would bypass the handler below.
        options.UseSecurityTokenValidators = false;
#pragma warning restore CS0618
        options.TokenHandlers.Clear();
        options.TokenHandlers.Add(new UnboundTokenHandler { MapInboundClaims = false });

        // The handler would keep a removed key for an hour as "last known good". A removed key can be a stolen key.
        if (options.ConfigurationManager is BaseConfigurationManager manager)
        {
            manager.UseLastKnownGoodConfiguration = false;
        }
    }

    /// <summary>
    /// Refuses a token with <c>cnf</c> (RFC 9449, section 7). The check is here and not in an event, so a caller's events
    /// cannot replace it.
    /// </summary>
    private sealed class UnboundTokenHandler : JsonWebTokenHandler
    {
        public override async Task<TokenValidationResult> ValidateTokenAsync(string token, TokenValidationParameters validationParameters)
        {
            var result = await base.ValidateTokenAsync(token, validationParameters).ConfigureAwait(false);
            return result.IsValid && result.ClaimsIdentity.HasClaim(claim => claim.Type == "cnf")
                ? new TokenValidationResult { IsValid = false, Exception = new SecurityTokenValidationException("The token is bound to a key. A bearer request cannot use it.") }
                : result;
        }
    }
}
