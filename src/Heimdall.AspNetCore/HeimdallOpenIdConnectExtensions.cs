using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Heimdall.AspNetCore;

/// <summary>Sets up sign-in with Heimdall for a server-rendered web app.</summary>
public static class HeimdallOpenIdConnectExtensions
{
    /// <summary>
    /// Adds the <c>OpenIdConnect</c> scheme for one Heimdall tenant: authorization code with PKCE, and PAR when discovery
    /// lists it. It asks for the <c>openid</c> scope only; add more in <paramref name="configure"/>. Add a cookie scheme
    /// too: it keeps the user signed in to your app.
    /// </summary>
    /// <param name="builder">The authentication builder.</param>
    /// <param name="issuer">The issuer of the tenant, exactly as discovery gives it.</param>
    /// <param name="clientId">The client ID of this app.</param>
    /// <param name="clientSecret">The secret of a confidential client, or null for a public client.</param>
    /// <param name="configure">
    /// More settings. It cannot change the flow, PKCE, the response mode, or the ID token checks.
    /// </param>
    public static AuthenticationBuilder AddHeimdallOpenIdConnect(
        this AuthenticationBuilder builder, string issuer, string clientId, string? clientSecret = null, Action<OpenIdConnectOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);

        builder.AddOpenIdConnect(options =>
        {
            options.Authority = issuer;
            options.ClientId = clientId;
            options.ClientSecret = clientSecret;

            // The handler asks for "openid profile". A client with no "profile" scope would get invalid_scope.
            options.Scope.Clear();
            options.Scope.Add("openid");

            // The saved ID token lets sign-out name the session, so Heimdall ends it with no confirm page.
            options.SaveTokens = true;
            options.TokenValidationParameters.NameClaimType = "sub";

            // The handler drops "amr" by default. An app needs it to require a passkey.
            options.ClaimActions.Remove("amr");
            configure?.Invoke(options);
        });

        // Runs after the caller's settings.
        builder.Services.PostConfigure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, options => Enforce(options, issuer, clientId));
        return builder;
    }

    private static void Enforce(OpenIdConnectOptions options, string issuer, string clientId)
    {
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode = OpenIdConnectResponseMode.Query; // Heimdall returns the code in the query only.
        options.UsePkce = true;
        options.MapInboundClaims = false;

        var checks = options.TokenValidationParameters;
        checks.ValidateIssuer = true;
        checks.ValidIssuer = issuer;
        checks.ValidIssuers = null;
        checks.ValidateAudience = true;
        checks.ValidAudience = clientId;
        checks.ValidAudiences = null;
        checks.ValidateLifetime = true;
        checks.RequireExpirationTime = true;
        checks.RequireSignedTokens = true;
        checks.ValidateIssuerSigningKey = true;
        checks.ValidAlgorithms = [SecurityAlgorithms.RsaSha256];
        options.ProtocolValidator.RequireNonce = true;

        if (options.ConfigurationManager is BaseConfigurationManager manager)
        {
            manager.UseLastKnownGoodConfiguration = false;
        }
    }
}
