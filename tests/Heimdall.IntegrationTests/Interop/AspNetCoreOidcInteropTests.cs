using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Heimdall.Application.Audit;
using Heimdall.Application.Tokens;
using Heimdall.AspNetCore;
using Heimdall.Infrastructure.Logout;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Telemetry;
using Heimdall.IntegrationTests.Api;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Heimdall.IntegrationTests.Interop;

/// <summary>
/// Interop with a certified library (issue #21): the ASP.NET Core OpenID Connect handler, as a relying party on its own
/// test server, signs in through Heimdall and out again. The handler does every protocol step itself: discovery, PAR
/// (it pushes when discovery lists the endpoint), PKCE, state, nonce, the code redemption, the ID token check against
/// the JWKS, and RP-initiated logout. The same trips run with <c>AddHeimdallOpenIdConnect</c> of the .NET package (#43).
/// </summary>
[Collection(PostgresGroup.Name)]
public sealed class AspNetCoreOidcInteropTests
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";
    private const string RelyingParty = "https://rp.example.com";

    // Every one of these characters breaks a Basic header that is not form-urlencoded first (RFC 6749, section 2.3.1).
    private const string ClientSecret = "s3cret:with+every%kind&of=char/åß";

    private readonly PostgresFixture _postgres;

    public AspNetCoreOidcInteropTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    /// <summary>A minimal app with the cookie scheme and the OpenID Connect handler, wired to Heimdall's test server.</summary>
    private static async Task<WebApplication> StartRelyingPartyAsync(HeimdallApiFactory heimdall, TestTenant tenant, PushedAuthorizationBehavior par, bool package, string? secret)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        var authentication = builder.Services
            .AddAuthentication(options =>
            {
                options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
            })
            .AddCookie();

        // Every call to Heimdall goes to its in-memory test server, with the tenant's host name.
        void Common(OpenIdConnectOptions options)
        {
            options.PushedAuthorizationBehavior = par;
            options.Scope.Add("offline_access");
            options.BackchannelHttpHandler = heimdall.Server.CreateHandler();
        }

        if (package)
        {
            authentication.AddHeimdallOpenIdConnect(tenant.Issuer, "web-app", secret, Common).AddHeimdallBackchannelLogout();
        }
        else
        {
            authentication.AddOpenIdConnect(options =>
            {
                options.Authority = tenant.Issuer;
                options.ClientId = "web-app";
                options.ResponseType = "code";

                // Heimdall returns the code in the query only. The handler asks for form_post by default.
                options.ResponseMode = "query";
                options.UsePkce = true;
                options.Scope.Clear();
                options.Scope.Add("openid");
                options.SaveTokens = true;
                options.MapInboundClaims = false;
                Common(options);
                if (secret is not null)
                {
                    options.ClientSecret = secret;
                    options.BackchannelHttpHandler = new HeimdallBasicAuthHandler { InnerHandler = options.BackchannelHttpHandler! };
                }
            });
        }

        builder.Services.AddAuthorization();

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/protected", (HttpContext context) => context.User.Identity?.IsAuthenticated == true
            ? Results.Text(string.Join(';', context.User.Claims.Select(c => c.Type + "=" + c.Value).Append("issuer=" + context.User.FindFirst("sub")!.Issuer)))
            : Results.Challenge())
            .RequireAuthorization();
        app.MapGet("/refresh-token", async (HttpContext context) =>
        {
            var result = await context.AuthenticateAsync();
            return Results.Text(result.Properties?.GetTokenValue("refresh_token") ?? string.Empty);
        })
            .RequireAuthorization();
        app.MapGet("/logout", async (HttpContext context) =>
        {
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            await context.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme, new AuthenticationProperties { RedirectUri = "/signed-out" });
        });
        app.MapGet("/signed-out", () => Results.Text("signed out"));
        if (package)
        {
            app.MapHeimdallBackchannelLogout();
        }

        await app.StartAsync();
        return app;
    }

    private sealed record Setup(HeimdallApiFactory Heimdall, TestTenant Tenant, BrowserSession Browser, WebApplication Rp, HttpClient RpClient) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            RpClient.Dispose();
            Browser.Dispose();
            await Rp.DisposeAsync();
            await Heimdall.DisposeAsync();
        }
    }

    private async Task<Setup> SetUpAsync(PushedAuthorizationBehavior par = PushedAuthorizationBehavior.UseIfAvailable, bool package = false, string? secret = null)
    {
        var heimdall = new HeimdallApiFactory(_postgres);
        var tenant = await heimdall.AddTenantAsync();
        await heimdall.AddWebClientAsync(
            tenant,
            postLogoutRedirectUris: [RelyingParty + "/signout-callback-oidc"],
            backchannelLogoutUri: RelyingParty + "/backchannel-logout",
            secret: secret,
            redirectUris: [RelyingParty + "/signin-oidc"]);
        await heimdall.AddUserAsync(tenant, Email, Password);
        var browser = new BrowserSession(heimdall, tenant.Host);
        using (var login = await browser.LoginAsync(Email, Password))
        {
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        var rp = await StartRelyingPartyAsync(heimdall, tenant, par, package, secret);

        // The relying party keeps its own cookies, as a browser keeps them for its origin.
        var rpClient = new HttpClient(new CookieContainerHandler { InnerHandler = rp.GetTestServer().CreateHandler() }) { BaseAddress = new Uri(RelyingParty) };
        return new Setup(heimdall, tenant, browser, rp, rpClient);
    }

    /// <summary>The browser's trip: the app sends it to Heimdall, Heimdall sends it back with a code.</summary>
    private static async Task<HttpResponseMessage> SignInAsync(Setup setup)
    {
        using var challenge = await setup.RpClient.GetAsync("/protected");
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        var authorize = challenge.Headers.Location!;
        Assert.Equal(setup.Tenant.Issuer + "/oauth/v1/authorize", authorize.GetLeftPart(UriPartial.Path));

        using var atHeimdall = await setup.Browser.SendAsync(HttpMethod.Get, authorize.PathAndQuery.TrimStart('/'));
        Assert.Equal(HttpStatusCode.Found, atHeimdall.StatusCode);
        var callback = atHeimdall.Headers.Location!;
        Assert.Equal(RelyingParty + "/signin-oidc", callback.GetLeftPart(UriPartial.Path));

        // The handler redeems the code over its back channel and checks the ID token.
        using var redeemed = await setup.RpClient.GetAsync(callback.PathAndQuery);
        Assert.Equal(HttpStatusCode.Redirect, redeemed.StatusCode);
        Assert.Equal("/protected", redeemed.Headers.Location!.OriginalString);
        return await setup.RpClient.GetAsync("/protected");
    }

    [DockerFact]
    public async Task Handler_signs_in_through_par_and_gets_the_users_claims()
    {
        await using var setup = await SetUpAsync();

        using var challenge = await setup.RpClient.GetAsync("/protected");

        // The handler pushed the request: the address carries no authorization parameter, only client_id and
        // request_uri. The handler adds its own telemetry (x-client-SKU, x-client-ver), which Heimdall ignores.
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(challenge.Headers.Location!.Query);
        Assert.Equal(["client_id", "request_uri"], query.Keys.Where(k => !k.StartsWith("x-client-", StringComparison.Ordinal)).Order(StringComparer.Ordinal));
        Assert.StartsWith("urn:ietf:params:oauth:request_uri:", query["request_uri"].ToString(), StringComparison.Ordinal);
    }

    [DockerTheory]
    [InlineData(PushedAuthorizationBehavior.UseIfAvailable, false, null)]
    [InlineData(PushedAuthorizationBehavior.Disable, false, null)]
    [InlineData(PushedAuthorizationBehavior.UseIfAvailable, true, null)]
    [InlineData(PushedAuthorizationBehavior.Disable, true, null)]
    [InlineData(PushedAuthorizationBehavior.Require, false, ClientSecret)]
    [InlineData(PushedAuthorizationBehavior.Disable, false, ClientSecret)]
    [InlineData(PushedAuthorizationBehavior.Require, true, ClientSecret)]
    [InlineData(PushedAuthorizationBehavior.Disable, true, ClientSecret)]
    public async Task Handler_signs_in_with_and_without_par(PushedAuthorizationBehavior par, bool package, string? secret)
    {
        await using var setup = await SetUpAsync(par, package, secret);

        using var page = await SignInAsync(setup);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var claims = (await page.Content.ReadAsStringAsync()).Split(';').Select(c => c.Split('=', 2)).ToDictionary(c => c[0], c => c[1]);
        Assert.Equal(setup.Tenant.Issuer, claims["issuer"]);
        Assert.Matches("^[A-Za-z0-9_-]{22}$", claims["sid"]);
        Assert.True(Guid.TryParse(claims["sub"], out _));

        if (package)
        {
            // The package keeps amr, so an app can require a passkey.
            Assert.Equal("pwd", claims["amr"]);
        }

        // SaveTokens keeps the refresh token, because the scope has offline_access.
        Assert.Equal(43, (await setup.RpClient.GetStringAsync("/refresh-token")).Length);
    }

    [Fact]
    public void Package_settings_hold_when_the_caller_loosens_them()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication().AddHeimdallOpenIdConnect("https://acme.example.com", "web-app", null, options =>
        {
            options.ResponseType = "id_token";
            options.ResponseMode = "form_post";
            options.UsePkce = false;
            options.TokenValidationParameters.ValidateAudience = false;
            options.TokenValidationParameters.ValidateIssuer = false;
            options.ProtocolValidator.RequireNonce = false;
        });
        using var provider = services.BuildServiceProvider();

        var set = provider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(OpenIdConnectDefaults.AuthenticationScheme);

        Assert.Equal("code", set.ResponseType);
        Assert.Equal("query", set.ResponseMode);
        Assert.True(set.UsePkce);
        Assert.True(set.ProtocolValidator.RequireNonce);
        Assert.True(set.TokenValidationParameters.ValidateAudience);
        Assert.True(set.TokenValidationParameters.ValidateIssuer);
        Assert.Equal(["openid"], set.Scope);
    }

    /// <summary>The ID token checks hold as in <c>HeimdallJwtBearerTests</c>: the package builds them from nothing (#182, R1).</summary>
    [Fact]
    public async Task Package_settings_hold_when_the_caller_replaces_a_check()
    {
        const string Issuer = "https://acme.example.com";
        using var key = RSA.Create(2048);
        var set = Resolve(null, options =>
        {
            var checks = options.TokenValidationParameters;
            checks.IssuerValidator = (issuer, _, _) => issuer;
            checks.AudienceValidator = (_, _, _) => true;
            checks.AlgorithmValidator = (_, _, _, _) => true;
            checks.LifetimeValidator = (_, _, _, _) => true;
            checks.SignatureValidator = (token, _) => new JsonWebToken(token);
            checks.IssuerSigningKey = new RsaSecurityKey(key);
            checks.IssuerSigningKeyResolver = (_, _, _, _) => [new RsaSecurityKey(key)];
            checks.ClockSkew = TimeSpan.FromDays(365);
            checks.RoleClaimType = "groups";
            options.TokenHandler = new AcceptsEverything();
            options.ProtocolValidator = new OpenIdConnectProtocolValidator
            {
                IdTokenValidator = (_, _) => { },
                RequireNonce = false,
                RequireSub = false,
                NonceLifetime = TimeSpan.FromMinutes(5),
            };
        });

        var enforced = set.TokenValidationParameters;
        Assert.Null(enforced.AudienceValidator);
        Assert.Null(enforced.AlgorithmValidator);
        Assert.Null(enforced.LifetimeValidator);
        Assert.Null(enforced.SignatureValidator);
        Assert.Null(enforced.IssuerSigningKey);
        Assert.Null(enforced.IssuerSigningKeyResolver);
        Assert.Equal(TimeSpan.FromMinutes(5), enforced.ClockSkew);
        Assert.Equal(Issuer, enforced.IssuerValidator(Issuer, null, enforced));
        Assert.Throws<SecurityTokenInvalidIssuerException>(() => enforced.IssuerValidator("https://other.example.com", null, enforced));
        Assert.IsType<JsonWebTokenHandler>(set.TokenHandler);
        Assert.Null(set.ProtocolValidator.IdTokenValidator);
        Assert.True(set.ProtocolValidator.RequireNonce);
        Assert.True(set.ProtocolValidator.RequireSub);

        // Settings that are not a check stay.
        Assert.Equal("groups", enforced.RoleClaimType);
        Assert.Equal(TimeSpan.FromMinutes(5), set.ProtocolValidator.NonceLifetime);

        // The enforced handler and parameters together refuse a token that another key signed.
        var forged = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = "web-app",
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key), SecurityAlgorithms.RsaSha256),
        });
        Assert.False((await set.TokenHandler.ValidateTokenAsync(forged, enforced)).IsValid);
    }

    private sealed class AcceptsEverything : TokenHandler
    {
        public override Task<TokenValidationResult> ValidateTokenAsync(string token, TokenValidationParameters validationParameters) =>
            Task.FromResult(new TokenValidationResult { IsValid = true });
    }

    /// <summary>The package cannot add the Basic header to a finished client, so it says so and does not send the secret in the body.</summary>
    [Fact]
    public void Package_refuses_a_client_secret_with_a_finished_backchannel()
    {
        using var client = new HttpClient();

        Assert.Throws<InvalidOperationException>(() => Resolve("secret", options => options.Backchannel = client));
        Assert.Same(client, Resolve(null, options => options.Backchannel = client).Backchannel);
    }

    private static OpenIdConnectOptions Resolve(string? secret, Action<OpenIdConnectOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication().AddHeimdallOpenIdConnect("https://acme.example.com", "web-app", secret, configure);
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(OpenIdConnectDefaults.AuthenticationScheme);
    }

    /// <summary>The handler of docs/integration/recipes/aspnet-core.md. Keep the two the same.</summary>
    private sealed class HeimdallBasicAuthHandler : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Content is FormUrlEncodedContent body)
            {
                var form = QueryHelpers.ParseQuery(await body.ReadAsStringAsync(cancellationToken));
                if (form.Remove("client_secret", out var secret))
                {
                    // RFC 6749, section 2.3.1: form-urlencode the ID and the secret, join them with a colon, then base64-encode.
                    var credentials = $"{Uri.EscapeDataString(form["client_id"].ToString())}:{Uri.EscapeDataString(secret.ToString())}";
                    request.Headers.Authorization = new AuthenticationHeaderValue(
                        "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials)));
                    request.Content = new FormUrlEncodedContent(form.Select(p => KeyValuePair.Create(p.Key, p.Value.ToString())));
                }
            }

            return await base.SendAsync(request, cancellationToken);
        }
    }

    [DockerTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Handler_signs_out_of_heimdall_with_its_id_token(bool package)
    {
        await using var setup = await SetUpAsync(package: package);
        using (await SignInAsync(setup))
        {
        }

        using var logout = await setup.RpClient.GetAsync("/logout");
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        var endSession = logout.Headers.Location!;
        Assert.Equal(setup.Tenant.Issuer + "/oauth/v1/logout", endSession.GetLeftPart(UriPartial.Path));
        Assert.Contains("id_token_hint=", endSession.Query, StringComparison.Ordinal);

        // The hint names this session, so Heimdall ends it at once and returns to the registered URI with state.
        using var atHeimdall = await setup.Browser.SendAsync(HttpMethod.Get, endSession.PathAndQuery.TrimStart('/'));
        Assert.Equal(HttpStatusCode.Found, atHeimdall.StatusCode);
        var back = atHeimdall.Headers.Location!;
        Assert.Equal(RelyingParty + "/signout-callback-oidc", back.GetLeftPart(UriPartial.Path));
        Assert.Contains("state=", back.Query, StringComparison.Ordinal);

        // The handler checks the state and finishes its sign-out.
        using var finished = await setup.RpClient.GetAsync(back.PathAndQuery);
        Assert.Equal(HttpStatusCode.Redirect, finished.StatusCode);
        Assert.Equal("/signed-out", finished.Headers.Location!.OriginalString);

        using var me = await setup.Browser.MeAsync();
        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
    }

    /// <summary>
    /// The user signs out at Heimdall and not in the app (#174). The delivery job sends the signed logout token, and the
    /// package reads the keys from the JWKS, ends the session, and refuses the app's cookie.
    /// </summary>
    [DockerFact]
    public async Task Package_ends_the_apps_session_after_a_sign_out_at_heimdall()
    {
        await using var setup = await SetUpAsync(package: true);
        using (var page = await SignInAsync(setup))
        {
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        }

        // A pass covers every tenant. The rows that other tests left are removed, as in LogoutTests.
        var services = setup.Heimdall.Services;
        await using (var db = services.GetRequiredService<PlatformDbContextFactory>().Create())
        {
            await db.Database.ExecuteSqlAsync($"DELETE FROM backchannel_logouts WHERE tenant_id <> {setup.Tenant.Tenant.Id}");
        }

        using (var signOut = await setup.Browser.LogoutAsync())
        {
            Assert.True(signOut.IsSuccessStatusCode);
        }

        // The app does not know yet.
        using (var before = await setup.RpClient.GetAsync("/protected"))
        {
            Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        }

        using var delivery = new BackchannelLogoutDelivery(
            services.GetRequiredService<PlatformDbContextFactory>(),
            services.GetRequiredService<ITokenSigner>(),
            services.GetRequiredService<IIssuerResolver>(),
            services.GetRequiredService<IAuditLog>(),
            services.GetRequiredService<HeimdallMetrics>(),
            new BackchannelLogoutOptions(),
            setup.Heimdall.Time,
            NullLogger<BackchannelLogoutDelivery>.Instance,
            setup.Rp.GetTestServer().CreateHandler());
        Assert.Equal(new BackchannelPassResult(1, 0, 0), await delivery.RunOnceAsync(CancellationToken.None));

        using var after = await setup.RpClient.GetAsync("/protected");
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);

        // A new sign-in gets a new sid, so it works.
        using (var login = await setup.Browser.LoginAsync(Email, Password))
        {
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        using var again = await SignInAsync(setup);
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }
}
