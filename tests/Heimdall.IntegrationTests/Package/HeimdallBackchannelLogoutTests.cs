using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Heimdall.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Heimdall.IntegrationTests.Package;

/// <summary>
/// The back-channel logout of the .NET package (#174) on a small web app on its own test server. The trip through a real
/// Heimdall is in <c>AspNetCoreOidcInteropTests</c>. These tests need no database.
/// </summary>
public sealed class HeimdallBackchannelLogoutTests : IDisposable
{
    private const string Issuer = "https://acme.example.com";
    private const string LogoutEvent = "http://schemas.openid.net/event/backchannel-logout";
    private const string Sid = "Qm9vazEyMzQ1Njc4OTAxMg";

    private readonly RSA _rsa = RSA.Create(2048);

    public void Dispose() => _rsa.Dispose();

    private async Task<WebApplication> StartAppAsync(Action<IServiceCollection>? services = null, Action<CookieAuthenticationOptions>? cookie = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(options => cookie?.Invoke(options))
            .AddHeimdallOpenIdConnect(Issuer, "web-app", null, options =>
            {
                options.Configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
                options.Configuration.SigningKeys.Add(new RsaSecurityKey(_rsa) { KeyId = "k1" });
            })
            .AddHeimdallBackchannelLogout();

        // The endpoint must answer Heimdall also in an app that asks every caller to sign in.
        builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        services?.Invoke(builder.Services);

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapHeimdallBackchannelLogout();
        app.MapGet("/sign-in", (string? sid, int? days) =>
        {
            var claims = new List<Claim> { new("sub", "user-1") };
            if (sid is not null)
            {
                claims.Add(new Claim("sid", sid));
            }

            var properties = new AuthenticationProperties();
            if (days is { } count)
            {
                properties.ExpiresUtc = app.Services.GetRequiredService<TimeProvider>().GetUtcNow().AddDays(count);
            }

            return Results.SignIn(new ClaimsPrincipal(new ClaimsIdentity(claims, "test")), properties);
        }).AllowAnonymous();
        app.MapGet("/me", (HttpContext context) => context.User.FindFirst("sub")!.Value);
        await app.StartAsync();
        return app;
    }

    private string Token(
        string issuer = Issuer,
        string audience = "web-app",
        string type = "logout+jwt",
        string algorithm = SecurityAlgorithms.RsaSha256,
        int expiresInMinutes = 2,
        RSA? key = null,
        Action<Dictionary<string, object>>? change = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["sub"] = "user-1",
            ["sid"] = Sid,
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["events"] = new Dictionary<string, object> { [LogoutEvent] = new Dictionary<string, object>() },
        };
        change?.Invoke(claims);
        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            TokenType = type,
            Claims = claims,
            IssuedAt = now.AddMinutes(-30),
            Expires = now.AddMinutes(expiresInMinutes),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key ?? _rsa) { KeyId = "k1" }, algorithm),
        });
    }

    private static async Task<HttpResponseMessage> LogoutAsync(WebApplication app, params string[] tokens)
    {
        using var client = app.GetTestClient();
        using var form = new FormUrlEncodedContent(tokens.Select(token => KeyValuePair.Create("logout_token", token)));
        return await client.PostAsync("/backchannel-logout", form);
    }

    private static async Task<string> SignInAsync(WebApplication app, string query = "?sid=" + Sid)
    {
        using var client = app.GetTestClient();
        using var response = await client.GetAsync("/sign-in" + query);
        return Assert.Single(response.Headers.GetValues("Set-Cookie")).Split(';')[0];
    }

    private static async Task<HttpResponseMessage> MeAsync(WebApplication app, string cookie)
    {
        using var client = app.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/me");
        request.Headers.Add("Cookie", cookie);
        return await client.SendAsync(request);
    }

    private static async Task<bool> IsSignedInAsync(WebApplication app, string cookie)
    {
        using var response = await MeAsync(app, cookie);
        return response.StatusCode == HttpStatusCode.OK;
    }

    [Fact]
    public async Task A_logout_token_ends_every_cookie_of_its_session_and_no_other()
    {
        await using var app = await StartAppAsync();
        var first = await SignInAsync(app);
        var second = await SignInAsync(app);
        var other = await SignInAsync(app, "?sid=another-session");
        var local = await SignInAsync(app, "");
        Assert.True(await IsSignedInAsync(app, first));

        using var response = await LogoutAsync(app, Token());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl!.NoStore);
        Assert.False(await IsSignedInAsync(app, second));
        Assert.True(await IsSignedInAsync(app, other));
        Assert.True(await IsSignedInAsync(app, local));

        // The app also deletes the cookie in the browser.
        using var refused = await MeAsync(app, first);
        Assert.Equal(HttpStatusCode.Redirect, refused.StatusCode);
        Assert.Contains(refused.Headers.GetValues("Set-Cookie"), value => value.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase));

        // Heimdall can send the same sign-out twice.
        using var again = await LogoutAsync(app, Token());
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("id token")]
    [InlineData("algorithm")]
    [InlineData("expired")]
    [InlineData("key")]
    [InlineData("no events")]
    [InlineData("other event")]
    [InlineData("event is text")]
    [InlineData("nonce")]
    [InlineData("no sid")]
    [InlineData("empty sid")]
    [InlineData("sid is a number")]
    [InlineData("not a token")]
    public async Task A_bad_token_ends_nothing(string fault)
    {
        await using var app = await StartAppAsync();
        var cookie = await SignInAsync(app);
        using var otherKey = RSA.Create(2048);
        var token = fault switch
        {
            "issuer" => Token(issuer: "https://other.example.com"),
            "audience" => Token(audience: "other-app"),
            "id token" => Token(type: "JWT"),
            "algorithm" => Token(algorithm: SecurityAlgorithms.RsaSha384),
            "expired" => Token(expiresInMinutes: -6),
            "key" => Token(key: otherKey),
            "no events" => Token(change: c => c.Remove("events")),
            "other event" => Token(change: c => c["events"] = new Dictionary<string, object> { ["https://example.com/event"] = new Dictionary<string, object>() }),
            "event is text" => Token(change: c => c["events"] = LogoutEvent),
            "nonce" => Token(change: c => c["nonce"] = "n"),
            "no sid" => Token(change: c => c.Remove("sid")),
            "empty sid" => Token(change: c => c["sid"] = ""),
            "sid is a number" => Token(change: c => c["sid"] = 7),
            _ => "not a token",
        };

        using var response = await LogoutAsync(app, token);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("""{"error":"invalid_request"}""", await response.Content.ReadAsStringAsync());
        Assert.True(response.Headers.CacheControl!.NoStore);
        Assert.True(await IsSignedInAsync(app, cookie));
    }

    [Fact]
    public async Task A_body_that_is_not_one_token_in_a_form_is_refused()
    {
        await using var app = await StartAppAsync();
        var cookie = await SignInAsync(app);
        using var client = app.GetTestClient();
        using var none = await LogoutAsync(app);
        using var two = await LogoutAsync(app, Token(), Token());
        using var large = await LogoutAsync(app, new string('a', 100_000));
        using var json = new StringContent($$"""{"logout_token":"{{Token()}}"}""", Encoding.UTF8, "application/json");
        using var asJson = await client.PostAsync("/backchannel-logout", json);
        using var parts = new MultipartFormDataContent { { new StringContent(Token()), "logout_token" } };
        using var asParts = await client.PostAsync("/backchannel-logout", parts);
        using var noBody = await client.PostAsync("/backchannel-logout", null);

        Assert.All([none, two, large, asJson, asParts, noBody], response => Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode));
        Assert.True(await IsSignedInAsync(app, cookie));
    }

    /// <summary>The sign-out reaches one server, and every server refuses the cookie.</summary>
    [Fact]
    public async Task Servers_that_share_a_cache_share_the_sign_out()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var keys = new EphemeralDataProtectionProvider();
        void Shared(IServiceCollection services) => services.AddSingleton<IDistributedCache>(cache).AddSingleton<IDataProtectionProvider>(keys);
        await using var one = await StartAppAsync(Shared);
        await using var two = await StartAppAsync(Shared);
        var cookie = await SignInAsync(one);
        Assert.True(await IsSignedInAsync(two, cookie));

        using (await LogoutAsync(one, Token()))
        {
        }

        Assert.False(await IsSignedInAsync(two, cookie));
    }

    /// <summary>No answer is not "still signed in", and Heimdall must send the sign-out again.</summary>
    [Fact]
    public async Task A_failed_cache_fails_the_request_and_the_sign_out()
    {
        await using var app = await StartAppAsync(services => services.AddSingleton<IDistributedCache, BrokenCache>());
        var cookie = await SignInAsync(app);

        using var me = await MeAsync(app, cookie);
        using var logout = await LogoutAsync(app, Token());

        Assert.Equal(HttpStatusCode.InternalServerError, me.StatusCode);
        Assert.Equal(HttpStatusCode.InternalServerError, logout.StatusCode);
    }

    /// <summary>The cache forgets a sign-out one cookie lifetime (and an hour) later. No cookie may outlive that.</summary>
    [Fact]
    public async Task The_cache_keeps_a_sign_out_longer_than_any_cookie_works()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var cache = new RecordingCache();
        await using var app = await StartAppAsync(
            services => services.AddSingleton<TimeProvider>(time).AddSingleton<IDistributedCache>(cache),
            options => options.ExpireTimeSpan = TimeSpan.FromDays(3));
        var longer = await SignInAsync(app, "?days=30&sid=" + Sid);
        var local = await SignInAsync(app, "?days=30");

        using (await LogoutAsync(app, Token()))
        {
        }

        Assert.Equal(TimeSpan.FromDays(3) + TimeSpan.FromHours(1), cache.Lifetime);

        cache.Forget();
        time.Advance(TimeSpan.FromDays(3) - TimeSpan.FromSeconds(1));
        Assert.True(await IsSignedInAsync(app, longer));
        time.Advance(TimeSpan.FromSeconds(2));
        Assert.False(await IsSignedInAsync(app, longer));
        Assert.True(await IsSignedInAsync(app, local));
    }

    /// <summary>The app's own events still run, from an instance and from <c>EventsType</c>, and cannot skip the check.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_apps_own_cookie_events_stay(bool byType)
    {
        var own = new OwnEvents();
        await using var app = await StartAppAsync(services => services.AddSingleton(own), options =>
        {
            if (byType)
            {
                options.EventsType = typeof(OwnEvents);
            }
            else
            {
                options.Events = own;
            }
        });
        var cookie = await SignInAsync(app);
        Assert.True(await IsSignedInAsync(app, cookie));
        Assert.Equal(["signing in", "signed in", "sliding", "validate"], own.Calls);
        own.Calls.Clear();

        using (await LogoutAsync(app, Token()))
        {
        }

        using var refused = await MeAsync(app, cookie);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(["sliding", "signing out", "login"], own.Calls);
    }

    [Fact]
    public void A_wrong_setup_stops_the_app_at_the_start()
    {
        static WebApplication Build(Action<AuthenticationBuilder> configure)
        {
            var builder = WebApplication.CreateBuilder();
            configure(builder.Services.AddAuthentication());
            return builder.Build();
        }

        static string Refusal(Action<AuthenticationBuilder> configure) =>
            Assert.Throws<InvalidOperationException>(() => Build(configure).MapHeimdallBackchannelLogout()).Message;

        Assert.Contains("AddHeimdallBackchannelLogout", Refusal(a => a.AddCookie().AddHeimdallOpenIdConnect(Issuer, "web-app")), StringComparison.Ordinal);
        Assert.Contains("'Cookies'", Refusal(a => a.AddCookie("app").AddHeimdallOpenIdConnect(Issuer, "web-app").AddHeimdallBackchannelLogout()), StringComparison.Ordinal);
        Assert.Contains("'OpenIdConnect'", Refusal(a => a.AddHeimdallOpenIdConnect(Issuer, "web-app").AddHeimdallBackchannelLogout("OpenIdConnect")), StringComparison.Ordinal);
        Assert.Contains("AddHeimdallOpenIdConnect", Refusal(a => a.AddCookie().AddHeimdallBackchannelLogout()), StringComparison.Ordinal);
        Build(a => a.AddCookie("app").AddHeimdallOpenIdConnect(Issuer, "web-app").AddHeimdallBackchannelLogout("app")).MapHeimdallBackchannelLogout();
    }

    private sealed class OwnEvents : CookieAuthenticationEvents
    {
        public List<string> Calls { get; } = [];

        private Task Record(string call)
        {
            Calls.Add(call);
            return Task.CompletedTask;
        }

        public override Task SigningIn(CookieSigningInContext context) => Record("signing in");

        public override Task SignedIn(CookieSignedInContext context) => Record("signed in");

        public override Task ValidatePrincipal(CookieValidatePrincipalContext context) => Record("validate");

        public override Task CheckSlidingExpiration(CookieSlidingExpirationContext context) => Record("sliding");

        public override Task SigningOut(CookieSigningOutContext context) => Record("signing out");

        public override Task RedirectToLogin(RedirectContext<CookieAuthenticationOptions> context)
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Record("login");
        }
    }

    private class RecordingCache : IDistributedCache
    {
        private readonly Dictionary<string, byte[]> _values = [];

        public TimeSpan? Lifetime { get; private set; }

        public void Forget() => _values.Clear();

        public virtual Task<byte[]?> GetAsync(string key, CancellationToken token = default) => Task.FromResult(_values.GetValueOrDefault(key));

        public virtual Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            _values[key] = value;
            Lifetime = options.AbsoluteExpirationRelativeToNow;
            return Task.CompletedTask;
        }

        public byte[]? Get(string key) => throw new NotSupportedException();

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => throw new NotSupportedException();

        public void Refresh(string key) => throw new NotSupportedException();

        public Task RefreshAsync(string key, CancellationToken token = default) => throw new NotSupportedException();

        public void Remove(string key) => throw new NotSupportedException();

        public Task RemoveAsync(string key, CancellationToken token = default) => throw new NotSupportedException();
    }

    private sealed class BrokenCache : RecordingCache
    {
        public override Task<byte[]?> GetAsync(string key, CancellationToken token = default) => throw new IOException("The cache is down.");

        public override Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) =>
            throw new IOException("The cache is down.");
    }
}
