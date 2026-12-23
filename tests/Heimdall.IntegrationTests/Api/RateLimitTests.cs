using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;

namespace Heimdall.IntegrationTests.Api;

/// <summary>Rate limits (threat model, Limits and lifetimes). Each test sets small limits for one server.</summary>
[Collection(PostgresGroup.Name)]
public sealed class RateLimitTests
{
    private readonly PostgresFixture _postgres;

    public RateLimitTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private static WebApplicationFactory<Program> WithLimit(WebApplicationFactory<Program> api, string name, int permits) =>
        api.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(
            new Dictionary<string, string?> { [$"Heimdall:RateLimits:{name}:PermitLimit"] = permits.ToString(CultureInfo.InvariantCulture) })));

    private static HttpRequestMessage TokenRequest(TestTenant tenant, string secret)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
        {
            Content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]),
        };
        request.Headers.Authorization = HeimdallApiFactory.Basic(tenant.ClientId, secret);
        return request;
    }

    private static async Task AssertRateLimitedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter?.Delta);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("""{"error":"temporarily_unavailable"}""", await response.Content.ReadAsStringAsync());
    }

    [DockerFact]
    public async Task Failed_client_authentications_use_up_the_ip_budget_and_then_even_the_right_secret_waits()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await using var host = WithLimit(api, "ClientFailures", 3);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        for (var i = 0; i < 3; i++)
        {
            using var wrong = await http.SendAsync(TokenRequest(tenant, "wrong-secret"));
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }

        // Blocked before the secret check: a guesser learns nothing more, and the database does no work.
        using var right = await http.SendAsync(TokenRequest(tenant, tenant.ClientSecret));
        await AssertRateLimitedAsync(right);
    }

    [DockerFact]
    public async Task Successful_requests_do_not_use_the_failure_budget()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await using var host = WithLimit(api, "ClientFailures", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        // A backend that gets many tokens from one address is never blocked by the failure budget.
        for (var i = 0; i < 6; i++)
        {
            using var ok = await http.SendAsync(TokenRequest(tenant, tenant.ClientSecret));
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        }
    }

    [DockerFact]
    public async Task Issuance_budget_counts_only_the_clients_own_successes()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await using var host = WithLimit(api, "ClientIssuance", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        // Wrong secrets with the victim's client_id: they do not touch its issuance budget.
        for (var i = 0; i < 5; i++)
        {
            using var wrong = await http.SendAsync(TokenRequest(tenant, "wrong-secret"));
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }

        using var first = await http.SendAsync(TokenRequest(tenant, tenant.ClientSecret));
        using var second = await http.SendAsync(TokenRequest(tenant, tenant.ClientSecret));
        using var third = await http.SendAsync(TokenRequest(tenant, tenant.ClientSecret));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        await AssertRateLimitedAsync(third);
    }

    [DockerFact]
    public async Task Sign_in_attempts_are_limited_for_each_address()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddUserAsync(tenant, "alice@example.com", "correct horse battery staple");
        await using var host = WithLimit(api, "Login", 2);
        using var browser = new BrowserSession(host, tenant.Host);

        using var first = await browser.LoginAsync("alice@example.com", "wrong password value");
        using var second = await browser.LoginAsync("alice@example.com", "wrong password value");
        using var third = await browser.LoginAsync("alice@example.com", "correct horse battery staple");

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
        await AssertRateLimitedAsync(third);
    }

    [DockerFact]
    public async Task Refused_cross_site_sign_in_requests_take_no_permit()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddUserAsync(tenant, "alice@example.com", "correct horse battery staple");
        await using var host = WithLimit(api, "Login", 2);
        using var browser = new BrowserSession(host, tenant.Host);
        await browser.GetCsrfAsync();

        // A page on another site posts again and again: a foreign Origin, then a missing antiforgery token (#137).
        var tenantOrigin = browser.Origin;
        browser.Origin = "https://evil.example";
        for (var i = 0; i < 4; i++)
        {
            using var foreign = await browser.LoginAsync("alice@example.com", "wrong password value");
            Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        }

        browser.Origin = tenantOrigin;
        for (var i = 0; i < 4; i++)
        {
            using var noToken = await browser.LoginAsync("alice@example.com", "wrong password value", withXsrf: false);
            Assert.Equal(HttpStatusCode.Forbidden, noToken.StatusCode);
        }

        // The visitor still has both permits. The limit itself still holds, and it runs before the password hash.
        using var first = await browser.LoginAsync("alice@example.com", "wrong password value");
        using var second = await browser.LoginAsync("alice@example.com", "correct horse battery staple");
        using var third = await browser.LoginAsync("alice@example.com", "correct horse battery staple");

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, second.StatusCode);
        await AssertRateLimitedAsync(third);
    }

    [DockerFact]
    public async Task The_start_of_a_passkey_sign_in_leaves_the_sign_in_budget_alone()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddUserAsync(tenant, "alice@example.com", "correct horse battery staple");
        await using var login = WithLimit(api, "Login", 1);
        await using var host = WithLimit(login, "Passkey", 2);
        using var browser = new BrowserSession(host, tenant.Host);
        await browser.GetCsrfAsync();
        Task<HttpResponseMessage> StartAsync() => browser.SendAsync(HttpMethod.Post, "session/v1/passkey-login/options", JsonContent.Create(new { }));
        Task<HttpResponseMessage> FinishAsync() => browser.SendAsync(HttpMethod.Post, "session/v1/passkey-login", JsonContent.Create(new { }));

        using var first = await StartAsync();
        using var second = await StartAsync();
        using var third = await StartAsync();
        using var check = await FinishAsync();
        using var password = await browser.LoginAsync("alice@example.com", "correct horse battery staple");

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        await AssertRateLimitedAsync(third);

        // The check of a passkey sign-in is a sign-in attempt, so it takes the one permit that a password also needs.
        Assert.Equal(HttpStatusCode.Unauthorized, check.StatusCode);
        await AssertRateLimitedAsync(password);
    }

    [DockerFact]
    public async Task Authorize_requests_are_limited_for_each_address()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await using var host = WithLimit(api, "Authorize", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/"), AllowAutoRedirect = false });

        using var first = await http.GetAsync("oauth/v1/authorize?client_id=unknown");
        using var second = await http.GetAsync("oauth/v1/authorize?client_id=unknown");
        using var third = await http.GetAsync("oauth/v1/authorize?client_id=unknown");

        // Refused by the grant, not the limit: Heimdall's error page (U6).
        Assert.Equal(HttpStatusCode.Found, second.StatusCode);
        Assert.StartsWith("/account/error?", second.Headers.Location!.OriginalString, StringComparison.Ordinal);
        await AssertRateLimitedAsync(third);
    }

    [DockerFact]
    public async Task Userinfo_requests_are_limited_for_each_address()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await using var host = WithLimit(api, "UserInfo", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        using var first = await http.GetAsync("oauth/v1/userinfo");
        using var second = await http.GetAsync("oauth/v1/userinfo");
        using var third = await http.GetAsync("oauth/v1/userinfo");

        // The first two reach the endpoint: no token, so a challenge. The third never gets there.
        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
        await AssertRateLimitedAsync(third);
    }

    private static HttpRequestMessage Revocation(string clientId, string? secret)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/revoke")
        {
            Content = new FormUrlEncodedContent(secret is null
                ? [new("token", "unknown-token"), new("client_id", clientId)]
                : [new("token", "unknown-token")]),
        };
        if (secret is not null)
        {
            request.Headers.Authorization = HeimdallApiFactory.Basic(clientId, secret);
        }

        return request;
    }

    [DockerFact]
    public async Task Public_client_revocations_are_limited_for_each_address_also_when_they_succeed()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        await using var host = WithLimit(api, "PublicRevocation", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        using var first = await http.SendAsync(Revocation("web-app", secret: null));
        using var second = await http.SendAsync(Revocation("web-app", secret: null));
        using var third = await http.SendAsync(Revocation("web-app", secret: null));
        using var confidential = await http.SendAsync(Revocation(tenant.ClientId, tenant.ClientSecret));

        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        await AssertRateLimitedAsync(third);
        Assert.Equal(HttpStatusCode.OK, confidential.StatusCode);
    }

    [DockerFact]
    public async Task Empty_secret_does_not_skip_the_public_revocation_limit()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        await using var host = WithLimit(api, "PublicRevocation", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        using var first = await http.SendAsync(Revocation("web-app", secret: string.Empty));
        using var second = await http.SendAsync(Revocation("web-app", secret: string.Empty));
        using var third = await http.SendAsync(Revocation("web-app", secret: string.Empty));

        await AssertRateLimitedAsync(third);
    }

    [DockerFact]
    public async Task Public_pushes_are_limited_by_address_and_leave_the_token_budget_of_the_client()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        await using var limited = WithLimit(api, "PublicPush", 3);
        await using var host = WithLimit(limited, "ClientIssuance", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });
        Task<HttpResponseMessage> PushAsync() => http.PostAsync("oauth/v1/par", new FormUrlEncodedContent(
        [
            new("response_type", "code"),
            new("client_id", "web-app"),
            new("redirect_uri", "https://app.example.com/callback"),
            new("scope", "openid"),
            new("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
            new("code_challenge_method", "S256"),
        ]));

        for (var i = 0; i < 3; i++)
        {
            using var pushed = await PushAsync();
            Assert.Equal(HttpStatusCode.Created, pushed.StatusCode);
        }

        using var over = await PushAsync();
        using var redemption = await http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "authorization_code"),
            new("code", "unknown-code"),
            new("code_verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            new("redirect_uri", "https://app.example.com/callback"),
            new("client_id", "web-app"),
        ]));

        await AssertRateLimitedAsync(over);
        Assert.Equal(HttpStatusCode.BadRequest, redemption.StatusCode);
    }

    [DockerFact]
    public async Task Confidential_client_revocations_count_only_the_clients_own_successes()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await using var host = WithLimit(api, "ClientRevocation", 2);
        using var http = host.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });

        for (var i = 0; i < 4; i++)
        {
            using var wrong = await http.SendAsync(Revocation(tenant.ClientId, "wrong-secret"));
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        }

        using var first = await http.SendAsync(Revocation(tenant.ClientId, tenant.ClientSecret));
        using var second = await http.SendAsync(Revocation(tenant.ClientId, tenant.ClientSecret));
        using var third = await http.SendAsync(Revocation(tenant.ClientId, tenant.ClientSecret));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        await AssertRateLimitedAsync(third);
    }

    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    private static async Task<List<KeyValuePair<string, string>>> CodeRedemptionFormAsync(HeimdallApiFactory api, TestTenant tenant, string email)
    {
        await api.AddUserAsync(tenant, email, "correct horse battery staple");
        using var browser = new BrowserSession(api, tenant.Host);
        using var login = await browser.LoginAsync(email, "correct horse battery staple");
        using var authorize = await browser.SendAsync(
            HttpMethod.Get,
            "oauth/v1/authorize?response_type=code&client_id=web-app&redirect_uri=" + Uri.EscapeDataString(Callback)
            + "&scope=openid%20offline_access&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256");
        var location = authorize.Headers.Location!.OriginalString;
        var code = QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
        return
        [
            new("grant_type", "authorization_code"), new("code", code), new("code_verifier", Verifier),
            new("redirect_uri", Callback), new("client_id", "web-app"),
        ];
    }

    private static List<KeyValuePair<string, string>> RefreshForm(string token) =>
        [new("grant_type", "refresh_token"), new("refresh_token", token), new("client_id", "web-app")];

    private static async Task<string> RefreshTokenOfAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("refresh_token").GetString()!;
    }

    [DockerFact]
    public async Task Public_client_budget_is_for_each_user_and_a_refused_grant_uses_nothing_up()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        await using var limited = WithLimit(api, "PublicClientUserIssuance", 2);
        using var http = limited.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });
        using var unlimited = api.ClientFor(tenant.Host);
        Task<HttpResponseMessage> Token(HttpClient client, List<KeyValuePair<string, string>> form) =>
            client.PostAsync("oauth/v1/token", new FormUrlEncodedContent(form));

        using var first = await Token(http, await CodeRedemptionFormAsync(api, tenant, "alice@example.com"));
        using var second = await Token(http, RefreshForm(await RefreshTokenOfAsync(first)));
        var token = await RefreshTokenOfAsync(second);
        using var refusedRefresh = await Token(http, RefreshForm(token));

        // Another user of the client has their own budget.
        var again = await CodeRedemptionFormAsync(api, tenant, "carol@example.com");
        using var carol = await Token(http, again);

        await AssertRateLimitedAsync(refusedRefresh);
        Assert.Equal(HttpStatusCode.OK, carol.StatusCode);

        // The refusal rolled back: the refresh token is unused, so the same value still works.
        using var later = await Token(unlimited, RefreshForm(token));
        Assert.Equal(HttpStatusCode.OK, later.StatusCode);
    }

    [DockerFact]
    public async Task Refused_code_redemption_leaves_the_code_usable()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        await using var limited = WithLimit(api, "PublicClientUserIssuance", 1);
        using var http = limited.CreateClient(new() { BaseAddress = new Uri($"https://{tenant.Host}/") });
        using var unlimited = api.ClientFor(tenant.Host);
        var form = await CodeRedemptionFormAsync(api, tenant, "alice@example.com");
        using var first = await http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        using var browser = new BrowserSession(api, tenant.Host);
        using var login = await browser.LoginAsync("alice@example.com", "correct horse battery staple");
        using var authorize = await browser.SendAsync(
            HttpMethod.Get,
            "oauth/v1/authorize?response_type=code&client_id=web-app&redirect_uri=" + Uri.EscapeDataString(Callback)
            + "&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256");
        var location = authorize.Headers.Location!.OriginalString;
        form[1] = new("code", QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString());

        using var refused = await http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(form));
        using var later = await unlimited.PostAsync("oauth/v1/token", new FormUrlEncodedContent(form));

        await AssertRateLimitedAsync(refused);
        Assert.Equal(HttpStatusCode.OK, later.StatusCode);
    }

    [Fact]
    public void One_client_cannot_use_up_the_userinfo_budget_of_a_user_for_another_client()
    {
        using var limiter = new Heimdall.Api.Hosting.ClientRateLimiter(Microsoft.Extensions.Options.Options.Create(
            new Heimdall.Api.Hosting.RateLimitOptions { UserInfoSubject = new() { PermitLimit = 1 } }));
        var (tenant, user) = (Guid.CreateVersion7(), Guid.CreateVersion7());

        Assert.True(limiter.TryAcquireSubject(tenant, "noisy-app", user));
        Assert.False(limiter.TryAcquireSubject(tenant, "noisy-app", user));
        Assert.True(limiter.TryAcquireSubject(tenant, "chat-app", user));
    }

    [Theory]
    [InlineData("203.0.113.9", "203.0.113.9")]
    [InlineData("::ffff:203.0.113.9", "203.0.113.9")]
    [InlineData("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64")]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2::/64")]
    public void Ipv6_addresses_share_a_budget_for_each_64_network(string address, string key)
    {
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(address);

        Assert.Equal(key, Heimdall.Api.Hosting.RateLimits.IpKey(context));
    }
}
