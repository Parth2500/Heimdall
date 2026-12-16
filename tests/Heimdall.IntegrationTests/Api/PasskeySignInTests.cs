using System.Buffers.Text;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Application.Email;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Sessions;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>Signing in with a passkey through the session API (D79, D83, D87, D89, D90).</summary>
[Collection(PostgresGroup.Name)]
public sealed class PasskeySignInTests
{
    private const string Password = "correct horse battery staple";
    private const string Email = "alice@example.com";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public PasskeySignInTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private sealed record Setup(HeimdallApiFactory Api, TestTenant Tenant, TestAuthenticator Key, Guid UserId) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Key.Dispose();
            await Api.DisposeAsync();
        }

        public BrowserSession NewBrowser() => new(Api, Tenant.Host);
    }

    /// <summary>A user with one passkey, added through the API.</summary>
    private async Task<Setup> SetUpAsync()
    {
        var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        var user = await api.AddUserAsync(tenant, Email, Password);
        var key = new TestAuthenticator();

        using var browser = new BrowserSession(api, tenant.Host);
        using (var login = await browser.LoginAsync(Email, Password))
        {
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        var sid = await SidAsync(browser);
        var (challengeId, options) = await OptionsAsync(browser, "session/v1/passkeys/options", new { sid });
        using var added = await browser.SendAsync(HttpMethod.Post, "session/v1/passkeys", JsonContent.Create(new
        {
            sid,
            challenge_id = challengeId,
            name = "Laptop",
            credential = key.Create(options, browser.Origin),
        }));
        Assert.Equal(HttpStatusCode.NoContent, added.StatusCode);
        return new Setup(api, tenant, key, user.Id);
    }

    private static async Task<string> SidAsync(BrowserSession browser)
    {
        using var accounts = await browser.AccountsAsync();
        var body = await accounts.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("accounts")[0].GetProperty("sid").GetString()!;
    }

    private static async Task<(string ChallengeId, JsonElement Options)> OptionsAsync(BrowserSession browser, string path, object body)
    {
        await browser.GetCsrfAsync();
        using var response = await browser.SendAsync(HttpMethod.Post, path, JsonContent.Create(body));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        return (json.GetProperty("challenge_id").GetString()!, json.GetProperty("options"));
    }

    private static async Task<HttpStatusCode> SignInAsync(
        BrowserSession browser, TestAuthenticator key, uint counter = 0, string? origin = null, byte[]? userHandle = null, string? sid = null)
    {
        var (challengeId, options) = await OptionsAsync(browser, "session/v1/passkey-login/options", new { });
        Assert.Empty(options.GetProperty("allowCredentials").EnumerateArray());
        Assert.Equal("required", options.GetProperty("userVerification").GetString());
        using var response = await browser.SendAsync(HttpMethod.Post, "session/v1/passkey-login", JsonContent.Create(new
        {
            challenge_id = challengeId,
            credential = key.Get(options, origin ?? browser.Origin, counter, userHandle),
            sid,
        }));
        return response.StatusCode;
    }

    private static async Task<T> ReadAsync<T>(Setup setup, Func<HeimdallDbContext, Task<T>> read)
    {
        await using var scope = setup.Api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(setup.Tenant.Tenant.Id);
        return await read(scope.ServiceProvider.GetRequiredService<HeimdallDbContext>());
    }

    /// <summary>The amr of the ID token that this browser's session gets.</summary>
    private static async Task<string[]> AmrAsync(Setup setup, BrowserSession browser)
    {
        using var authorize = await browser.SendAsync(HttpMethod.Get, QueryHelpers.AddQueryString("oauth/v1/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = "web-app",
            ["redirect_uri"] = Callback,
            ["scope"] = "openid",
            ["code_challenge"] = Challenge,
            ["code_challenge_method"] = "S256",
        }));
        var location = authorize.Headers.Location!.OriginalString;
        var code = QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
        using var http = setup.Api.ClientFor(setup.Tenant.Host);
        using var token = await http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "authorization_code"),
            new("code", code),
            new("code_verifier", Verifier),
            new("redirect_uri", Callback),
            new("client_id", "web-app"),
        ]));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var idToken = JsonDocument.Parse(await token.Content.ReadAsStringAsync()).RootElement.GetProperty("id_token").GetString()!;
        var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(idToken.Split('.')[1])).RootElement;
        return [.. payload.GetProperty("amr").EnumerateArray().Select(a => a.GetString()!)];
    }

    [DockerFact]
    public async Task A_passkey_signs_in_and_the_id_token_says_how()
    {
        await using var setup = await SetUpAsync();
        using var withPasskey = setup.NewBrowser();
        using var withPassword = setup.NewBrowser();

        Assert.Equal(HttpStatusCode.NoContent, await SignInAsync(withPasskey, setup.Key));
        using var login = await withPassword.LoginAsync(Email, Password);

        Assert.Equal(["pop", "mfa"], await AmrAsync(setup, withPasskey));
        Assert.Equal(["pwd"], await AmrAsync(setup, withPassword));
        var methods = await ReadAsync(setup, db => db.Sessions.Select(s => s.Method).ToListAsync());
        Assert.Single(methods, SignInMethod.Passkey);
    }

    [DockerFact]
    public async Task A_second_sign_in_keeps_the_sid_and_takes_the_new_method()
    {
        await using var setup = await SetUpAsync();
        using var browser = setup.NewBrowser();
        using var login = await browser.LoginAsync(Email, Password);
        var sid = await SidAsync(browser);

        Assert.Equal(HttpStatusCode.NoContent, await SignInAsync(browser, setup.Key, sid: sid));

        Assert.Equal(sid, await SidAsync(browser));
        Assert.Equal(["pop", "mfa"], await AmrAsync(setup, browser));
    }

    [DockerFact]
    public async Task A_bad_answer_signs_nobody_in()
    {
        await using var setup = await SetUpAsync();
        using var browser = setup.NewBrowser();
        using var unknown = new TestAuthenticator();

        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, setup.Key, origin: "https://evil.example"));
        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, setup.Key, userHandle: Guid.NewGuid().ToByteArray()));
        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, unknown, userHandle: setup.UserId.ToByteArray()));
        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, setup.Key, sid: "BBBBBBBBBBBBBBBBBBBBBB"));
        Assert.Null(browser.SessionId);
        Assert.Equal(4, await ReadAsync(setup, db => db.AuditEvents.CountAsync(e => e.TenantId == setup.Tenant.Tenant.Id && e.Type == AuditEventTypes.LoginFailed)));
    }

    [DockerFact]
    public async Task A_counter_that_does_not_rise_refuses_the_sign_in()
    {
        await using var setup = await SetUpAsync();
        using var browser = setup.NewBrowser();

        Assert.Equal(HttpStatusCode.NoContent, await SignInAsync(browser, setup.Key, counter: 5));
        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, setup.Key, counter: 5));
        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, setup.Key, counter: 0));
        Assert.Equal(HttpStatusCode.NoContent, await SignInAsync(browser, setup.Key, counter: 6));
    }

    private static async Task<JsonElement> PasskeysAsync(BrowserSession browser)
    {
        using var response = await browser.SendAsync(HttpMethod.Get, "session/v1/passkeys");
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("accounts");
    }

    [DockerFact]
    public async Task A_removed_passkey_leaves_the_list_and_cannot_sign_in()
    {
        await using var setup = await SetUpAsync();
        using var browser = setup.NewBrowser();
        using var other = setup.NewBrowser();
        Assert.Empty((await PasskeysAsync(other)).EnumerateArray());
        using var login = await browser.LoginAsync(Email, Password);
        var listed = (await PasskeysAsync(browser))[0];
        var sid = listed.GetProperty("sid").GetString()!;
        var id = listed.GetProperty("passkeys")[0].GetProperty("id").GetGuid();

        using var unknown = await browser.SendAsync(HttpMethod.Post, "session/v1/passkeys/remove", JsonContent.Create(new { sid, id = Guid.NewGuid() }));
        using var removed = await browser.SendAsync(HttpMethod.Post, "session/v1/passkeys/remove", JsonContent.Create(new { sid, id }));

        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.Empty((await PasskeysAsync(browser))[0].GetProperty("passkeys").EnumerateArray());
        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(other, setup.Key));
        var emails = await ReadAsync(setup, db => db.EmailOutbox.Select(e => e.Template).ToListAsync());
        Assert.Equal(1, emails.Count(t => (int)t == (int)EmailTemplate.PasskeyRemoved));
    }

    [DockerFact]
    public async Task An_old_sign_in_cannot_remove_a_passkey()
    {
        await using var setup = await SetUpAsync();
        using var browser = setup.NewBrowser();
        using var login = await browser.LoginAsync(Email, Password);
        var listed = (await PasskeysAsync(browser))[0];
        setup.Api.Time.Advance(TimeSpan.FromMinutes(11));

        using var response = await browser.SendAsync(HttpMethod.Post, "session/v1/passkeys/remove", JsonContent.Create(new
        {
            sid = listed.GetProperty("sid").GetString(),
            id = listed.GetProperty("passkeys")[0].GetProperty("id").GetGuid(),
        }));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Single((await PasskeysAsync(browser))[0].GetProperty("passkeys").EnumerateArray());
    }

    [DockerFact]
    public async Task A_disabled_user_cannot_sign_in_with_a_passkey()
    {
        await using var setup = await SetUpAsync();
        await ReadAsync(setup, db => db.Database.ExecuteSqlAsync($"UPDATE users SET status = 'disabled' WHERE id = {setup.UserId}"));
        using var browser = setup.NewBrowser();

        Assert.Equal(HttpStatusCode.Unauthorized, await SignInAsync(browser, setup.Key));
    }
}
