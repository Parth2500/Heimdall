using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Application.Logout;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>The session list and "sign out everywhere" at <c>/session/v1/sessions</c>, with PostgreSQL (D98 to D100).</summary>
[Collection(PostgresGroup.Name)]
public sealed class SessionManagementTests
{
    private const string Email = "alice@example.com";
    private const string OtherEmail = "bob@example.com";
    private const string Password = "correct horse battery staple";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string Firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0";
    private const string Safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1";

    private readonly PostgresFixture _postgres;

    public SessionManagementTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    /// <summary>One user on two devices.</summary>
    private sealed record Flow(HeimdallApiFactory Api, TestTenant Tenant, BrowserSession Laptop, BrowserSession Phone, HttpClient Http) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Laptop.Dispose();
            Phone.Dispose();
            Http.Dispose();
            await Api.DisposeAsync();
        }

        public async Task<T> ReadAsync<T>(Func<HeimdallDbContext, Task<T>> read)
        {
            await using var scope = Api.Services.CreateAsyncScope();
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(Tenant.Tenant.Id);
            return await read(scope.ServiceProvider.GetRequiredService<HeimdallDbContext>());
        }
    }

    private async Task<Flow> SetUpAsync()
    {
        var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant, backchannelLogoutUri: "https://app.example.com/backchannel-logout");
        await api.AddUserAsync(tenant, Email, Password);
        await api.AddUserAsync(tenant, OtherEmail, Password);
        var laptop = await SignInAsync(api, tenant, Email, Firefox);
        var phone = await SignInAsync(api, tenant, Email, Safari);
        return new Flow(api, tenant, laptop, phone, api.ClientFor(tenant.Host));
    }

    private static async Task<BrowserSession> SignInAsync(HeimdallApiFactory api, TestTenant tenant, string email, string userAgent)
    {
        var browser = new BrowserSession(api, tenant.Host) { UserAgent = userAgent };
        using var login = await browser.LoginAsync(email, Password);
        Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        return browser;
    }

    private static async Task<string> GetCodeAsync(BrowserSession browser)
    {
        using var response = await browser.SendAsync(HttpMethod.Get, QueryHelpers.AddQueryString("oauth/v1/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = "web-app",
            ["redirect_uri"] = Callback,
            ["scope"] = "openid offline_access",
            ["code_challenge"] = Challenge,
            ["code_challenge_method"] = "S256",
        }));
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        var location = response.Headers.Location!.OriginalString;
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
    }

    private static Task<HttpResponseMessage> RedeemAsync(Flow flow, string code) =>
        flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "authorization_code"),
            new("code", code),
            new("code_verifier", Verifier),
            new("redirect_uri", Callback),
            new("client_id", "web-app"),
        ]));

    /// <summary>Signs in to the app from this device. Returns the refresh token.</summary>
    private static async Task<string> SignInToAppAsync(Flow flow, BrowserSession browser)
    {
        using var response = await RedeemAsync(flow, await GetCodeAsync(browser));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("refresh_token").GetString()!;
    }

    private static async Task<HttpStatusCode> RefreshAsync(Flow flow, string refreshToken)
    {
        using var response = await flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "refresh_token"),
            new("refresh_token", refreshToken),
            new("client_id", "web-app"),
        ]));
        return response.StatusCode;
    }

    private static async Task<JsonElement> AccountAsync(BrowserSession browser)
    {
        using var response = await browser.SendAsync(HttpMethod.Get, "session/v1/sessions");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("accounts").EnumerateArray().Single().Clone();
    }

    private static async Task<string> SidAsync(BrowserSession browser) => (await AccountAsync(browser)).GetProperty("sid").GetString()!;

    private static async Task<HttpStatusCode> PostAsync(BrowserSession browser, string path, object body, bool withXsrf = true)
    {
        using var response = await browser.SendAsync(HttpMethod.Post, "session/v1/sessions/" + path, JsonContent.Create(body), withXsrf);
        return response.StatusCode;
    }

    private static async Task<bool> IsSignedInAsync(BrowserSession browser)
    {
        using var me = await browser.MeAsync();
        return me.StatusCode == HttpStatusCode.OK;
    }

    [DockerFact]
    public async Task The_list_shows_both_devices_and_no_secret()
    {
        await using var flow = await SetUpAsync();

        var account = await AccountAsync(flow.Laptop);

        Assert.Equal(Email, account.GetProperty("email").GetString());
        Assert.Equal(0, account.GetProperty("apps_from_earlier_sign_ins").GetInt32());
        var sessions = account.GetProperty("sessions").EnumerateArray().ToList();
        Assert.Equal(
            [("Firefox on Linux", true, "password"), ("Safari on iPhone", false, "password")],
            sessions.Select(s => (s.GetProperty("device").GetString()!, s.GetProperty("current").GetBoolean(), s.GetProperty("method").GetString()!)).Order());
        Assert.Equal(account.GetProperty("sid").GetString(), sessions.Single(s => s.GetProperty("current").GetBoolean()).GetProperty("sid").GetString());

        // D12, D29: the public sid only. The cookie value of either device is never in the answer.
        var text = account.GetRawText();
        Assert.DoesNotContain(flow.Laptop.SessionId!, text, StringComparison.Ordinal);
        Assert.DoesNotContain(flow.Phone.SessionId!, text, StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task Ending_one_session_ends_that_device_its_tokens_and_its_unused_code()
    {
        await using var flow = await SetUpAsync();
        var laptopToken = await SignInToAppAsync(flow, flow.Laptop);
        var phoneToken = await SignInToAppAsync(flow, flow.Phone);
        var phoneCode = await GetCodeAsync(flow.Phone);
        var laptopCode = await GetCodeAsync(flow.Laptop);

        Assert.Equal(HttpStatusCode.NoContent, await PostAsync(flow.Laptop, "end", new { sid = await SidAsync(flow.Laptop), end_sid = await SidAsync(flow.Phone) }));

        Assert.False(await IsSignedInAsync(flow.Phone));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(flow, phoneToken));
        using (var redeemed = await RedeemAsync(flow, phoneCode))
        {
            Assert.Equal(HttpStatusCode.BadRequest, redeemed.StatusCode);
        }

        Assert.True(await IsSignedInAsync(flow.Laptop));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(flow, laptopToken));
        using (var redeemed = await RedeemAsync(flow, laptopCode))
        {
            Assert.Equal(HttpStatusCode.OK, redeemed.StatusCode);
        }

        Assert.Equal(1, await flow.ReadAsync(db => db.BackchannelLogouts.CountAsync()));
    }

    [DockerFact]
    public async Task Ending_all_others_keeps_this_device_only()
    {
        await using var flow = await SetUpAsync();
        var laptopToken = await SignInToAppAsync(flow, flow.Laptop);
        var phoneToken = await SignInToAppAsync(flow, flow.Phone);
        var phoneCode = await GetCodeAsync(flow.Phone);
        using var bob = await SignInAsync(flow.Api, flow.Tenant, OtherEmail, Firefox);
        var bobToken = await SignInToAppAsync(flow, bob);

        Assert.Equal(HttpStatusCode.NoContent, await PostAsync(flow.Laptop, "end-all", new { sid = await SidAsync(flow.Laptop), keep_current = true }));

        Assert.False(await IsSignedInAsync(flow.Phone));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(flow, phoneToken));
        using (var redeemed = await RedeemAsync(flow, phoneCode))
        {
            Assert.Equal(HttpStatusCode.BadRequest, redeemed.StatusCode);
        }

        Assert.True(await IsSignedInAsync(flow.Laptop));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(flow, laptopToken));
        Assert.True(await IsSignedInAsync(bob));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(flow, bobToken));
        Assert.Single((await AccountAsync(flow.Laptop)).GetProperty("sessions").EnumerateArray());
    }

    [DockerFact]
    public async Task Signing_out_everywhere_also_ends_the_apps_of_a_session_that_is_over()
    {
        await using var flow = await SetUpAsync();
        var phoneToken = await SignInToAppAsync(flow, flow.Phone);

        // The phone session passes its idle limit. Its refresh token lives for days.
        flow.Api.Time.Advance(TimeSpan.FromMinutes(31));
        using var laptop = await SignInAsync(flow.Api, flow.Tenant, Email, Firefox);
        var account = await AccountAsync(laptop);
        Assert.Single(account.GetProperty("sessions").EnumerateArray());
        Assert.Equal(1, account.GetProperty("apps_from_earlier_sign_ins").GetInt32());

        // As after the purge: no session row is left for that sign-in.
        var sid = account.GetProperty("sid").GetString()!;
        await flow.ReadAsync(db => db.Sessions.Where(s => s.Sid != sid).ExecuteDeleteAsync());

        Assert.Equal(HttpStatusCode.NoContent, await PostAsync(laptop, "end-all", new { sid, keep_current = false }));

        Assert.False(await IsSignedInAsync(laptop));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(flow, phoneToken));
        var family = await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().SingleAsync());
        Assert.Equal(FamilyRevocationReason.UserLogout, family.RevocationReason);
        Assert.Equal(family.Sid, (await flow.ReadAsync(db => db.BackchannelLogouts.AsNoTracking().SingleAsync())).Sid);
    }

    [DockerTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_sign_in_with_no_sid_also_ends(bool keepCurrent)
    {
        // A family from before the sid existed (D29).
        await using var flow = await SetUpAsync();
        var token = await SignInToAppAsync(flow, flow.Phone);
        await flow.ReadAsync(db => db.Database.ExecuteSqlAsync($"UPDATE token_families SET sid = NULL WHERE tenant_id = {flow.Tenant.Tenant.Id}"));

        Assert.Equal(HttpStatusCode.NoContent, await PostAsync(flow.Laptop, "end-all", new { sid = await SidAsync(flow.Laptop), keep_current = keepCurrent }));

        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(flow, token));
    }

    [DockerFact]
    public async Task Concurrent_calls_end_everything_once()
    {
        await using var flow = await SetUpAsync();
        await SignInToAppAsync(flow, flow.Laptop);
        await SignInToAppAsync(flow, flow.Phone);
        var userId = await flow.ReadAsync(db => db.Users.Where(u => u.Email == Email).Select(u => u.Id).SingleAsync());

        // The store itself, so that no call stops at the session check. Each scope has its own connection.
        var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(async _ =>
        {
            await using var scope = flow.Api.Services.CreateAsyncScope();
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(flow.Tenant.Tenant.Id);
            return await scope.ServiceProvider.GetRequiredService<ILogoutStore>()
                .EndSessionsOfUserAsync(flow.Tenant.Tenant.Id, userId, null, flow.Api.Time.GetUtcNow(), CancellationToken.None);
        }));

        Assert.Equal((2, 2, 2), (results.Sum(r => r.Sessions.Count), results.Sum(r => r.Families.Count), results.Sum(r => r.QueuedSids.Count)));
        Assert.Equal(2, await flow.ReadAsync(db => db.BackchannelLogouts.CountAsync()));
    }

    [DockerFact]
    public async Task Refused_calls_change_nothing()
    {
        await using var flow = await SetUpAsync();
        using var bob = await SignInAsync(flow.Api, flow.Tenant, OtherEmail, Firefox);
        var (laptop, phone, other) = (await SidAsync(flow.Laptop), await SidAsync(flow.Phone), await SidAsync(bob));

        Assert.Equal(HttpStatusCode.Forbidden, await PostAsync(flow.Laptop, "end", new { sid = laptop, end_sid = phone }, withXsrf: false));
        Assert.Equal(HttpStatusCode.Forbidden, await PostAsync(flow.Laptop, "end-all", new { sid = laptop, keep_current = false }, withXsrf: false));

        // The sid of another user, or of another device of the same user, proves nothing (D100).
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(flow.Laptop, "end", new { sid = laptop, end_sid = other }));
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(flow.Laptop, "end", new { sid = other, end_sid = other }));
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(flow.Laptop, "end-all", new { sid = phone, keep_current = false }));

        // Heimdall does not guess about this device.
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(flow.Laptop, "end-all", new { sid = laptop }));
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(flow.Laptop, "end", new { }));

        using var anonymous = new BrowserSession(flow.Api, flow.Tenant.Host);
        await anonymous.GetCsrfAsync();
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(anonymous, "end-all", new { sid = laptop, keep_current = false }));
        using var list = await anonymous.SendAsync(HttpMethod.Get, "session/v1/sessions");
        Assert.Equal("""{"accounts":[]}""", await list.Content.ReadAsStringAsync());

        Assert.Equal(0, await flow.ReadAsync(db => db.Sessions.CountAsync(s => s.RevokedAt != null)));
    }
}
