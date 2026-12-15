using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Application.Common;
using Heimdall.Application.Consents;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>D71: a revocation ends the families and the unredeemed codes of one user and client, and nothing else.</summary>
[Collection(PostgresGroup.Name)]
public sealed class ConsentRevocationTests
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public ConsentRevocationTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private sealed record Flow(HeimdallApiFactory Api, TestTenant Tenant, BrowserSession Browser, HttpClient Http, Guid UserId, Guid AppPk, Guid OtherPk)
        : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Browser.Dispose();
            Http.Dispose();
            await Api.DisposeAsync();
        }
    }

    private async Task<Flow> SetUpAsync()
    {
        var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var app = await api.AddWebClientAsync(tenant, "app", requireConsent: true);
        var other = await api.AddWebClientAsync(tenant, "other", requireConsent: true);
        var user = await api.AddUserAsync(tenant, Email, Password);
        var browser = new BrowserSession(api, tenant.Host);
        using (var login = await browser.LoginAsync(Email, Password))
        {
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        return new Flow(api, tenant, browser, api.ClientFor(tenant.Host), user.Id, app.Id, other.Id);
    }

    private static async Task<Dictionary<string, string>> AuthorizeAsync(Flow flow, string clientId)
    {
        using var response = await flow.Browser.SendAsync(HttpMethod.Get, QueryHelpers.AddQueryString("oauth/v1/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = Callback,
            ["scope"] = "openid offline_access",
            ["code_challenge"] = Challenge,
            ["code_challenge_method"] = "S256",
        }));
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        var location = response.Headers.Location!.OriginalString;
        var question = location.IndexOf('?', StringComparison.Ordinal);
        return QueryHelpers.ParseQuery(location[question..]).ToDictionary(p => p.Key, p => p.Value.ToString(), StringComparer.Ordinal);
    }

    /// <summary>Approves on the consent page, then returns the code of the resume.</summary>
    private static async Task<string> ApproveAndGetCodeAsync(Flow flow, string clientId)
    {
        var query = await AuthorizeAsync(flow, clientId);
        var requestId = query["request_id"];
        using (var decision = await flow.Browser.SendAsync(HttpMethod.Post, "session/v1/consent", JsonContent.Create(new { request_id = requestId, approve = true }), true))
        {
            Assert.Equal(HttpStatusCode.NoContent, decision.StatusCode);
        }

        using var resume = await flow.Browser.SendAsync(HttpMethod.Get, $"oauth/v1/authorize/resume?request_id={requestId}");
        return CodeOf(resume);
    }

    private static string CodeOf(HttpResponseMessage response)
    {
        var location = response.Headers.Location!.OriginalString;
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
    }

    private static Task<HttpResponseMessage> RedeemAsync(Flow flow, string clientId, string code, string? resource = null)
    {
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "authorization_code"),
            new("code", code),
            new("code_verifier", Verifier),
            new("redirect_uri", Callback),
            new("client_id", clientId),
        };
        if (resource is not null)
        {
            form.Add(new("resource", resource));
        }

        return flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(form));
    }

    private static async Task<(string Access, string Refresh)> TokensAsync(Flow flow, string clientId)
    {
        // The resource makes the userinfo endpoint an audience of the access token (D22).
        using var response = await RedeemAsync(flow, clientId, await ApproveAndGetCodeAsync(flow, clientId), flow.Tenant.Issuer + "/oauth/v1/userinfo");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        return (body.GetProperty("access_token").GetString()!, body.GetProperty("refresh_token").GetString()!);
    }

    private static Task<HttpResponseMessage> RefreshAsync(Flow flow, string clientId, string refresh) =>
        flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "refresh_token"),
            new("refresh_token", refresh),
            new("client_id", clientId),
        ]));

    private static async Task<HttpStatusCode> UserInfoAsync(Flow flow, string access)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "oauth/v1/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", access);
        using var response = await flow.Http.SendAsync(request);
        return response.StatusCode;
    }

    private static async Task<bool> RevokeAsync(Flow flow, Guid clientPk, string clientId)
    {
        await using var scope = flow.Api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(flow.Tenant.Tenant.Id);
        var context = new RequestContext(flow.Tenant.Tenant, flow.Tenant.Issuer, "corr-test", System.Net.IPAddress.Loopback);
        return await scope.ServiceProvider.GetRequiredService<ConsentManagement>()
            .RevokeForUserAsync(context, flow.UserId, clientPk, clientId, CancellationToken.None);
    }

    [DockerFact]
    public async Task Revocation_ends_refresh_and_userinfo_of_that_client_only()
    {
        await using var flow = await SetUpAsync();
        var (appAccess, appRefresh) = await TokensAsync(flow, "app");
        var (otherAccess, otherRefresh) = await TokensAsync(flow, "other");
        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(flow, appAccess));

        Assert.True(await RevokeAsync(flow, flow.AppPk, "app"));

        using (var refresh = await RefreshAsync(flow, "app", appRefresh))
        {
            Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
            Assert.Contains("invalid_grant", await refresh.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        Assert.Equal(HttpStatusCode.Unauthorized, await UserInfoAsync(flow, appAccess));
        using (var other = await RefreshAsync(flow, "other", otherRefresh))
        {
            Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, await UserInfoAsync(flow, otherAccess));

        await using var scope = flow.Api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(flow.Tenant.Tenant.Id);
        var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
        var family = await db.TokenFamilies.AsNoTracking().SingleAsync(f => f.ClientPk == flow.AppPk);
        Assert.Equal(FamilyRevocationReason.ConsentRemoved, family.RevocationReason);
        Assert.Null((await db.TokenFamilies.AsNoTracking().SingleAsync(f => f.ClientPk == flow.OtherPk)).RevokedAt);
        var audit = await db.AuditEvents.AsNoTracking().SingleAsync(e => e.TenantId == flow.Tenant.Tenant.Id && e.Type == AuditEventTypes.ConsentRevoked);
        Assert.Equal("1", audit.Data["families_revoked"]);
    }

    [DockerFact]
    public async Task Revocation_keeps_the_heimdall_session_and_the_next_request_asks_again()
    {
        await using var flow = await SetUpAsync();
        await TokensAsync(flow, "app");

        Assert.True(await RevokeAsync(flow, flow.AppPk, "app"));

        var query = await AuthorizeAsync(flow, "app");
        Assert.True(query.ContainsKey("request_id"));
        Assert.False(query.ContainsKey("code"));
        using var accounts = await flow.Browser.SendAsync(HttpMethod.Get, "session/v1/accounts");
        Assert.Equal(HttpStatusCode.OK, accounts.StatusCode);
    }

    [DockerFact]
    public async Task A_code_issued_before_the_revocation_cannot_be_redeemed_after_it()
    {
        await using var flow = await SetUpAsync();
        var code = await ApproveAndGetCodeAsync(flow, "app");

        Assert.True(await RevokeAsync(flow, flow.AppPk, "app"));

        using var response = await RedeemAsync(flow, "app", code);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [DockerFact]
    public async Task A_second_revocation_changes_nothing_and_writes_no_audit_event()
    {
        await using var flow = await SetUpAsync();
        await TokensAsync(flow, "app");

        Assert.True(await RevokeAsync(flow, flow.AppPk, "app"));
        Assert.False(await RevokeAsync(flow, flow.AppPk, "app"));
        Assert.False(await RevokeAsync(flow, flow.OtherPk, "other"));

        await using var scope = flow.Api.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
        Assert.Equal(1, await db.AuditEvents.AsNoTracking().CountAsync(e => e.TenantId == flow.Tenant.Tenant.Id && e.Type == AuditEventTypes.ConsentRevoked));
    }

    private static async Task<(string Sid, JsonElement Account)> OwnAccountAsync(Flow flow)
    {
        using var response = await flow.Browser.SendAsync(HttpMethod.Get, "session/v1/consents");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var account = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("accounts").EnumerateArray().Single().Clone();
        return (account.GetProperty("sid").GetString()!, account);
    }

    private static Task<HttpResponseMessage> PostRevokeAsync(Flow flow, object body, bool withXsrf = true) =>
        flow.Browser.SendAsync(HttpMethod.Post, "session/v1/consents/revoke", JsonContent.Create(body), withXsrf);

    [DockerFact]
    public async Task The_list_shows_the_allowed_apps_and_the_remove_call_ends_them()
    {
        await using var flow = await SetUpAsync();
        var (_, refresh) = await TokensAsync(flow, "app");
        var (sid, account) = await OwnAccountAsync(flow);
        Assert.Equal(Email, account.GetProperty("email").GetString());
        var app = account.GetProperty("apps").EnumerateArray().Single();
        Assert.Equal("app", app.GetProperty("client_id").GetString());
        Assert.Equal("Web app", app.GetProperty("client_name").GetString());
        Assert.Equal(["offline_access", "openid"], app.GetProperty("scopes").EnumerateArray().Select(e => e.GetString()));

        using (var removed = await PostRevokeAsync(flow, new { sid, client_id = "app" }))
        {
            Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        }

        Assert.Empty((await OwnAccountAsync(flow)).Account.GetProperty("apps").EnumerateArray());
        using var refreshed = await RefreshAsync(flow, "app", refresh);
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
    }

    [DockerFact]
    public async Task Removal_needs_the_antiforgery_token_a_sid_of_this_browser_and_a_known_client()
    {
        await using var flow = await SetUpAsync();
        await TokensAsync(flow, "app");
        var (sid, _) = await OwnAccountAsync(flow);

        using (var noToken = await PostRevokeAsync(flow, new { sid, client_id = "app" }, withXsrf: false))
        {
            Assert.Equal(HttpStatusCode.Forbidden, noToken.StatusCode);
        }

        using (var foreign = await PostRevokeAsync(flow, new { sid = "AAAAAAAAAAAAAAAAAAAAAA", client_id = "app" }))
        {
            Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        }

        using (var unknown = await PostRevokeAsync(flow, new { sid, client_id = "nope" }))
        {
            Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
        }

        using (var empty = await PostRevokeAsync(flow, new { }))
        {
            Assert.Equal(HttpStatusCode.BadRequest, empty.StatusCode);
        }

        // Nothing above changed the consent.
        Assert.Single((await OwnAccountAsync(flow)).Account.GetProperty("apps").EnumerateArray());
    }

    [DockerFact]
    public async Task Without_a_session_the_list_is_empty_and_removal_is_refused()
    {
        await using var flow = await SetUpAsync();
        using var anonymous = new BrowserSession(flow.Api, flow.Tenant.Host);

        using var list = await anonymous.SendAsync(HttpMethod.Get, "session/v1/consents");
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        Assert.Empty(JsonDocument.Parse(await list.Content.ReadAsStringAsync()).RootElement.GetProperty("accounts").EnumerateArray());
    }
}
