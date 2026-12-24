using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Api.Endpoints;
using Heimdall.Application.Credentials;
using Heimdall.Application.Email;
using Heimdall.Application.Registration;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Tokens;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>The change of a password and of an email address, with PostgreSQL (#191, D105 to D108).</summary>
[Collection(PostgresGroup.Name)]
public sealed class CredentialChangeTests
{
    private const string Email = "alice@example.com";
    private const string OtherEmail = "bob@example.com";
    private const string NewEmail = "alice@new.example";
    private const string Password = "correct horse battery staple";
    private const string NewPassword = "a brand new staple of horses";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public CredentialChangeTests(PostgresFixture postgres)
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

        public async Task<T> InScopeAsync<T>(Func<IServiceProvider, Task<T>> use)
        {
            await using var scope = Api.Services.CreateAsyncScope();
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(Tenant.Tenant.Id);
            return await use(scope.ServiceProvider);
        }

        public Task<T> ReadAsync<T>(Func<HeimdallDbContext, Task<T>> read) =>
            InScopeAsync(services => read(services.GetRequiredService<HeimdallDbContext>()));
    }

    private async Task<Flow> SetUpAsync()
    {
        var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant, backchannelLogoutUri: "https://app.example.com/backchannel-logout");
        await api.AddUserAsync(tenant, Email, Password);
        await api.AddUserAsync(tenant, OtherEmail, Password);
        var laptop = new BrowserSession(api, tenant.Host);
        var phone = new BrowserSession(api, tenant.Host);
        Assert.Equal(HttpStatusCode.NoContent, await LoginAsync(laptop, Email, Password));
        Assert.Equal(HttpStatusCode.NoContent, await LoginAsync(phone, Email, Password));
        api.Time.Advance(TimeSpan.FromMinutes(1));
        return new Flow(api, tenant, laptop, phone, api.ClientFor(tenant.Host));
    }

    private static async Task<HttpStatusCode> LoginAsync(BrowserSession browser, string email, string password)
    {
        using var login = await browser.LoginAsync(email, password);
        return login.StatusCode;
    }

    private static async Task<JsonElement> AccountsAsync(BrowserSession browser)
    {
        using var response = await browser.AccountsAsync();
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
    }

    private static async Task<string> SidAsync(BrowserSession browser) =>
        (await AccountsAsync(browser)).GetProperty("accounts").EnumerateArray().Single().GetProperty("sid").GetString()!;

    private static async Task<bool> IsSignedInAsync(BrowserSession browser)
    {
        using var me = await browser.MeAsync();
        return me.StatusCode == HttpStatusCode.OK;
    }

    private static async Task<(HttpStatusCode Status, string? Error)> PostAsync(BrowserSession browser, string path, object body, bool withXsrf = true)
    {
        using var response = await browser.SendAsync(HttpMethod.Post, "session/v1/" + path, JsonContent.Create(body), withXsrf);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var text = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, text.Length == 0 ? null : JsonDocument.Parse(text).RootElement.GetProperty("error").GetString());
    }

    private static async Task<(HttpStatusCode Status, string? Error)> ChangePasswordAsync(
        BrowserSession browser, string current = Password, string next = NewPassword, string? sid = null) =>
        await PostAsync(browser, "password", new { sid = sid ?? await SidAsync(browser), current_password = current, new_password = next });

    private static async Task<(HttpStatusCode Status, string? Error)> StartEmailAsync(BrowserSession browser, string email = NewEmail, string password = Password) =>
        await PostAsync(browser, "email", new { sid = await SidAsync(browser), password, new_email = email });

    private static async Task<(HttpStatusCode Status, string? Error)> ConfirmAsync(BrowserSession browser, string code) =>
        await PostAsync(browser, "email/confirm", new { sid = await SidAsync(browser), code });

    private static async Task<string> CodeAsync(BrowserSession browser)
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
        var location = response.Headers.Location!.OriginalString;
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
    }

    private static Task<HttpResponseMessage> TokenAsync(Flow flow, params KeyValuePair<string, string>[] form) =>
        flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent([.. form, new("client_id", "web-app")]));

    private static Task<HttpResponseMessage> RedeemAsync(Flow flow, string code) =>
        TokenAsync(flow, new("grant_type", "authorization_code"), new("code", code), new("code_verifier", Verifier), new("redirect_uri", Callback));

    private static async Task<string> RefreshTokenAsync(Flow flow, BrowserSession browser)
    {
        using var response = await RedeemAsync(flow, await CodeAsync(browser));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.GetProperty("refresh_token").GetString()!;
    }

    private static async Task<HttpStatusCode> RefreshAsync(Flow flow, string token)
    {
        using var response = await TokenAsync(flow, new("grant_type", "refresh_token"), new("refresh_token", token));
        return response.StatusCode;
    }

    private static async Task<List<(EmailTemplate Template, string To, string? Code)>> MailsAsync(Flow flow)
    {
        await using var db = flow.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
        var rows = await db.EmailOutbox.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.TenantId == flow.Tenant.Tenant.Id).OrderBy(r => r.CreatedAt).ThenBy(r => r.Id).ToListAsync();
        var protector = flow.Api.Services.GetRequiredService<IEmailProtector>();
        return [.. rows.Select(r => ((EmailTemplate)r.Template, r.Recipient, JsonSerializer.Deserialize<EmailValues>(protector.Unprotect(r.ProtectedValues)!)!.Code))];
    }

    private static Task<User> AliceAsync(Flow flow, Guid id) => flow.ReadAsync(db => db.Users.AsNoTracking().SingleAsync(u => u.Id == id));

    private static Task<Guid> IdOfAsync(Flow flow, string email) =>
        flow.ReadAsync(db => db.Users.Where(u => u.EmailNormalized == email).Select(u => u.Id).SingleAsync());

    [DockerFact]
    public async Task A_password_change_ends_every_other_access_and_keeps_this_browser_and_the_passkeys()
    {
        await using var flow = await SetUpAsync();
        var alice = await IdOfAsync(flow, Email);
        await flow.ReadAsync(async db =>
        {
            db.Passkeys.Add(Passkey.Register(Guid.CreateVersion7(), flow.Tenant.Tenant.Id, alice, [1, 2, 3], [4], 0, Guid.Empty, "Laptop", false, false, flow.Api.Time.GetUtcNow()));
            return await db.SaveChangesAsync();
        });
        var laptopToken = await RefreshTokenAsync(flow, flow.Laptop);
        var phoneToken = await RefreshTokenAsync(flow, flow.Phone);
        var unredeemed = await CodeAsync(flow.Phone);
        var oldCookie = flow.Laptop.SessionId!;

        Assert.Equal((HttpStatusCode.NoContent, null), await ChangePasswordAsync(flow.Laptop));

        // This browser has a new session. A copy of its old cookie is worthless.
        Assert.True(await IsSignedInAsync(flow.Laptop));
        Assert.NotEqual(oldCookie, flow.Laptop.SessionId);
        Assert.False(await IsSignedInAsync(flow.Phone));
        using (var thief = new BrowserSession(flow.Api, flow.Tenant.Host))
        {
            thief.Cookies[SessionEndpoints.SessionCookie] = oldCookie;
            Assert.False(await IsSignedInAsync(thief));
            Assert.Equal(HttpStatusCode.Unauthorized, await LoginAsync(thief, Email, Password));
            Assert.Equal(HttpStatusCode.NoContent, await LoginAsync(thief, Email, NewPassword));
        }

        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(flow, laptopToken));
        Assert.Equal(HttpStatusCode.BadRequest, await RefreshAsync(flow, phoneToken));
        using (var redeemed = await RedeemAsync(flow, unredeemed))
        {
            Assert.Equal(HttpStatusCode.BadRequest, redeemed.StatusCode);
        }

        // An app of this browser gets new tokens with no new sign-in.
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(flow, await RefreshTokenAsync(flow, flow.Laptop)));

        var reasons = await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().Where(f => f.RevokedAt != null).Select(f => f.RevocationReason).ToListAsync());
        Assert.Equal([FamilyRevocationReason.PasswordChange, FamilyRevocationReason.PasswordChange], reasons);
        Assert.Equal(2, await flow.ReadAsync(db => db.BackchannelLogouts.CountAsync()));
        Assert.Equal(1, await flow.ReadAsync(db => db.Passkeys.CountAsync()));
        Assert.Equal([(EmailTemplate.PasswordChangedByUser, Email, null)], await MailsAsync(flow));
        Assert.Equal(1, await flow.ReadAsync(db => db.AuditEvents.CountAsync(e => e.Type == AuditEventTypes.PasswordChanged && e.SubjectUserId == alice)));
    }

    [DockerFact]
    public async Task Each_refused_password_change_has_its_answer_and_changes_nothing()
    {
        await using var flow = await SetUpAsync();
        var sid = await SidAsync(flow.Laptop);

        Assert.Equal((HttpStatusCode.Unauthorized, "invalid_credentials"), await ChangePasswordAsync(flow.Laptop, current: "wrong password 123"));
        Assert.Equal((HttpStatusCode.BadRequest, "invalid_password"), await ChangePasswordAsync(flow.Laptop, next: "short"));
        Assert.Equal((HttpStatusCode.BadRequest, "same_password"), await ChangePasswordAsync(flow.Laptop, next: Password));
        Assert.Equal((HttpStatusCode.BadRequest, "invalid_request"), await ChangePasswordAsync(flow.Laptop, sid: "AAAAAAAAAAAAAAAAAAAAAA"));
        flow.Api.BreachCheck.Result = Heimdall.Application.Users.BreachCheckResult.Breached;
        Assert.Equal((HttpStatusCode.BadRequest, "breached_password"), await ChangePasswordAsync(flow.Laptop));
        flow.Api.BreachCheck.Result = Heimdall.Application.Users.BreachCheckResult.Unavailable;
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "temporarily_unavailable"), await ChangePasswordAsync(flow.Laptop));

        var body = new { sid, current_password = Password, new_password = NewPassword };
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(flow.Laptop, "password", body, withXsrf: false)).Status);
        flow.Laptop.Origin = "https://evil.example";
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(flow.Laptop, "password", body)).Status);

        Assert.True(await IsSignedInAsync(flow.Phone));
        Assert.Empty(await MailsAsync(flow));
    }

    [DockerFact]
    public async Task A_change_with_a_hash_that_is_no_longer_current_changes_nothing()
    {
        await using var flow = await SetUpAsync();
        var alice = await IdOfAsync(flow, Email);
        var before = await AliceAsync(flow, alice);

        var change = await flow.InScopeAsync(services => services.GetRequiredService<IPasswordResetStore>()
            .ChangeAsync(flow.Tenant.Tenant.Id, alice, "a hash from before a reset", "new hash", flow.Api.Time.GetUtcNow(), CancellationToken.None));

        Assert.False(change.Changed);
        Assert.Equal(before.PasswordHash, (await AliceAsync(flow, alice)).PasswordHash);
        Assert.True(await IsSignedInAsync(flow.Phone));
    }

    [DockerFact]
    public async Task An_email_change_proves_the_new_address_and_keeps_the_user_and_the_sessions()
    {
        await using var flow = await SetUpAsync();
        var alice = await IdOfAsync(flow, Email);
        var token = await RefreshTokenAsync(flow, flow.Phone);

        Assert.Equal((HttpStatusCode.NoContent, null), await StartEmailAsync(flow.Laptop));
        var code = Assert.Single(await MailsAsync(flow));
        Assert.Equal((EmailTemplate.EmailChangeCode, NewEmail), (code.Template, code.To));
        flow.Api.Time.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal((HttpStatusCode.NoContent, null), await ConfirmAsync(flow.Laptop, code.Code!));

        var user = await AliceAsync(flow, alice);
        Assert.Equal((NewEmail, NewEmail), (user.Email, user.EmailNormalized));
        Assert.NotNull(user.EmailVerifiedAt);
        Assert.Equal((EmailTemplate.EmailChanged, Email, null), (await MailsAsync(flow))[1]);
        Assert.False(flow.Laptop.Cookies.ContainsKey(SessionEndpoints.ChallengeCookie));
        Assert.True(await IsSignedInAsync(flow.Laptop));
        Assert.True(await IsSignedInAsync(flow.Phone));
        Assert.Equal(HttpStatusCode.OK, await RefreshAsync(flow, token));

        using var fresh = new BrowserSession(flow.Api, flow.Tenant.Host);
        Assert.Equal(HttpStatusCode.Unauthorized, await LoginAsync(fresh, Email, Password));
        Assert.Equal(HttpStatusCode.NoContent, await LoginAsync(fresh, NewEmail, Password));
    }

    [DockerFact]
    public async Task A_taken_address_gets_the_same_answer_and_no_code()
    {
        await using var flow = await SetUpAsync();

        Assert.Equal((HttpStatusCode.NoContent, null), await StartEmailAsync(flow.Laptop, OtherEmail));

        Assert.True(flow.Laptop.Cookies.ContainsKey(SessionEndpoints.ChallengeCookie));
        Assert.Equal([(EmailTemplate.EmailChangeAddressInUse, OtherEmail, null)], await MailsAsync(flow));
        Assert.Equal((HttpStatusCode.BadRequest, "same_email"), await StartEmailAsync(flow.Laptop, Email));
        Assert.Equal((HttpStatusCode.Unauthorized, "invalid_credentials"), await StartEmailAsync(flow.Laptop, password: "wrong password 123"));
    }

    [DockerFact]
    public async Task An_address_that_got_an_account_in_the_meantime_is_refused_and_no_notice_goes_out()
    {
        await using var flow = await SetUpAsync();
        await StartEmailAsync(flow.Laptop);
        var code = Assert.Single(await MailsAsync(flow)).Code!;
        await flow.Api.AddUserAsync(flow.Tenant, NewEmail, Password);

        Assert.Equal((HttpStatusCode.BadRequest, "invalid_request"), await ConfirmAsync(flow.Laptop, code));

        Assert.Single(await MailsAsync(flow));
        Assert.Equal(HttpStatusCode.NoContent, await LoginAsync(flow.Phone, Email, Password));
    }

    [DockerFact]
    public async Task The_code_works_only_in_the_session_that_asked_and_not_in_the_sign_up_steps()
    {
        await using var flow = await SetUpAsync();
        await StartEmailAsync(flow.Laptop);
        var code = Assert.Single(await MailsAsync(flow)).Code!;

        // The same user on another device, with a copy of the challenge cookie.
        flow.Phone.Cookies[SessionEndpoints.ChallengeCookie] = flow.Laptop.Cookies[SessionEndpoints.ChallengeCookie];
        Assert.Equal(HttpStatusCode.BadRequest, (await ConfirmAsync(flow.Phone, code)).Status);

        // The sign-up and reset steps read the same cookie.
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(flow.Laptop, "challenge/code", new { code })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostAsync(flow.Laptop, "challenge/password", new { password = NewPassword })).Status);
        Assert.Equal(0, await flow.ReadAsync(db => db.EmailChallenges.Select(c => c.Attempts).SingleAsync()));

        Assert.Equal(HttpStatusCode.NoContent, (await ConfirmAsync(flow.Laptop, code)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await ConfirmAsync(flow.Laptop, code)).Status);
    }

    [DockerFact]
    public async Task Parallel_requests_with_the_right_code_change_the_address_once()
    {
        await using var flow = await SetUpAsync();
        await StartEmailAsync(flow.Laptop);
        var challenge = await flow.ReadAsync(db => db.EmailChallenges.AsNoTracking().SingleAsync());
        var alice = await IdOfAsync(flow, Email);

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => flow.InScopeAsync(services =>
            services.GetRequiredService<IEmailChangeStore>().ApplyAsync(
                flow.Tenant.Tenant.Id, alice, challenge.Id, Email, NewEmail, flow.Api.Time.GetUtcNow(), CancellationToken.None))));

        Assert.Single(results, r => r);
    }

    [DockerFact]
    public async Task Without_an_email_service_only_the_password_can_change()
    {
        await using var flow = await SetUpAsync();
        Assert.True((await AccountsAsync(flow.Laptop)).GetProperty("can_change_email").GetBoolean());
        await using var silent = flow.Api.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.AddSingleton(new EmailAvailability(false))));
        using var browser = new BrowserSession(silent, flow.Tenant.Host);
        Assert.Equal(HttpStatusCode.NoContent, await LoginAsync(browser, Email, Password));
        flow.Api.Time.Advance(TimeSpan.FromMinutes(1));

        Assert.False((await AccountsAsync(browser)).GetProperty("can_change_email").GetBoolean());
        Assert.Equal((HttpStatusCode.Forbidden, "email_unavailable"), await StartEmailAsync(browser));
        Assert.Equal((HttpStatusCode.NoContent, null), await ChangePasswordAsync(browser));
        Assert.True(await IsSignedInAsync(browser));
        Assert.Empty(await MailsAsync(flow));
    }
}
