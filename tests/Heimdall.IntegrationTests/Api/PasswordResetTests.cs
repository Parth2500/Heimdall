using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Api.Endpoints;
using Heimdall.Application.Email;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Tokens;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>Password reset (D57 to D66): the same answers as sign-up, and a reset that ends every session and token family.</summary>
[Collection(PostgresGroup.Name)]
public sealed class PasswordResetTests
{
    private const string Email = "alice@example.com";
    private const string OldPassword = "correct horse battery staple";
    private const string NewPassword = "a brand new staple of horses";
    private const string Callback = "https://app.example.com/callback";
    private const string Backchannel = "https://app.example.com/backchannel-logout";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public PasswordResetTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private sealed record Setup(HeimdallApiFactory Api, TestTenant Tenant, BrowserSession Owner, BrowserSession Thief, HttpClient Http) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Owner.Dispose();
            Thief.Dispose();
            Http.Dispose();
            await Api.DisposeAsync();
        }
    }

    /// <summary>A tenant with a user who is signed in on two browsers. The reset runs on a third browser.</summary>
    private async Task<Setup> SetUpAsync(bool openRegistration = true)
    {
        var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant, backchannelLogoutUri: Backchannel);
        await api.AddUserAsync(tenant, Email, OldPassword);
        if (!openRegistration)
        {
            await using var db = api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
            await db.Database.ExecuteSqlAsync($"UPDATE tenants SET registration_open = false WHERE id = {tenant.Tenant.Id}");
        }

        var owner = new BrowserSession(api, tenant.Host);
        var thief = new BrowserSession(api, tenant.Host);
        foreach (var browser in new[] { owner, thief })
        {
            using var login = await browser.LoginAsync(Email, OldPassword);
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        return new Setup(api, tenant, owner, thief, api.ClientFor(tenant.Host));
    }

    private static async Task<string> CodeOfAsync(BrowserSession browser)
    {
        using var authorize = await browser.SendAsync(HttpMethod.Get, QueryHelpers.AddQueryString("oauth/v1/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = "web-app",
            ["redirect_uri"] = Callback,
            ["scope"] = "openid offline_access",
            ["code_challenge"] = Challenge,
            ["code_challenge_method"] = "S256",
        }));
        var location = authorize.Headers.Location!.OriginalString;
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
    }

    private static Task<HttpResponseMessage> RedeemAsync(Setup setup, string code) =>
        setup.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "authorization_code"),
            new("code", code),
            new("code_verifier", Verifier),
            new("redirect_uri", Callback),
            new("client_id", "web-app"),
        ]));

    private static async Task<string> RefreshTokenOfAsync(Setup setup, BrowserSession browser)
    {
        using var token = await RedeemAsync(setup, await CodeOfAsync(browser));
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        return JsonDocument.Parse(await token.Content.ReadAsStringAsync()).RootElement.GetProperty("refresh_token").GetString()!;
    }

    private static async Task<HttpResponseMessage> RefreshAsync(Setup setup, string refreshToken) =>
        await setup.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "refresh_token"),
            new("refresh_token", refreshToken),
            new("client_id", "web-app"),
        ]));

    /// <summary>A browser with no session that has a stored authorization request. Reset starts from it (D64).</summary>
    private static async Task<(BrowserSession Browser, string RequestId)> NewVisitorAsync(Setup setup)
    {
        var browser = new BrowserSession(setup.Api, setup.Tenant.Host);
        await browser.GetCsrfAsync();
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
        return (browser, QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["request_id"].ToString());
    }

    private static Task<HttpResponseMessage> ResetAsync(BrowserSession browser, string requestId, string email = Email) =>
        browser.SendAsync(HttpMethod.Post, "session/v1/reset", JsonContent.Create(new { email, request_id = requestId }));

    private static Task<HttpResponseMessage> CodeAsync(BrowserSession browser, string code) =>
        browser.SendAsync(HttpMethod.Post, "session/v1/challenge/code", JsonContent.Create(new { code }));

    private static Task<HttpResponseMessage> PasswordAsync(BrowserSession browser, string password = NewPassword) =>
        browser.SendAsync(HttpMethod.Post, "session/v1/challenge/password", JsonContent.Create(new { password }));

    private static async Task AddPasskeyAsync(Setup setup)
    {
        await using var scope = setup.Api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(setup.Tenant.Tenant.Id);
        var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
        var userId = await db.Users.Select(u => u.Id).SingleAsync();
        db.Passkeys.Add(Passkey.Register(
            Guid.CreateVersion7(), setup.Tenant.Tenant.Id, userId, [1, 2, 3], [4], 0, Guid.Empty, "Thief", false, false, setup.Api.Time.GetUtcNow()));
        await db.SaveChangesAsync();
    }

    private sealed record Mail(EmailTemplate Template, string Recipient, EmailValues Values);

    private static async Task<List<Mail>> MailsAsync(Setup setup)
    {
        await using var db = setup.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
        var rows = await db.EmailOutbox.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.TenantId == setup.Tenant.Tenant.Id).OrderBy(r => r.CreatedAt).ToListAsync();
        var protector = setup.Api.Services.GetRequiredService<IEmailProtector>();
        return [.. rows.Select(r => new Mail((EmailTemplate)r.Template, r.Recipient, JsonSerializer.Deserialize<EmailValues>(protector.Unprotect(r.ProtectedValues)!)!))];
    }

    private static async Task<bool> SessionIsValidAsync(BrowserSession browser)
    {
        using var me = await browser.MeAsync();
        return me.StatusCode == HttpStatusCode.OK;
    }

    private static async Task<(BrowserSession Browser, string Code)> StartAsync(Setup setup)
    {
        var (browser, requestId) = await NewVisitorAsync(setup);
        using var start = await ResetAsync(browser, requestId);
        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        return (browser, (await MailsAsync(setup)).Last().Values.Code!);
    }

    [DockerFact]
    public async Task A_reset_changes_the_password_ends_every_session_and_family_and_queues_the_logouts()
    {
        await using var setup = await SetUpAsync();
        var ownerToken = await RefreshTokenOfAsync(setup, setup.Owner);
        var thiefToken = await RefreshTokenOfAsync(setup, setup.Thief);
        Assert.True(await SessionIsValidAsync(setup.Owner));
        await AddPasskeyAsync(setup);
        var (visitor, code) = await StartAsync(setup);
        using var _ = visitor;

        setup.Api.Time.Advance(TimeSpan.FromMinutes(1));
        using var verified = await CodeAsync(visitor, code);
        using var changed = await PasswordAsync(visitor);

        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);
        Assert.Contains(changed.Headers.GetValues("Set-Cookie"), c => c.StartsWith(SessionEndpoints.SessionCookie + "=", StringComparison.Ordinal));

        // D65: every session and token family of the user ends, also the one of the person who reset.
        Assert.False(await SessionIsValidAsync(setup.Owner));
        Assert.False(await SessionIsValidAsync(setup.Thief));
        using (var refreshed = await RefreshAsync(setup, ownerToken))
        {
            Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        }

        using (var refreshed = await RefreshAsync(setup, thiefToken))
        {
            Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        }

        // The new session works. The old password fails, and the new one works.
        Assert.True(await SessionIsValidAsync(visitor));
        using var fresh = new BrowserSession(setup.Api, setup.Tenant.Host);
        using var oldLogin = await fresh.LoginAsync(Email, OldPassword);
        Assert.Equal(HttpStatusCode.Unauthorized, oldLogin.StatusCode);
        using var newLogin = await fresh.LoginAsync(Email, NewPassword);
        Assert.Equal(HttpStatusCode.NoContent, newLogin.StatusCode);

        await using var scope = setup.Api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(setup.Tenant.Tenant.Id);
        var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
        Assert.Equal(0, await db.Passkeys.CountAsync()); // D88
        var families = await db.TokenFamilies.AsNoTracking().ToListAsync();
        Assert.Equal(2, families.Count);
        Assert.All(families, f => Assert.Equal(FamilyRevocationReason.PasswordReset, f.RevocationReason));
        Assert.Equal(2, await db.BackchannelLogouts.AsNoTracking().CountAsync());
        Assert.True(await db.AuditEvents.AnyAsync(e => e.TenantId == setup.Tenant.Tenant.Id && e.Type == AuditEventTypes.PasswordReset));

        // D66: the owner gets a security email with no code.
        var mails = await MailsAsync(setup);
        Assert.Equal([EmailTemplate.ResetCode, EmailTemplate.PasswordChanged], mails.Select(m => m.Template));
        Assert.Null(mails[1].Values.Code);
        Assert.Equal(Email, mails[1].Recipient);
    }

    [DockerFact]
    public async Task A_code_that_no_client_redeemed_stops_working_after_a_reset()
    {
        await using var setup = await SetUpAsync();
        var unredeemed = await CodeOfAsync(setup.Thief);
        var (visitor, code) = await StartAsync(setup);
        using var _ = visitor;
        using var verified = await CodeAsync(visitor, code);
        using var changed = await PasswordAsync(visitor);
        Assert.Equal(HttpStatusCode.NoContent, changed.StatusCode);

        using var token = await RedeemAsync(setup, unredeemed);

        Assert.Equal(HttpStatusCode.BadRequest, token.StatusCode);
        Assert.Contains("invalid_grant", await token.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task An_unknown_address_gets_the_same_answer_and_an_email_with_no_code_and_cannot_finish()
    {
        await using var setup = await SetUpAsync();
        var (visitor, requestId) = await NewVisitorAsync(setup);
        using var _ = visitor;

        using var start = await ResetAsync(visitor, requestId, "nobody@example.com");

        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        Assert.Contains(start.Headers.GetValues("Set-Cookie"), c => c.StartsWith(SessionEndpoints.ChallengeCookie + "=", StringComparison.Ordinal));
        var mail = Assert.Single(await MailsAsync(setup));
        Assert.Equal(EmailTemplate.ResetNoAccount, mail.Template);
        Assert.Null(mail.Values.Code);
        using var guess = await CodeAsync(visitor, "123456");
        using var password = await PasswordAsync(visitor);
        Assert.Equal(HttpStatusCode.BadRequest, guess.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, password.StatusCode);
    }

    [DockerFact]
    public async Task A_disabled_user_gets_the_no_account_email_and_a_closed_sign_up_does_not_stop_a_reset()
    {
        await using var setup = await SetUpAsync(openRegistration: false);
        await using (var db = setup.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create())
        {
            await db.Database.ExecuteSqlAsync($"UPDATE users SET status = 'disabled' WHERE tenant_id = {setup.Tenant.Tenant.Id}");
        }

        var (visitor, requestId) = await NewVisitorAsync(setup);
        using var _ = visitor;
        using var start = await ResetAsync(visitor, requestId);

        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        Assert.Equal(EmailTemplate.ResetNoAccount, Assert.Single(await MailsAsync(setup)).Template);
    }

    [DockerFact]
    public async Task A_user_who_is_disabled_after_the_code_cannot_finish_and_nothing_changes()
    {
        await using var setup = await SetUpAsync();
        var (visitor, code) = await StartAsync(setup);
        using var _ = visitor;
        using var verified = await CodeAsync(visitor, code);
        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);
        await using (var db = setup.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create())
        {
            await db.Database.ExecuteSqlAsync($"UPDATE users SET status = 'disabled' WHERE tenant_id = {setup.Tenant.Tenant.Id}");
        }

        using var password = await PasswordAsync(visitor);

        Assert.Equal(HttpStatusCode.BadRequest, password.StatusCode);
        Assert.Single(await MailsAsync(setup), m => m.Template == EmailTemplate.ResetCode);
    }

    [DockerFact]
    public async Task A_breached_new_password_changes_nothing_and_keeps_the_sessions()
    {
        await using var setup = await SetUpAsync();
        var (visitor, code) = await StartAsync(setup);
        using var _ = visitor;
        using var verified = await CodeAsync(visitor, code);
        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);
        setup.Api.BreachCheck.Result = Heimdall.Application.Users.BreachCheckResult.Breached;

        using var password = await PasswordAsync(visitor);

        Assert.Equal(HttpStatusCode.BadRequest, password.StatusCode);
        Assert.True(await SessionIsValidAsync(setup.Owner));
        Assert.Single(await MailsAsync(setup));
    }

    [DockerFact]
    public async Task One_reset_works_once()
    {
        await using var setup = await SetUpAsync();
        var (visitor, code) = await StartAsync(setup);
        using var _ = visitor;
        using var verified = await CodeAsync(visitor, code);
        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);

        var both = await Task.WhenAll(PasswordAsync(visitor), PasswordAsync(visitor));

        Assert.Equal(1, both.Count(r => r.StatusCode == HttpStatusCode.NoContent));
        Assert.Equal(1, both.Count(r => r.StatusCode == HttpStatusCode.BadRequest));
        Assert.Equal(1, (await MailsAsync(setup)).Count(m => m.Template == EmailTemplate.PasswordChanged));
        foreach (var response in both)
        {
            response.Dispose();
        }
    }
}
