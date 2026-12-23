using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Application.Email;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>Adding a passkey through the session API (D83 to D86).</summary>
[Collection(PostgresGroup.Name)]
public sealed class PasskeyRegistrationTests
{
    private const string Password = "correct horse battery staple";

    private readonly PostgresFixture _postgres;

    public PasskeyRegistrationTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private sealed record Account(BrowserSession Browser, string Sid, Guid UserId);

    private static async Task<Account> SignInAsync(HeimdallApiFactory api, TestTenant tenant, string email)
    {
        var user = await api.AddUserAsync(tenant, email, Password);
        var browser = new BrowserSession(api, tenant.Host);
        using (var login = await browser.LoginAsync(email, Password))
        {
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        using var accounts = await browser.AccountsAsync();
        var body = await accounts.Content.ReadFromJsonAsync<JsonElement>();
        return new Account(browser, body.GetProperty("accounts")[0].GetProperty("sid").GetString()!, user.Id);
    }

    private static async Task<(string ChallengeId, JsonElement Options)> StartAsync(Account account)
    {
        using var response = await account.Browser.SendAsync(
            HttpMethod.Post, "session/v1/passkeys/options", JsonContent.Create(new { sid = account.Sid }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return (body.GetProperty("challenge_id").GetString()!, body.GetProperty("options"));
    }

    private static async Task<(HttpStatusCode Status, string Body)> FinishAsync(Account account, string challengeId, JsonElement credential)
    {
        using var response = await account.Browser.SendAsync(HttpMethod.Post, "session/v1/passkeys", JsonContent.Create(new
        {
            sid = account.Sid,
            challenge_id = challengeId,
            name = "Laptop",
            credential,
        }));
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private static async Task<T> ReadAsync<T>(HeimdallApiFactory api, TestTenant tenant, Func<HeimdallDbContext, Task<T>> read)
    {
        await using var scope = api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Tenant.Id);
        return await read(scope.ServiceProvider.GetRequiredService<HeimdallDbContext>());
    }

    [DockerFact]
    public async Task A_recent_sign_in_adds_a_passkey_and_sends_an_email()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var account = await SignInAsync(api, tenant, "alice@example.com");
        using var authenticator = new TestAuthenticator();

        var (challengeId, options) = await StartAsync(account);
        Assert.Equal(tenant.Host, options.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("userVerification").GetString());
        Assert.Equal("required", options.GetProperty("authenticatorSelection").GetProperty("residentKey").GetString());
        var credential = authenticator.Create(options, account.Browser.Origin);
        var (status, body) = await FinishAsync(account, challengeId, credential);

        Assert.True(status == HttpStatusCode.NoContent, body);
        var passkey = await ReadAsync(api, tenant, db => db.Passkeys.SingleAsync(p => p.UserId == account.UserId));
        Assert.Equal(authenticator.CredentialId, passkey.CredentialId);
        Assert.Equal("Laptop", passkey.Name);
        var emails = await ReadAsync(api, tenant, db => db.EmailOutbox.Select(e => e.Template).ToListAsync());
        Assert.Equal([(int)EmailTemplate.PasskeyAdded], emails.Select(t => (int)t));

        // The challenge is used up (D84).
        Assert.Equal(HttpStatusCode.BadRequest, (await FinishAsync(account, challengeId, credential)).Status);
    }

    [DockerFact]
    public async Task A_bad_answer_adds_nothing()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var account = await SignInAsync(api, tenant, "alice@example.com");
        using var authenticator = new TestAuthenticator();
        using var unverified = new TestAuthenticator { VerifiesUser = false };

        var first = await StartAsync(account);
        var otherOrigin = await FinishAsync(account, first.ChallengeId, authenticator.Create(first.Options, "https://evil.example"));
        var second = await StartAsync(account);
        var noUserCheck = await FinishAsync(account, second.ChallengeId, unverified.Create(second.Options, account.Browser.Origin));
        var third = await StartAsync(account);
        var fourth = await StartAsync(account);
        var wrongChallenge = await FinishAsync(account, fourth.ChallengeId, authenticator.Create(third.Options, account.Browser.Origin));

        Assert.Equal(HttpStatusCode.BadRequest, otherOrigin.Status);
        Assert.Equal(HttpStatusCode.BadRequest, noUserCheck.Status);
        Assert.Equal(HttpStatusCode.BadRequest, wrongChallenge.Status);
        Assert.Equal(0, await ReadAsync(api, tenant, db => db.Passkeys.CountAsync()));
    }

    [DockerFact]
    public async Task The_challenge_of_another_session_is_refused()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var attacker = await SignInAsync(api, tenant, "mallory@example.com");
        var victim = await SignInAsync(api, tenant, "alice@example.com");
        using var authenticator = new TestAuthenticator();

        var (challengeId, options) = await StartAsync(attacker);
        var (status, _) = await FinishAsync(victim, challengeId, authenticator.Create(options, victim.Browser.Origin));

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal(0, await ReadAsync(api, tenant, db => db.Passkeys.CountAsync()));
    }

    [DockerFact]
    public async Task An_old_sign_in_cannot_add_a_passkey()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var account = await SignInAsync(api, tenant, "alice@example.com");
        api.Time.Advance(TimeSpan.FromMinutes(11));

        using var response = await account.Browser.SendAsync(
            HttpMethod.Post, "session/v1/passkeys/options", JsonContent.Create(new { sid = account.Sid }));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("reauthentication_required", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task A_user_has_at_most_ten_passkeys()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var account = await SignInAsync(api, tenant, "alice@example.com");
        await ReadAsync(api, tenant, async db =>
        {
            db.Passkeys.AddRange(Enumerable.Range(0, Passkey.MaxForEachUser).Select(i => Passkey.Register(
                Guid.CreateVersion7(), tenant.Tenant.Id, account.UserId, Guid.NewGuid().ToByteArray(), [1], 0, Guid.Empty,
                $"Key {i}", false, false, api.Time.GetUtcNow())));
            return await db.SaveChangesAsync();
        });

        using var response = await account.Browser.SendAsync(
            HttpMethod.Post, "session/v1/passkeys/options", JsonContent.Create(new { sid = account.Sid }));

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Contains("passkey_limit", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }
}
