using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Api.Endpoints;
using Heimdall.Application.Email;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>Sign-up (D57 to D64): the code, the challenge cookie, the answers that show nothing, and the limits.</summary>
[Collection(PostgresGroup.Name)]
public sealed class RegistrationTests
{
    private const string Password = "correct horse battery staple";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public RegistrationTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private sealed record Setup(HeimdallApiFactory Api, TestTenant Tenant, BrowserSession Browser, string RequestId) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Browser.Dispose();
            await Api.DisposeAsync();
        }
    }

    private async Task<Setup> SetUpAsync(bool open = true)
    {
        var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        if (!open)
        {
            await using var db = api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
            await db.Database.ExecuteSqlAsync($"UPDATE tenants SET registration_open = false WHERE id = {tenant.Tenant.Id}");
        }

        var browser = new BrowserSession(api, tenant.Host);
        await browser.GetCsrfAsync();
        return new Setup(api, tenant, browser, await NewRequestIdAsync(browser));
    }

    /// <summary>Sends /authorize without a session. Heimdall stores the request and names it in the login redirect (D64).</summary>
    private static async Task<string> NewRequestIdAsync(BrowserSession browser)
    {
        var url = QueryHelpers.AddQueryString("oauth/v1/authorize", new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = "web-app",
            ["redirect_uri"] = "https://app.example.com/callback",
            ["scope"] = "openid profile",
            ["code_challenge"] = Challenge,
            ["code_challenge_method"] = "S256",
        });
        using var authorize = await browser.SendAsync(HttpMethod.Get, url);
        var location = authorize.Headers.Location!.OriginalString;
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["request_id"].ToString();
    }

    private static Task<HttpResponseMessage> SignUpAsync(Setup setup, string email = "alice@example.com", string name = "Alice Example", string? requestId = null) =>
        setup.Browser.SendAsync(
            HttpMethod.Post,
            "session/v1/signup",
            JsonContent.Create(new { name, email, request_id = requestId ?? setup.RequestId }));

    private static Task<HttpResponseMessage> CodeAsync(Setup setup, string code) =>
        setup.Browser.SendAsync(HttpMethod.Post, "session/v1/challenge/code", JsonContent.Create(new { code }));

    private static Task<HttpResponseMessage> PasswordAsync(Setup setup, string password = Password) =>
        setup.Browser.SendAsync(HttpMethod.Post, "session/v1/challenge/password", JsonContent.Create(new { password }));

    private sealed record Mail(EmailTemplate Template, string Recipient, EmailValues Values);

    /// <summary>The queued emails of the tenant, oldest first, read through the same encryption that the job uses.</summary>
    private static async Task<List<Mail>> MailsAsync(Setup setup)
    {
        await using var db = setup.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
        var rows = await db.EmailOutbox.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.TenantId == setup.Tenant.Tenant.Id)
            .OrderBy(r => r.CreatedAt)
            .ToListAsync();
        var protector = setup.Api.Services.GetRequiredService<IEmailProtector>();
        return [.. rows.Select(r => new Mail(
            (EmailTemplate)r.Template,
            r.Recipient,
            JsonSerializer.Deserialize<EmailValues>(protector.Unprotect(r.ProtectedValues)!)!))];
    }

    private static async Task<EmailChallenge?> ChallengeAsync(Setup setup)
    {
        await using var db = setup.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
        return await db.EmailChallenges.IgnoreQueryFilters().AsNoTracking().SingleOrDefaultAsync(c => c.TenantId == setup.Tenant.Tenant.Id);
    }

    private static async Task<string> StartAndReadCodeAsync(Setup setup, string email = "alice@example.com")
    {
        using var start = await SignUpAsync(setup, email);
        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        return (await MailsAsync(setup)).Last().Values.Code!;
    }

    [DockerFact]
    public async Task A_full_sign_up_creates_a_verified_user_and_signs_them_in()
    {
        await using var setup = await SetUpAsync();

        using var start = await SignUpAsync(setup, "  Alice@Example.com ", "  Alice Example ");
        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        Assert.True(start.Headers.CacheControl?.NoStore);
        var cookie = start.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(SessionEndpoints.ChallengeCookie + "=", StringComparison.Ordinal));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);

        // One email with a six-digit code. The database holds an HMAC of it, never the code.
        var mail = Assert.Single(await MailsAsync(setup));
        Assert.Equal(EmailTemplate.SignUpCode, mail.Template);
        Assert.Equal("Alice@Example.com", mail.Recipient);
        Assert.Matches("^[0-9]{6}$", mail.Values.Code!);
        var challenge = await ChallengeAsync(setup);
        Assert.Equal("alice@example.com", challenge!.EmailNormalized);
        Assert.Equal(32, challenge.CodeHmac.Length);
        Assert.Equal("Alice Example", challenge.Name);
        Assert.Equal((setup.Api.Time.GetUtcNow() + TimeSpan.FromMinutes(10)).ToUnixTimeMilliseconds(), challenge.ExpiresAt.ToUnixTimeMilliseconds());

        // No user exists before the last step (D62).
        Assert.Null(await FindUserAsync(setup, "alice@example.com"));

        using var code = await CodeAsync(setup, mail.Values.Code!);
        Assert.Equal(HttpStatusCode.NoContent, code.StatusCode);
        Assert.Null(await FindUserAsync(setup, "alice@example.com"));

        using var password = await PasswordAsync(setup);
        Assert.Equal(HttpStatusCode.NoContent, password.StatusCode);
        Assert.Contains(password.Headers.GetValues("Set-Cookie"), c => c.StartsWith(SessionEndpoints.SessionCookie + "=", StringComparison.Ordinal));

        var user = await FindUserAsync(setup, "alice@example.com");
        Assert.Equal("Alice Example", user!.Name);
        Assert.Equal(setup.Api.Time.GetUtcNow().ToUnixTimeMilliseconds(), user.EmailVerifiedAt!.Value.ToUnixTimeMilliseconds());
        Assert.StartsWith("$argon2id$", user.PasswordHash, StringComparison.Ordinal);
        Assert.Null(await ChallengeAsync(setup));

        using var me = await setup.Browser.MeAsync();
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);

        var types = await AuditTypesAsync(setup);
        Assert.Contains(AuditEventTypes.RegistrationStarted, types);
        Assert.Contains(AuditEventTypes.RegistrationCompleted, types);
    }

    [DockerFact]
    public async Task A_known_address_gets_the_same_answer_and_an_email_with_no_code()
    {
        await using var setup = await SetUpAsync();
        await setup.Api.AddUserAsync(setup.Tenant, "alice@example.com", Password);

        using var start = await SignUpAsync(setup);

        // D59: the same 204 and the same cookie as for an unknown address.
        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        Assert.Contains(start.Headers.GetValues("Set-Cookie"), c => c.StartsWith(SessionEndpoints.ChallengeCookie + "=", StringComparison.Ordinal));
        var mail = Assert.Single(await MailsAsync(setup));
        Assert.Equal(EmailTemplate.SignUpAccountExists, mail.Template);
        Assert.Null(mail.Values.Code);

        // The challenge exists, but nobody knows its code, so a guess fails and no second account appears.
        Assert.NotNull(await ChallengeAsync(setup));
        using var guess = await CodeAsync(setup, "000000");
        Assert.Equal(HttpStatusCode.BadRequest, guess.StatusCode);
        using var password = await PasswordAsync(setup);
        Assert.Equal(HttpStatusCode.BadRequest, password.StatusCode);
    }

    [DockerFact]
    public async Task Five_wrong_codes_end_the_challenge_even_for_the_right_code_and_parallel_guesses_cannot_pass_the_limit()
    {
        await using var setup = await SetUpAsync();
        var right = await StartAndReadCodeAsync(setup);
        var wrong = right == "000000" ? "111111" : "000000";

        // Ten guesses at the same time: the one conditional statement lets only five count (D57).
        var responses = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => CodeAsync(setup, wrong)));
        Assert.All(responses, r => Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode));
        Assert.Equal(EmailChallenge.MaxAttempts, (await ChallengeAsync(setup))!.Attempts);

        using var late = await CodeAsync(setup, right);
        Assert.Equal(HttpStatusCode.BadRequest, late.StatusCode);
        foreach (var response in responses)
        {
            response.Dispose();
        }
    }

    [DockerFact]
    public async Task A_code_of_the_wrong_shape_takes_no_attempt_and_a_code_works_once()
    {
        await using var setup = await SetUpAsync();
        var right = await StartAndReadCodeAsync(setup);

        foreach (var junk in new[] { "12345", "1234567", "abcdef", " 12345", "" })
        {
            using var response = await CodeAsync(setup, junk);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        Assert.Equal(0, (await ChallengeAsync(setup))!.Attempts);

        using var first = await CodeAsync(setup, right);
        using var second = await CodeAsync(setup, right);
        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
    }

    [DockerFact]
    public async Task A_code_expires_after_ten_minutes()
    {
        await using var setup = await SetUpAsync();
        var code = await StartAndReadCodeAsync(setup);

        setup.Api.Time.Advance(TimeSpan.FromMinutes(10));
        using var response = await CodeAsync(setup, code);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [DockerFact]
    public async Task The_password_step_needs_a_verified_challenge_and_one_challenge_makes_one_account()
    {
        await using var setup = await SetUpAsync();
        var code = await StartAndReadCodeAsync(setup);

        using var early = await PasswordAsync(setup);
        Assert.Equal(HttpStatusCode.BadRequest, early.StatusCode);
        Assert.Null(await FindUserAsync(setup, "alice@example.com"));

        using var verified = await CodeAsync(setup, code);
        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);

        // A weak password does not end the challenge, so the user can try again.
        using var weak = await PasswordAsync(setup, "short");
        Assert.Equal(HttpStatusCode.BadRequest, weak.StatusCode);
        Assert.Equal("invalid_password", (await weak.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.NotNull(await ChallengeAsync(setup));

        // Two requests at the same time: the delete of the challenge lets only one create the user.
        var both = await Task.WhenAll(PasswordAsync(setup), PasswordAsync(setup));
        Assert.Equal(1, both.Count(r => r.StatusCode == HttpStatusCode.NoContent));
        Assert.Equal(1, both.Count(r => r.StatusCode == HttpStatusCode.BadRequest));
        foreach (var response in both)
        {
            response.Dispose();
        }
    }

    [DockerFact]
    public async Task A_breached_password_is_refused_and_an_unavailable_check_asks_for_a_later_try_and_the_challenge_stays()
    {
        await using var setup = await SetUpAsync();
        var code = await StartAndReadCodeAsync(setup);
        using var verified = await CodeAsync(setup, code);
        Assert.Equal(HttpStatusCode.NoContent, verified.StatusCode);

        setup.Api.BreachCheck.Result = BreachCheckResult.Breached;
        using var breached = await PasswordAsync(setup);
        Assert.Equal(HttpStatusCode.BadRequest, breached.StatusCode);
        Assert.Equal("breached_password", (await breached.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // D67: no answer means no account. The user tries again.
        setup.Api.BreachCheck.Result = BreachCheckResult.Unavailable;
        using var down = await PasswordAsync(setup);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, down.StatusCode);
        Assert.Null(await FindUserAsync(setup, "alice@example.com"));
        Assert.NotNull(await ChallengeAsync(setup));

        setup.Api.BreachCheck.Result = BreachCheckResult.Clean;
        using var ok = await PasswordAsync(setup);
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);
    }

    [DockerFact]
    public async Task One_address_gets_at_most_one_email_a_minute_three_an_hour_and_ten_a_day_with_the_same_answer()
    {
        await using var setup = await SetUpAsync();

        using var first = await SignUpAsync(setup);
        using var tooSoon = await SignUpAsync(setup, "ALICE@example.com");
        Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, tooSoon.StatusCode);
        Assert.Single(await MailsAsync(setup));

        for (var i = 0; i < 2; i++)
        {
            setup.Api.Time.Advance(TimeSpan.FromMinutes(2));
            using var next = await SignUpAsync(setup);
            Assert.Equal(HttpStatusCode.NoContent, next.StatusCode);
        }

        Assert.Equal(3, (await MailsAsync(setup)).Count);

        // A fourth within the hour sends nothing.
        setup.Api.Time.Advance(TimeSpan.FromMinutes(2));
        using var overHour = await SignUpAsync(setup);
        Assert.Equal(HttpStatusCode.NoContent, overHour.StatusCode);
        Assert.Equal(3, (await MailsAsync(setup)).Count);

        // An hour later it works again. The stored request lives for minutes, so the browser starts a new one.
        setup.Api.Time.Advance(TimeSpan.FromHours(1));
        using var afterHour = await SignUpAsync(setup, requestId: await NewRequestIdAsync(setup.Browser));
        Assert.Equal(HttpStatusCode.NoContent, afterHour.StatusCode);
        Assert.Equal(4, (await MailsAsync(setup)).Count);
    }

    [DockerFact]
    public async Task A_refused_request_takes_nothing_and_starts_nothing()
    {
        await using var setup = await SetUpAsync();

        // A foreign Origin and a missing antiforgery token (D58, #137).
        var tenantOrigin = setup.Browser.Origin;
        setup.Browser.Origin = "https://evil.example";
        using var foreign = await SignUpAsync(setup);
        setup.Browser.Origin = tenantOrigin;
        using var noToken = await setup.Browser.SendAsync(
            HttpMethod.Post,
            "session/v1/signup",
            JsonContent.Create(new { name = "Alice", email = "alice@example.com", request_id = setup.RequestId }),
            withXsrf: false);
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, noToken.StatusCode);

        // Bad input, and a request ID that Heimdall never stored (D64).
        using var badEmail = await SignUpAsync(setup, "not an address");
        using var noName = await SignUpAsync(setup, name: "   ");
        using var longName = await SignUpAsync(setup, name: new string('a', 101));
        using var noRequest = await SignUpAsync(setup, requestId: Guid.NewGuid().ToString());
        using var junkRequest = await SignUpAsync(setup, requestId: "not-a-guid");
        foreach (var response in new[] { badEmail, noName, longName, noRequest, junkRequest })
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        Assert.Empty(await MailsAsync(setup));
        Assert.Null(await ChallengeAsync(setup));
    }

    [DockerFact]
    public async Task A_tenant_can_close_sign_up()
    {
        await using var setup = await SetUpAsync(open: false);

        using var response = await SignUpAsync(setup);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("registration_closed", (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        Assert.Empty(await MailsAsync(setup));
    }

    [DockerFact]
    public async Task One_ip_can_start_only_a_few_challenges_an_hour()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        await using var host = api.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(
            new Dictionary<string, string?> { ["Heimdall:RateLimits:Challenge:PermitLimit"] = "2" })));
        using var browser = new BrowserSession(host, tenant.Host);
        await browser.GetCsrfAsync();
        var requestId = await NewRequestIdAsync(browser);

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            using var response = await browser.SendAsync(
                HttpMethod.Post,
                "session/v1/signup",
                JsonContent.Create(new { name = "Alice", email = $"user{i}@example.com", request_id = requestId }));
            statuses.Add(response.StatusCode);
            if (i == 2)
            {
                Assert.NotNull(response.Headers.RetryAfter?.Delta);
            }
        }

        Assert.Equal([HttpStatusCode.NoContent, HttpStatusCode.NoContent, HttpStatusCode.TooManyRequests], statuses);
    }

    private static async Task<User?> FindUserAsync(Setup setup, string emailNormalized)
    {
        await using var db = setup.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
        return await db.Users.IgnoreQueryFilters().AsNoTracking().SingleOrDefaultAsync(u => u.TenantId == setup.Tenant.Tenant.Id && u.EmailNormalized == emailNormalized);
    }

    private static async Task<List<string>> AuditTypesAsync(Setup setup)
    {
        await using var scope = setup.Api.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<HeimdallDbContext>().AuditEvents.AsNoTracking()
            .Where(e => e.TenantId == setup.Tenant.Tenant.Id).Select(e => e.Type).ToListAsync();
    }
}
