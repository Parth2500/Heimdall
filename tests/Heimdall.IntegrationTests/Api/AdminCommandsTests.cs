using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Heimdall.Api.Administration;
using Heimdall.Application.Administration;
using Heimdall.Application.Clients;
using Heimdall.Application.Keys;
using Heimdall.Application.Tenants;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>
/// The admin command line (#186, D92 to D95, D104) against PostgreSQL. The commands use the application role, as in production,
/// so row-level security applies.
/// </summary>
[Collection(PostgresGroup.Name)]
public sealed partial class AdminCommandsTests
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public AdminCommandsTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    [GeneratedRegex(@"client_secret: (\S+)")]
    private static partial Regex SecretLine();

    private sealed record Run(int Code, string Out, string Error)
    {
        public string Secret => SecretLine().Match(Out).Groups[1].Value;
    }

    /// <summary>Runs one command and drops the server's caches, as the end of the cache lifetime does.</summary>
    private static async Task<Run> RunAsync(HeimdallApiFactory api, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await AdminCommands.RunAsync(api.Services, args, () => Password, output, error, CancellationToken.None);
        api.Time.Advance(api.KeyOptions.ServerCacheLifetime);
        api.Services.GetRequiredService<ITenantDirectory>().Invalidate();
        return new Run(code, output.ToString(), error.ToString());
    }

    private static string NewHost() => $"t{Guid.NewGuid():N}.test";

    private static async Task<HttpStatusCode> ServiceTokenAsync(HeimdallApiFactory api, string host, string clientId, string secret)
    {
        using var http = api.ClientFor(host);
        using var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
        {
            Content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]),
        };
        request.Headers.Authorization = HeimdallApiFactory.Basic(clientId, secret);
        using var response = await http.SendAsync(request);
        return response.StatusCode;
    }

    private static async Task<List<AuditEvent>> AuditAsync(HeimdallApiFactory api, string host, string type)
    {
        await using var scope = api.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
        var tenantId = await db.Tenants.Where(t => t.Host == host).Select(t => t.Id).SingleAsync();
        return await db.AuditEvents.AsNoTracking().Where(e => e.TenantId == tenantId && e.Type == type).ToListAsync();
    }

    private static async Task<T> InTenantAsync<T>(HeimdallApiFactory api, Guid tenantId, Func<HeimdallDbContext, Task<T>> read)
    {
        await using var scope = api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenantId);
        return await read(scope.ServiceProvider.GetRequiredService<HeimdallDbContext>());
    }

    [DockerFact]
    public async Task A_new_tenant_and_client_get_a_token_and_leave_audit_events()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var host = NewHost();

        var created = await RunAsync(api, "create-tenant", host.ToUpperInvariant(), "Acme", "--close-registration");
        var registered = await RunAsync(
            api, "register-client", host, "billing", "--name", "Billing", "--type", "confidential",
            "--grant", "client_credentials", "--scope", "invoices.read", "--audience", "https://api.example.com");

        Assert.Equal((0, ""), (created.Code, created.Error));
        Assert.Contains("closed", created.Out, StringComparison.Ordinal);
        Assert.Equal((0, ""), (registered.Code, registered.Error));

        // The key job works on the new tenant with no help from the command.
        await using (var scope = api.Services.CreateAsyncScope())
        {
            var tenant = await api.Services.GetRequiredService<ITenantDirectory>().FindByHostAsync(host, CancellationToken.None);
            Assert.False(tenant!.RegistrationOpen);
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Id);
            var keys = scope.ServiceProvider.GetRequiredService<SigningKeyService>();
            Assert.Equal(KeyMaintenanceAction.Created, await keys.MaintainAsync(tenant.Id, "test", CancellationToken.None));
            api.Time.Advance(api.KeyOptions.PublishWait);
            Assert.Equal(KeyMaintenanceAction.Activated, await keys.MaintainAsync(tenant.Id, "test", CancellationToken.None));
        }

        Assert.Equal(HttpStatusCode.OK, await ServiceTokenAsync(api, host, "billing", registered.Secret));
        var tenantEvent = Assert.Single(await AuditAsync(api, host, AuditEventTypes.TenantCreated));
        Assert.StartsWith("cli-create-tenant-", tenantEvent.CorrelationId, StringComparison.Ordinal);
        var clientEvent = Assert.Single(await AuditAsync(api, host, AuditEventTypes.ClientRegistered));
        Assert.Equal("https://api.example.com", clientEvent.Data["audiences"]);
        Assert.DoesNotContain(clientEvent.Data.Values, v => v.Contains(registered.Secret, StringComparison.Ordinal));
    }

    [DockerFact]
    public async Task A_second_tenant_or_client_with_the_same_name_is_refused_with_no_audit_event()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var host = NewHost();
        string[] register = ["register-client", host, "spa", "--name", "SPA", "--type", "public", "--grant", "authorization_code", "--redirect-uri", Callback];
        Assert.Equal(0, (await RunAsync(api, "create-tenant", host, "Acme")).Code);
        var first = await RunAsync(api, register);
        Assert.Equal(0, first.Code);
        Assert.Equal("", first.Secret); // A public client has none.

        var tenant = await RunAsync(api, "create-tenant", host, "Other");
        var client = await RunAsync(api, register);

        Assert.Equal((1, ""), (tenant.Code, tenant.Out));
        Assert.Equal((1, ""), (client.Code, client.Out));
        Assert.Single(await AuditAsync(api, host, AuditEventTypes.TenantCreated));
        Assert.Single(await AuditAsync(api, host, AuditEventTypes.ClientRegistered));
    }

    [DockerFact]
    public async Task A_command_that_does_not_fit_changes_nothing()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        string[] register = ["register-client", tenant.Host, "app", "--name", "App", "--type", "confidential", "--grant", "authorization_code"];

        Assert.Equal(1, (await RunAsync(api, register)).Code); // No redirect URI.
        Assert.Equal(1, (await RunAsync(api, [.. register, "--redirect-uri", "https://*.example.com/"])).Code);
        Assert.Equal(2, (await RunAsync(api, [.. register, "--redirect-uri", Callback, "--require-dpopp"])).Code);
        Assert.Equal(2, (await RunAsync(api, [.. register, "--redirect-uri", Callback, "--jwks-file", "/no/such/file"])).Code);
        Assert.Equal(1, (await RunAsync(api, ["register-client", NewHost(), .. register[2..], "--redirect-uri", Callback])).Code);
        Assert.Equal(2, (await RunAsync(api, "rotate-secret", tenant.Host, tenant.ClientId, "--overlap", "soon")).Code);
        Assert.Equal(1, (await RunAsync(api, "rotate-secret", tenant.Host, "unknown")).Code);
        Assert.Equal(1, (await RunAsync(api, "disable-user", tenant.Host, "nobody@example.com")).Code);
        Assert.Equal(1, (await RunAsync(api, "enable-user", tenant.Host, "nobody@example.com")).Code);

        Assert.Empty(await AuditAsync(api, tenant.Host, AuditEventTypes.ClientRegistered));
        Assert.Empty(await AuditAsync(api, tenant.Host, AuditEventTypes.ClientSecretRotated));
    }

    [DockerFact]
    public async Task Both_secrets_work_during_the_overlap_and_then_only_the_new_one()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();

        var rotated = await RunAsync(api, "rotate-secret", tenant.Host, tenant.ClientId, "--overlap", "01:00:00");

        Assert.Equal(0, rotated.Code);
        Assert.Equal(HttpStatusCode.OK, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, tenant.ClientSecret));
        Assert.Equal(HttpStatusCode.OK, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, rotated.Secret));

        // A third valid secret is refused, and the two others still work.
        var third = await RunAsync(api, "rotate-secret", tenant.Host, tenant.ClientId);
        Assert.Equal((1, ""), (third.Code, third.Out));
        Assert.Equal(HttpStatusCode.OK, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, tenant.ClientSecret));

        api.Time.Advance(TimeSpan.FromHours(1));
        Assert.Equal(HttpStatusCode.Unauthorized, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, tenant.ClientSecret));
        Assert.Equal(HttpStatusCode.OK, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, rotated.Secret));
        Assert.Single(await AuditAsync(api, tenant.Host, AuditEventTypes.ClientSecretRotated));
    }

    [DockerFact]
    public async Task A_zero_overlap_ends_every_older_secret()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var second = await RunAsync(api, "rotate-secret", tenant.Host, tenant.ClientId);

        var third = await RunAsync(api, "rotate-secret", tenant.Host, tenant.ClientId, "--overlap", "00:00:00");

        Assert.Equal(0, third.Code);
        Assert.Equal(HttpStatusCode.Unauthorized, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, tenant.ClientSecret));
        Assert.Equal(HttpStatusCode.Unauthorized, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, second.Secret));
        Assert.Equal(HttpStatusCode.OK, await ServiceTokenAsync(api, tenant.Host, tenant.ClientId, third.Secret));
    }

    [DockerFact]
    public async Task Rotations_at_the_same_time_never_leave_three_valid_secrets()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();

        var results = await Task.WhenAll(Enumerable.Range(0, 5).Select(async _ =>
        {
            await using var scope = api.Services.CreateAsyncScope();
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Tenant.Id);
            return await scope.ServiceProvider.GetRequiredService<AdministrationService>()
                .RotateSecretAsync(tenant.Tenant.Id, tenant.ClientId, TimeSpan.FromHours(1), "test", CancellationToken.None);
        }));

        Assert.Equal(1, results.Count(r => r.Outcome == RotationOutcome.Rotated));
        Assert.Equal(ClientAuthenticator.MaxValidSecrets, await InTenantAsync(api, tenant.Tenant.Id, db => db.ClientSecrets.CountAsync(s => s.RevokedAt == null)));
    }

    private static async Task<string> CodeAsync(BrowserSession browser)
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

    private static Task<HttpResponseMessage> RedeemAsync(HttpClient http, string code) =>
        http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "authorization_code"),
            new("code", code),
            new("code_verifier", Verifier),
            new("redirect_uri", Callback),
            new("client_id", "web-app"),
        ]));

    [DockerFact]
    public async Task A_disabled_user_loses_every_access_and_an_enabled_user_signs_in_again()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant, backchannelLogoutUri: "https://app.example.com/logout");
        await api.AddUserAsync(tenant, Email, Password);
        await api.AddUserAsync(tenant, "bob@example.com", Password);
        using var http = api.ClientFor(tenant.Host);
        using var alice = new BrowserSession(api, tenant.Host);
        using var bob = new BrowserSession(api, tenant.Host);
        using (await alice.LoginAsync(Email, Password))
        using (await bob.LoginAsync("bob@example.com", Password))
        using (var tokens = await RedeemAsync(http, await CodeAsync(alice)))
        {
            Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
            Assert.True(JsonDocument.Parse(await tokens.Content.ReadAsStringAsync()).RootElement.TryGetProperty("refresh_token", out _));
        }

        var unredeemed = await CodeAsync(alice);

        var disabled = await RunAsync(api, "disable-user", tenant.Host, Email);

        Assert.Equal((0, ""), (disabled.Code, disabled.Error));
        using (var me = await alice.MeAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        }

        // D95: /token does not read the user for a code, so the code itself must be gone.
        using (var late = await RedeemAsync(http, unredeemed))
        {
            Assert.Equal(HttpStatusCode.BadRequest, late.StatusCode);
        }

        using (var login = await alice.LoginAsync(Email, Password))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, login.StatusCode);
        }

        using (var other = await bob.MeAsync())
        {
            Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        }

        var family = await InTenantAsync(api, tenant.Tenant.Id, db => db.TokenFamilies.AsNoTracking().SingleAsync());
        Assert.Equal(FamilyRevocationReason.UserDisabled, family.RevocationReason);
        Assert.Equal(1, await InTenantAsync(api, tenant.Tenant.Id, db => db.BackchannelLogouts.CountAsync()));
        var record = Assert.Single(await AuditAsync(api, tenant.Host, AuditEventTypes.UserDisabled));
        Assert.Equal(("1", "1", "1"), (record.Data["sessions_ended"], record.Data["families_revoked"], record.Data["codes_deleted"]));

        var enabled = await RunAsync(api, "enable-user", tenant.Host, record.SubjectUserId.ToString()!);
        var again = await RunAsync(api, "enable-user", tenant.Host, Email);

        Assert.Equal((0, 0), (enabled.Code, again.Code));
        Assert.Contains("Nothing changed", again.Out, StringComparison.Ordinal);
        Assert.Single(await AuditAsync(api, tenant.Host, AuditEventTypes.UserEnabled));
        using (var me = await alice.MeAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode); // The old session stays ended.
        }

        using var back = await alice.LoginAsync(Email, Password);
        Assert.Equal(HttpStatusCode.NoContent, back.StatusCode);
    }

    [DockerFact]
    public async Task A_created_user_signs_in_and_a_second_one_with_the_same_address_is_refused()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var other = await api.AddTenantAsync();

        var created = await RunAsync(api, "create-user", tenant.Host, "Alice@Example.com");
        var second = await RunAsync(api, "create-user", tenant.Host, Email);

        Assert.Equal((0, ""), (created.Code, created.Error));
        Assert.DoesNotContain(Password, created.Out, StringComparison.Ordinal);
        Assert.Equal((1, ""), (second.Code, second.Out));
        var record = Assert.Single(await AuditAsync(api, tenant.Host, AuditEventTypes.UserCreated));
        Assert.Contains(record.SubjectUserId.ToString()!, created.Out, StringComparison.Ordinal);
        Assert.Null(await InTenantAsync(api, tenant.Tenant.Id, db => db.Users.Select(u => u.EmailVerifiedAt).SingleAsync()));

        using var browser = new BrowserSession(api, tenant.Host);
        using var login = await browser.LoginAsync(Email, Password);
        Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        using var elsewhere = new BrowserSession(api, other.Host);
        using var refused = await elsewhere.LoginAsync(Email, Password);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
    }

    [DockerFact]
    public async Task Sign_up_closes_and_opens_for_one_tenant()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var other = await api.AddTenantAsync();
        async Task<bool> OpenAsync(string host) =>
            (await api.Services.GetRequiredService<ITenantDirectory>().FindByHostAsync(host, CancellationToken.None))!.RegistrationOpen;

        Assert.Equal(0, (await RunAsync(api, "set-registration", tenant.Host, "closed")).Code);
        Assert.False(await OpenAsync(tenant.Host));
        Assert.True(await OpenAsync(other.Host));
        Assert.Contains("Nothing changed", (await RunAsync(api, "set-registration", tenant.Host, "closed")).Out, StringComparison.Ordinal);
        Assert.Equal(2, (await RunAsync(api, "set-registration", tenant.Host, "shut")).Code);

        Assert.Equal(0, (await RunAsync(api, "set-registration", tenant.Host, "open")).Code);
        Assert.True(await OpenAsync(tenant.Host));
        Assert.Equal(2, (await AuditAsync(api, tenant.Host, AuditEventTypes.TenantChanged)).Count);
    }

    [DockerFact]
    public async Task A_user_of_another_tenant_is_not_found()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var other = await api.AddTenantAsync();
        var user = await api.AddUserAsync(tenant, Email, Password);

        Assert.Equal(1, (await RunAsync(api, "disable-user", other.Host, Email)).Code);
        Assert.Equal(1, (await RunAsync(api, "disable-user", other.Host, user.Id.ToString())).Code);

        Assert.True(await InTenantAsync(api, tenant.Tenant.Id, db => db.Users.AnyAsync(u => u.Status == Domain.Users.UserStatus.Active)));
    }

    [DockerFact]
    public async Task The_real_program_runs_a_command_in_production_and_refuses_an_unknown_one()
    {
        // No key store exists outside Development, so a server does not start there. A command must still work.
        var host = NewHost();

        var created = await StartAsync("create-tenant", host, "Acme");
        var unknown = await StartAsync("creat-tenant", host, "Acme");

        // Logs go to standard error, so standard output is only the result.
        Assert.Equal(0, created.Code);
        Assert.StartsWith("Tenant created.", created.Out, StringComparison.Ordinal);
        Assert.Equal((2, ""), (unknown.Code, unknown.Out));
    }

    private async Task<Run> StartAsync(params string[] args)
    {
        var start = new ProcessStartInfo("dotnet", [typeof(Program).Assembly.Location, .. args])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
        start.Environment["ConnectionStrings__Heimdall"] = _postgres.ConnectionString;
        using var process = Process.Start(start)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            return new Run(process.ExitCode, await output, await error);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw;
        }
    }
}
