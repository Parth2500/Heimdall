using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Application.Audit;
using Heimdall.Application.Keys;
using Heimdall.Application.Tokens;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Logout;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Telemetry;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Heimdall.IntegrationTests.Api;

/// <summary>
/// What Heimdall does when a part fails in the middle of a request (issue #76). The rule is: fail closed, and leave
/// nothing half done. The server reaches PostgreSQL through Toxiproxy. The assertions read PostgreSQL directly.
/// </summary>
[Collection(PostgresGroup.Name)]
public sealed class FailureInjectionTests : IClassFixture<ToxiproxyFixture>
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;
    private readonly ToxiproxyFixture _network;

    public FailureInjectionTests(PostgresFixture postgres, ToxiproxyFixture network)
    {
        _postgres = postgres;
        _network = network;
    }

    private sealed record Flow(
        HeimdallApiFactory Api,
        DatabaseFault Fault,
        TestTenant Tenant,
        BrowserSession Browser,
        HttpClient Http,
        ServiceProvider Direct) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Browser.Dispose();
            Http.Dispose();
            await Api.DisposeAsync();
            await Direct.DisposeAsync();
        }

        /// <summary>Reads committed rows of the tenant. It does not use the proxy.</summary>
        public async Task<T> ReadAsync<T>(Func<HeimdallDbContext, Task<T>> read)
        {
            await using var scope = Direct.CreateAsyncScope();
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(Tenant.Tenant.Id);
            return await read(scope.ServiceProvider.GetRequiredService<HeimdallDbContext>());
        }

        public Task<int> CountAuditAsync(string type) =>
            ReadAsync(db => db.AuditEvents.CountAsync(e => e.TenantId == Tenant.Tenant.Id && e.Type == type));
    }

    private sealed record Tokens(string IdToken, string RefreshToken);

    /// <summary>One server behind the proxy, with a tenant and a signed-in user. Each client has a back-channel URI.</summary>
    private async Task<Flow> SetUpAsync(params (string ClientId, string BackchannelUri)[] clients)
    {
        // A failed test can leave the proxy broken.
        await _network.RestoreAsync();

        var fault = new DatabaseFault();
        var api = new HeimdallApiFactory(_postgres) { DatabaseFault = fault };
        api.Settings["ConnectionStrings:Heimdall"] = _network.ConnectionString;
        api.Settings["ConnectionStrings:HeimdallPlatform"] = _network.PlatformConnectionString;

        var tenant = await api.AddTenantAsync();
        foreach (var (clientId, uri) in clients.DefaultIfEmpty(("web-app", "https://app.example.com/backchannel-logout")))
        {
            await api.AddWebClientAsync(tenant, clientId, backchannelLogoutUri: uri);
        }

        await api.AddUserAsync(tenant, Email, Password);
        var browser = new BrowserSession(api, tenant.Host);
        using var login = await browser.LoginAsync(Email, Password);
        Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        return new Flow(api, fault, tenant, browser, api.ClientFor(tenant.Host), _postgres.CreateServices());
    }

    private static async Task<string> GetCodeAsync(Flow flow, string clientId = "web-app")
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
        return QueryHelpers.ParseQuery(location[location.IndexOf('?', StringComparison.Ordinal)..])["code"].ToString();
    }

    private static Task<HttpResponseMessage> RedeemAsync(Flow flow, string code, string clientId = "web-app") =>
        flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "authorization_code"),
            new("code", code),
            new("code_verifier", Verifier),
            new("redirect_uri", Callback),
            new("client_id", clientId),
        ]));

    private static Task<HttpResponseMessage> RefreshAsync(Flow flow, string refreshToken) =>
        flow.Http.PostAsync("oauth/v1/token", new FormUrlEncodedContent(
        [
            new("grant_type", "refresh_token"),
            new("refresh_token", refreshToken),
            new("client_id", "web-app"),
        ]));

    private static async Task<HttpResponseMessage> ClientCredentialsAsync(Flow flow)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
        {
            Content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]),
        };
        request.Headers.Authorization = HeimdallApiFactory.Basic(flow.Tenant.ClientId, flow.Tenant.ClientSecret);
        return await flow.Http.SendAsync(request);
    }

    private static async Task AssertNewRefreshTokenAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.TryGetProperty("refresh_token", out _));
    }

    private static async Task<Tokens> ReadTokensAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
        return new Tokens(body.GetProperty("id_token").GetString()!, body.GetProperty("refresh_token").GetString()!);
    }

    private static async Task<Tokens> SignInToClientAsync(Flow flow, string clientId = "web-app")
    {
        using var response = await RedeemAsync(flow, await GetCodeAsync(flow, clientId), clientId);
        return await ReadTokensAsync(response);
    }

    private static Task<HttpResponseMessage> SignOutAsync(Flow flow, Tokens tokens) =>
        flow.Browser.SendAsync(HttpMethod.Get, "oauth/v1/logout?id_token_hint=" + Uri.EscapeDataString(tokens.IdToken));

    /// <summary>An empty 500: no token and no detail.</summary>
    private static async Task AssertFailedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync());
    }

    // ---- Sign-out (D33)

    /// <summary>What one sign-out changes: the session, the families, and the back-channel outbox.</summary>
    private static async Task<(int EndedSessions, int RevokedFamilies, int Queued)> SignOutStateAsync(Flow flow) =>
        await flow.ReadAsync(async db => (
            await db.Sessions.CountAsync(s => s.RevokedAt != null),
            await db.TokenFamilies.CountAsync(f => f.RevokedAt != null),
            await db.BackchannelLogouts.CountAsync()));

    [DockerTheory]
    [InlineData("UPDATE sessions SET revoked_at")]
    [InlineData("DELETE FROM authorization_codes")]
    [InlineData("UPDATE token_families SET revoked_at")]
    [InlineData("INSERT INTO backchannel_logouts")]
    [InlineData(DatabaseFault.Commit)]
    public async Task Lost_connection_in_a_sign_out_changes_nothing_and_a_retry_works(string statement)
    {
        await using var flow = await SetUpAsync();
        var tokens = await SignInToClientAsync(flow);

        flow.Fault.Before(statement, _network.CutAsync);
        using (var failed = await SignOutAsync(flow, tokens))
        {
            await AssertFailedAsync(failed);
        }

        Assert.True(flow.Fault.Fired);
        Assert.Equal((0, 0, 0), await SignOutStateAsync(flow));

        await _network.RestoreAsync();
        using var retry = await SignOutAsync(flow, tokens);
        Assert.Equal(HttpStatusCode.Found, retry.StatusCode);
        Assert.Equal((1, 1, 1), await SignOutStateAsync(flow));
    }

    [DockerTheory]
    [InlineData("SELECT 1 FROM users")]
    [InlineData("UPDATE sessions SET revoked_at")]
    [InlineData("DELETE FROM authorization_codes")]
    [InlineData("UPDATE token_families SET revoked_at")]
    [InlineData("INSERT INTO backchannel_logouts")]
    [InlineData(DatabaseFault.Commit)]
    public async Task Lost_connection_in_a_sign_out_everywhere_changes_nothing_and_a_retry_works(string statement)
    {
        await using var flow = await SetUpAsync();
        await SignInToClientAsync(flow);
        var sid = await flow.ReadAsync(db => db.Sessions.Select(s => s.Sid).SingleAsync());
        Task<HttpResponseMessage> EndAllAsync() =>
            flow.Browser.SendAsync(HttpMethod.Post, "session/v1/sessions/end-all", JsonContent.Create(new { sid, keep_current = false }));

        flow.Fault.Before(statement, _network.CutAsync);
        using (var failed = await EndAllAsync())
        {
            await AssertFailedAsync(failed);
        }

        Assert.True(flow.Fault.Fired);
        Assert.Equal((0, 0, 0), await SignOutStateAsync(flow));

        await _network.RestoreAsync();
        using var retry = await EndAllAsync();
        Assert.Equal(HttpStatusCode.NoContent, retry.StatusCode);
        Assert.Equal((1, 1, 1), await SignOutStateAsync(flow));
    }

    [DockerFact]
    public async Task Lost_commit_answer_in_a_sign_out_changes_everything()
    {
        await using var flow = await SetUpAsync();
        var tokens = await SignInToClientAsync(flow);

        // PostgreSQL commits, but the server never learns it. The server must not report a success it cannot confirm.
        flow.Fault.Before(DatabaseFault.Commit, _network.LoseAnswersAsync);
        using var response = await SignOutAsync(flow, tokens);

        await AssertFailedAsync(response);
        Assert.True(flow.Fault.Fired);
        Assert.Equal((1, 1, 1), await SignOutStateAsync(flow));
    }

    // ---- Code redemption and refresh rotation

    [DockerTheory]
    [InlineData("UPDATE authorization_codes")]
    [InlineData("INSERT INTO token_families")]
    [InlineData(DatabaseFault.Commit)]
    public async Task Lost_connection_in_a_redemption_issues_nothing_and_leaves_the_code_usable(string statement)
    {
        await using var flow = await SetUpAsync();
        var code = await GetCodeAsync(flow);

        flow.Fault.Before(statement, _network.CutAsync);
        using (var failed = await RedeemAsync(flow, code))
        {
            await AssertFailedAsync(failed);
        }

        Assert.True(flow.Fault.Fired);
        var stored = await flow.ReadAsync(db => db.AuthorizationCodes.AsNoTracking().SingleAsync());
        Assert.Null(stored.RedeemedAt);
        Assert.Null(stored.FamilyId);
        Assert.Equal(0, await flow.ReadAsync(db => db.TokenFamilies.CountAsync()));
        Assert.Equal(0, await flow.ReadAsync(db => db.RefreshTokens.CountAsync()));

        await _network.RestoreAsync();
        using var retry = await RedeemAsync(flow, code);
        await ReadTokensAsync(retry);
    }

    [DockerFact]
    public async Task Lost_commit_answer_in_a_redemption_issues_nothing_and_a_retry_revokes_the_family()
    {
        await using var flow = await SetUpAsync();
        var code = await GetCodeAsync(flow);

        flow.Fault.Before(DatabaseFault.Commit, _network.LoseAnswersAsync);
        using (var failed = await RedeemAsync(flow, code))
        {
            await AssertFailedAsync(failed);
        }

        // The rows exist, but nobody has the tokens. The code counts as used, so a retry is a reuse.
        Assert.True(flow.Fault.Fired);
        Assert.Null((await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().SingleAsync())).RevokedAt);

        await _network.RestoreAsync();
        using var retry = await RedeemAsync(flow, code);
        Assert.Equal(HttpStatusCode.BadRequest, retry.StatusCode);
        Assert.Equal(
            FamilyRevocationReason.ReuseDetected,
            (await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().SingleAsync())).RevocationReason);
    }

    [DockerTheory]
    [InlineData("UPDATE refresh_tokens AS t")]
    [InlineData("INSERT INTO refresh_tokens")]
    [InlineData("UPDATE refresh_tokens SET replaced_by_id")]
    [InlineData("SET    idle_expires_at")]
    [InlineData(DatabaseFault.Commit)]
    public async Task Lost_connection_in_a_rotation_issues_nothing_and_leaves_the_token_usable(string statement)
    {
        await using var flow = await SetUpAsync();
        var tokens = await SignInToClientAsync(flow);
        var before = await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().SingleAsync());
        flow.Api.Time.Advance(TimeSpan.FromSeconds(1));

        flow.Fault.Before(statement, _network.CutAsync);
        using (var failed = await RefreshAsync(flow, tokens.RefreshToken))
        {
            await AssertFailedAsync(failed);
        }

        Assert.True(flow.Fault.Fired);
        var stored = await flow.ReadAsync(db => db.RefreshTokens.AsNoTracking().SingleAsync());
        Assert.Null(stored.UsedAt);
        Assert.Null(stored.ReplacedById);
        var after = await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().SingleAsync());
        Assert.Equal(before.IdleExpiresAt, after.IdleExpiresAt);
        Assert.Null(after.RevokedAt);

        await _network.RestoreAsync();
        using var retry = await RefreshAsync(flow, tokens.RefreshToken);
        await AssertNewRefreshTokenAsync(retry);
    }

    [DockerFact]
    public async Task Lost_commit_answer_in_a_rotation_issues_nothing_and_a_retry_revokes_the_family()
    {
        await using var flow = await SetUpAsync();
        var tokens = await SignInToClientAsync(flow);

        flow.Fault.Before(DatabaseFault.Commit, _network.LoseAnswersAsync);
        using (var failed = await RefreshAsync(flow, tokens.RefreshToken))
        {
            await AssertFailedAsync(failed);
        }

        Assert.True(flow.Fault.Fired);
        Assert.Equal(2, await flow.ReadAsync(db => db.RefreshTokens.CountAsync()));

        // There is no grace window, so the user must sign in again. This cost is accepted (Refresh flow, threat model).
        await _network.RestoreAsync();
        using var retry = await RefreshAsync(flow, tokens.RefreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, retry.StatusCode);
        Assert.Equal(
            FamilyRevocationReason.ReuseDetected,
            (await flow.ReadAsync(db => db.TokenFamilies.AsNoTracking().SingleAsync())).RevocationReason);
    }

    // ---- The audit writer (#16)

    [DockerFact]
    public async Task Response_waits_for_its_audit_row_and_fails_when_the_row_cannot_commit()
    {
        await using var flow = await SetUpAsync();
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        flow.Fault.Before("INSERT INTO audit_events", async () =>
        {
            reached.SetResult();
            await release.Task;
            await _network.CutAsync();
        });

        var request = ClientCredentialsAsync(flow);
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await Task.Delay(TimeSpan.FromMilliseconds(250));
        Assert.False(request.IsCompleted, "The response left before its audit row was committed.");

        release.SetResult();
        using (var failed = await request)
        {
            await AssertFailedAsync(failed);
        }

        Assert.Equal(0, await flow.CountAuditAsync(AuditEventTypes.TokenIssued));

        // The writer survives the failure.
        await _network.RestoreAsync();
        using var next = await ClientCredentialsAsync(flow);
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        Assert.Equal(1, await flow.CountAuditAsync(AuditEventTypes.TokenIssued));
    }

    [DockerFact]
    public async Task Redemption_without_its_audit_row_gives_no_tokens()
    {
        await using var flow = await SetUpAsync();
        var code = await GetCodeAsync(flow);

        // The redemption is committed at this point. The tokens still do not leave the server.
        flow.Fault.Before("INSERT INTO audit_events", _network.CutAsync);
        using var failed = await RedeemAsync(flow, code);

        await AssertFailedAsync(failed);
        Assert.True(flow.Fault.Fired);
        Assert.Equal(1, await flow.ReadAsync(db => db.TokenFamilies.CountAsync()));
        Assert.Equal(0, await flow.CountAuditAsync(AuditEventTypes.CodeRedeemed));
    }

    // ---- Back-channel logout (D35)

    /// <summary>A real HTTP server on the loopback address: one client that hangs, one that fails, and one that works.</summary>
    private sealed class ClientServer : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly CancellationTokenSource _stop = new();

        private ClientServer(WebApplication app)
        {
            _app = app;
        }

        public ConcurrentQueue<string> Calls { get; } = new();

        /// <summary>Completes when the working client has its first call.</summary>
        public TaskCompletionSource Delivered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public string Address => _app.Urls.Single();

        public static async Task<ClientServer> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var server = new ClientServer(builder.Build());
            server._app.MapPost("/{behavior}", async (string behavior, HttpContext context) =>
            {
                server.Calls.Enqueue(behavior);
                switch (behavior)
                {
                    case "hangs":
                        using (var ended = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, server._stop.Token))
                        {
                            await Task.Delay(Timeout.Infinite, ended.Token).ContinueWith(_ => { }, TaskScheduler.Default);
                        }

                        break;
                    case "fails":
                        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                        break;
                    default:
                        server.Delivered.TrySetResult();
                        break;
                }
            });
            await server._app.StartAsync();
            return server;
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _app.DisposeAsync();
            _stop.Dispose();
        }
    }

    [DockerFact]
    public async Task Client_that_hangs_or_fails_keeps_its_limits_and_does_not_hold_up_the_others()
    {
        await using var server = await ClientServer.StartAsync();
        await using var flow = await SetUpAsync(
            ("hangs", server.Address + "/hangs"),
            ("fails", server.Address + "/fails"),
            ("works", server.Address + "/works"));

        // A pass covers every tenant. The tests of this collection run one at a time.
        await using (var db = flow.Api.Services.GetRequiredService<PlatformDbContextFactory>().Create())
        {
            await db.Database.ExecuteSqlAsync($"DELETE FROM backchannel_logouts");
        }

        await SignInToClientAsync(flow, "hangs");
        await SignInToClientAsync(flow, "fails");
        using (var signOut = await SignOutAsync(flow, await SignInToClientAsync(flow, "works")))
        {
            Assert.Equal(HttpStatusCode.Found, signOut.StatusCode);
        }

        // The test server is on the loopback address, so the address guard is off, as in Development.
        var options = new BackchannelLogoutOptions { Timeout = TimeSpan.FromSeconds(3), MaxRetries = 1, BlockPrivateAddresses = false };
        var services = flow.Api.Services;
        using var delivery = new BackchannelLogoutDelivery(
            services.GetRequiredService<PlatformDbContextFactory>(),
            services.GetRequiredService<ITokenSigner>(),
            services.GetRequiredService<IIssuerResolver>(),
            services.GetRequiredService<IAuditLog>(),
            services.GetRequiredService<HeimdallMetrics>(),
            options,
            flow.Api.Time,
            NullLogger<BackchannelLogoutDelivery>.Instance);

        var pass = delivery.RunOnceAsync(CancellationToken.None);
        await server.Delivered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.False(pass.IsCompleted, "The pass did not wait for the client that hangs, so this test shows nothing.");

        // The hanging call ends at its time limit. The wait is long, so a slow machine does not fail the test.
        Assert.Equal(new BackchannelPassResult(1, 2, 0), await pass.WaitAsync(TimeSpan.FromSeconds(30)));

        flow.Api.Time.Advance(options.FirstRetryDelay);
        Assert.Equal(new BackchannelPassResult(0, 0, 2), await delivery.RunOnceAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(30)));

        Assert.Equal(["fails", "fails", "hangs", "hangs", "works"], server.Calls.Order(StringComparer.Ordinal));
        Assert.Equal(0, await flow.ReadAsync(db => db.BackchannelLogouts.CountAsync()));
        Assert.Equal(2, await flow.CountAuditAsync(AuditEventTypes.BackchannelLogoutDropped));
    }

    // ---- The signing key cache

    [DockerFact]
    public async Task Database_outage_stops_token_issuance_and_the_jwks_keeps_the_last_good_keys()
    {
        await using var flow = await SetUpAsync();
        var jwks = await flow.Http.GetStringAsync(".well-known/jwks.json");
        var discovery = await flow.Http.GetStringAsync(".well-known/openid-configuration");

        // Every in-memory entry expires during the outage.
        await _network.CutAsync();
        flow.Api.Time.Advance(flow.Api.KeyOptions.ServerCacheLifetime);

        Assert.Equal(jwks, await flow.Http.GetStringAsync(".well-known/jwks.json"));
        Assert.Equal(discovery, await flow.Http.GetStringAsync(".well-known/openid-configuration"));
        using (var token = await ClientCredentialsAsync(flow))
        {
            await AssertFailedAsync(token);
        }

        await _network.RestoreAsync();
        using var recovered = await ClientCredentialsAsync(flow);
        Assert.Equal(HttpStatusCode.OK, recovered.StatusCode);
    }

    [DockerFact]
    public async Task Signing_and_token_checks_never_use_the_last_good_keys()
    {
        // The endpoint test above stops at the tenant lookup. This one reads the key cache itself.
        await using var flow = await SetUpAsync();
        var keys = flow.Api.Services.GetRequiredService<ISigningKeyCache>();
        var tenantId = flow.Tenant.Tenant.Id;
        Assert.NotNull(await keys.GetActiveKeyAsync(tenantId, CancellationToken.None));

        await _network.CutAsync();
        flow.Api.Time.Advance(flow.Api.KeyOptions.ServerCacheLifetime);

        await Assert.ThrowsAnyAsync<Exception>(async () => await keys.GetActiveKeyAsync(tenantId, CancellationToken.None));
        await Assert.ThrowsAnyAsync<Exception>(async () => await keys.GetPublishedKeysAsync(tenantId, CancellationToken.None));
        Assert.Single(await keys.GetPublishedKeysOrLastGoodAsync(tenantId, CancellationToken.None));
    }

    [DockerFact]
    public async Task Last_good_keys_end_at_the_limit()
    {
        await using var flow = await SetUpAsync();
        await flow.Http.GetStringAsync(".well-known/jwks.json");
        var limit = flow.Api.KeyOptions.LastGoodLimit;

        await _network.CutAsync();
        flow.Api.Time.Advance(limit - TimeSpan.FromSeconds(1));
        using (var before = await flow.Http.GetAsync(".well-known/jwks.json"))
        {
            Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        }

        flow.Api.Time.Advance(TimeSpan.FromSeconds(1));
        using var after = await flow.Http.GetAsync(".well-known/jwks.json");
        await AssertFailedAsync(after);
    }

    [DockerFact]
    public async Task Retired_key_leaves_the_last_good_keys_on_time()
    {
        await using var flow = await SetUpAsync();
        var tenantId = flow.Tenant.Tenant.Id;
        var options = flow.Api.KeyOptions;
        await using (var scope = flow.Api.Services.CreateAsyncScope())
        {
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenantId);
            var service = scope.ServiceProvider.GetRequiredService<SigningKeyService>();
            flow.Api.Time.Advance(options.RotationInterval - options.PublishWait);
            Assert.Equal(KeyMaintenanceAction.Created, await service.MaintainAsync(tenantId, "test", CancellationToken.None));
            flow.Api.Time.Advance(options.PublishWait);
            Assert.Equal(KeyMaintenanceAction.Rotated, await service.MaintainAsync(tenantId, "test", CancellationToken.None));
        }

        var retired = await flow.ReadAsync(db => db.SigningKeys.AsNoTracking().SingleAsync(k => k.RemoveAfter != null));
        flow.Api.Time.Advance(retired.RemoveAfter!.Value - flow.Api.Time.GetUtcNow() - TimeSpan.FromMinutes(1));
        Assert.Equal(2, await CountKeysAsync(flow));

        await _network.CutAsync();
        flow.Api.Time.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(1, await CountKeysAsync(flow));

        static async Task<int> CountKeysAsync(Flow flow) =>
            JsonDocument.Parse(await flow.Http.GetStringAsync(".well-known/jwks.json")).RootElement.GetProperty("keys").GetArrayLength();
    }
}
