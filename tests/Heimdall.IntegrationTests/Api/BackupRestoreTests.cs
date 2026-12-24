using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Persistence;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Heimdall.IntegrationTests.Api;

/// <summary>
/// A real <c>pg_dump</c> and <c>pg_restore</c>, and <c>deploy/postgres/after-restore.sql</c> (#187, D102). The restored
/// database is a second one in the same container, so the other tests do not notice.
/// </summary>
[Collection(PostgresGroup.Name)]
public sealed class BackupRestoreTests
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";
    private const string Callback = "https://app.example.com/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private readonly PostgresFixture _postgres;

    public BackupRestoreTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private static string On(string database, string connectionString) =>
        new NpgsqlConnectionStringBuilder(connectionString) { Database = database }.ConnectionString;

    private async Task<string> RestoreAsync(string file)
    {
        var database = "restored_" + Guid.NewGuid().ToString("N");
        var user = new NpgsqlConnectionStringBuilder(_postgres.AdminConnectionString).Username!;
        await _postgres.RunAsync("createdb", "-U", user, database);
        await _postgres.RunAsync("pg_restore", "-U", user, "-d", database, "--single-transaction", "--exit-on-error", file);
        return database;
    }

    private async Task<string> BackUpAsync()
    {
        var file = $"/tmp/{Guid.NewGuid():N}.dump";
        var admin = new NpgsqlConnectionStringBuilder(_postgres.AdminConnectionString);
        await _postgres.RunAsync("pg_dump", "-U", admin.Username!, "-Fc", "-f", file, admin.Database!);
        return file;
    }

    private async Task EndAccessAsync(string database)
    {
        var sql = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "after-restore.sql"));
        await using var connection = new NpgsqlConnection(On(database, _postgres.AdminConnectionString));
        await connection.OpenAsync();
        await using var transaction = await connection.BeginTransactionAsync();
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        await command.ExecuteNonQueryAsync();
        await transaction.CommitAsync();
    }

    private HeimdallApiFactory ServerOn(string database, HeimdallApiFactory original)
    {
        var api = new HeimdallApiFactory(_postgres, original.Time);
        api.Settings["ConnectionStrings:Heimdall"] = On(database, _postgres.ConnectionString);
        api.Settings["ConnectionStrings:HeimdallPlatform"] = On(database, _postgres.PlatformConnectionString);
        return api;
    }

    /// <summary>The same browser at another server: it keeps its cookies.</summary>
    private static BrowserSession At(HeimdallApiFactory api, string host, BrowserSession browser)
    {
        var moved = new BrowserSession(api, host);
        foreach (var (name, value) in browser.Cookies)
        {
            moved.Cookies[name] = value;
        }

        return moved;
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

    private static async Task<(HttpStatusCode Status, string? RefreshToken)> TokenAsync(HttpClient http, params (string Key, string Value)[] form)
    {
        using var response = await http.PostAsync(
            "oauth/v1/token",
            new FormUrlEncodedContent([.. form.Select(f => KeyValuePair.Create(f.Key, f.Value)), new("client_id", "web-app")]));
        var json = await response.Content.ReadFromJsonAsync<JsonElement>();
        return (response.StatusCode, json.TryGetProperty("refresh_token", out var token) ? token.GetString() : null);
    }

    private static Task<(HttpStatusCode Status, string? RefreshToken)> RedeemAsync(HttpClient http, string code) =>
        TokenAsync(http, ("grant_type", "authorization_code"), ("code", code), ("code_verifier", Verifier), ("redirect_uri", Callback));

    private static Task<(HttpStatusCode Status, string? RefreshToken)> RefreshAsync(HttpClient http, string token) =>
        TokenAsync(http, ("grant_type", "refresh_token"), ("refresh_token", token));

    [DockerFact]
    public async Task A_restored_backup_brings_back_accounts_but_no_access()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant, backchannelLogoutUri: "https://app.example.com/logout");
        await api.AddUserAsync(tenant, Email, Password);
        using var http = api.ClientFor(tenant.Host);
        using var browser = new BrowserSession(api, tenant.Host);
        using (await browser.LoginAsync(Email, Password))
        {
        }

        var first = (await RedeemAsync(http, await CodeAsync(browser))).RefreshToken!;
        var code = await CodeAsync(browser);
        var file = await BackUpAsync();

        // After the backup: the client rotates its token and redeems the code, and the user signs out.
        var second = (await RefreshAsync(http, first)).RefreshToken!;
        Assert.Equal(HttpStatusCode.OK, (await RedeemAsync(http, code)).Status);
        using var signedOut = At(api, tenant.Host, browser);
        using (var logout = await browser.LogoutAsync())
        {
            Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        }

        // The danger: with no further step, the backup undoes the sign-out, and the used token and code work again.
        var plain = await RestoreAsync(file);
        await using (var unsafeApi = ServerOn(plain, api))
        {
            using var unsafeHttp = unsafeApi.ClientFor(tenant.Host);
            using var again = At(unsafeApi, tenant.Host, signedOut);
            using var me = await again.MeAsync();
            Assert.Equal(HttpStatusCode.OK, me.StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(unsafeHttp, first)).Status);
            Assert.Equal(HttpStatusCode.OK, (await RedeemAsync(unsafeHttp, code)).Status);
        }

        var restored = await RestoreAsync(file);
        await EndAccessAsync(restored);

        await using var restoredApi = ServerOn(restored, api);
        using var restoredHttp = restoredApi.ClientFor(tenant.Host);
        using var back = At(restoredApi, tenant.Host, signedOut);
        using (var me = await back.MeAsync())
        {
            Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await RefreshAsync(restoredHttp, first)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await RefreshAsync(restoredHttp, second)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await RedeemAsync(restoredHttp, code)).Status);

        await using (var scope = restoredApi.Services.CreateAsyncScope())
        {
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Tenant.Id);
            var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
            Assert.Equal(FamilyRevocationReason.Admin, (await db.TokenFamilies.AsNoTracking().SingleAsync()).RevocationReason);
            Assert.Equal(1, await db.BackchannelLogouts.CountAsync());
            var record = await db.AuditEvents.AsNoTracking().SingleAsync(e => e.Type == AuditEventTypes.DatabaseRestored);
            Assert.Null(record.TenantId);
            Assert.Equal(["codes_deleted", "families_revoked", "sessions_ended"], record.Data.Keys.Order());
        }

        // The accounts, clients, signing keys, grants, and row-level security policies came back: a new sign-in works.
        using (var login = await back.LoginAsync(Email, Password))
        {
            Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
        }

        var tokens = await RedeemAsync(restoredHttp, await CodeAsync(back));
        Assert.Equal(HttpStatusCode.OK, tokens.Status);
        Assert.Equal(HttpStatusCode.OK, (await RefreshAsync(restoredHttp, tokens.RefreshToken!)).Status);
    }

    [DockerFact]
    public async Task The_restore_ends_unfinished_flows()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var file = await BackUpAsync();
        var database = await RestoreAsync(file);
        await using var connection = new NpgsqlConnection(On(database, _postgres.AdminConnectionString));
        await connection.OpenAsync();
        await using (var insert = new NpgsqlCommand(
            """
            INSERT INTO email_outbox (id, tenant_id, recipient, template, protected_values, created_at, attempts, next_attempt_at)
            VALUES (gen_random_uuid(), $1, 'alice@example.com', 1, 'x', now(), 0, now());
            """,
            connection))
        {
            insert.Parameters.AddWithValue(tenant.Tenant.Id);
            await insert.ExecuteNonQueryAsync();
        }

        await using (var insert = new NpgsqlCommand(
            """
            INSERT INTO email_challenges (id, tenant_id, purpose, email_normalized, code_hmac, cookie_hash, request_id, attempts, created_at, expires_at)
            VALUES (gen_random_uuid(), $1, 'reset', 'alice@example.com', decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'), gen_random_uuid(), 0, now(), now() + interval '10 minutes');
            """,
            connection))
        {
            insert.Parameters.AddWithValue(tenant.Tenant.Id);
            await insert.ExecuteNonQueryAsync();
        }

        await EndAccessAsync(database);

        await using var count = new NpgsqlCommand(
            """
            SELECT (SELECT count(*) FROM email_outbox) + (SELECT count(*) FROM authorization_requests)
                 + (SELECT count(*) FROM webauthn_challenges) + (SELECT count(*) FROM email_challenges WHERE expires_at > now())
            """,
            connection);
        Assert.Equal(0L, await count.ExecuteScalarAsync());

        // The mail limits still count the challenge (D61).
        await using var kept = new NpgsqlCommand("SELECT count(*) FROM email_challenges WHERE tenant_id = $1", connection);
        kept.Parameters.AddWithValue(tenant.Tenant.Id);
        Assert.Equal(1L, await kept.ExecuteScalarAsync());
    }
}
