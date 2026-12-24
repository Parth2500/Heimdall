using System.Net;
using Heimdall.Api.Endpoints;
using Heimdall.Api.Hosting;
using Heimdall.Application.Email;
using Heimdall.Application.Logout;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Heimdall.IntegrationTests.Api;

/// <summary>
/// D91: all servers share one Data Protection key ring. Each <see cref="HeimdallApiFactory"/> is one server with its own
/// memory. Each test has its own database, because the ring belongs to a database.
/// </summary>
[Collection(PostgresGroup.Name)]
public sealed class DataProtectionKeyRingTests
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";

    private readonly PostgresFixture _postgres;

    public DataProtectionKeyRingTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    /// <summary>A new database with every migration. The login roles belong to the whole PostgreSQL server.</summary>
    private async Task<string> NewDatabaseAsync()
    {
        var name = "ring_" + Guid.NewGuid().ToString("N");
        await using (var connection = new NpgsqlConnection(_postgres.AdminConnectionString))
        {
            await connection.OpenAsync();
            await using var create = new NpgsqlCommand($"CREATE DATABASE {name}", connection);
            await create.ExecuteNonQueryAsync();
        }

        await using var services = _postgres.CreateServices(connectionString: In(name, _postgres.AdminConnectionString));
        await using var scope = services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<HeimdallDbContext>().Database.MigrateAsync();
        return name;
    }

    private static string In(string database, string connectionString) =>
        new NpgsqlConnectionStringBuilder(connectionString) { Database = database }.ConnectionString;

    private HeimdallApiFactory Server(string database, TestCertificate? certificate, params TestCertificate[] previous)
    {
        var api = new HeimdallApiFactory(_postgres);
        api.Settings["ConnectionStrings:Heimdall"] = In(database, _postgres.ConnectionString);
        api.Settings["ConnectionStrings:HeimdallPlatform"] = In(database, _postgres.PlatformConnectionString);
        if (certificate is not null)
        {
            api.HostSettings["Heimdall:DataProtection:CertificatePath"] = certificate.Path;
            api.HostSettings["Heimdall:DataProtection:CertificatePassword"] = TestCertificate.Password;
        }

        for (var i = 0; i < previous.Length; i++)
        {
            api.HostSettings[$"Heimdall:DataProtection:PreviousCertificates:{i}:Path"] = previous[i].Path;
            api.HostSettings[$"Heimdall:DataProtection:PreviousCertificates:{i}:Password"] = TestCertificate.Password;
        }

        return api;
    }

    private async Task<List<string>> StoredKeysAsync(string database)
    {
        await using var db = new PlatformDbContextFactory(In(database, _postgres.PlatformConnectionString)).Create();
        return await db.DataProtectionKeys.Select(r => r.Xml).ToListAsync();
    }

    private static string Protect(HeimdallApiFactory api, string value) =>
        api.Services.GetRequiredService<IEmailProtector>().Protect(value);

    private static string? Unprotect(HeimdallApiFactory api, string value) =>
        api.Services.GetRequiredService<IEmailProtector>().Unprotect(value);

    [DockerFact]
    public async Task A_second_server_accepts_the_antiforgery_token_of_the_first()
    {
        using var certificate = new TestCertificate();
        var database = await NewDatabaseAsync();
        await using var first = Server(database, certificate);
        await using var second = Server(database, certificate);
        var tenant = await first.AddTenantAsync();
        await first.AddUserAsync(tenant, Email, Password);

        using var atFirst = new BrowserSession(first, tenant.Host);
        await atFirst.GetCsrfAsync();
        using var atSecond = new BrowserSession(second, tenant.Host);
        foreach (var (name, value) in atFirst.Cookies)
        {
            atSecond.Cookies[name] = value;
        }

        using var login = await atSecond.LoginAsync(Email, Password);

        Assert.Equal(HttpStatusCode.NoContent, login.StatusCode);
    }

    [DockerFact]
    public async Task A_second_server_opens_the_sealed_values_of_the_first()
    {
        using var certificate = new TestCertificate();
        var database = await NewDatabaseAsync();
        await using var first = Server(database, certificate);
        await using var second = Server(database, certificate);
        var tenant = Guid.NewGuid();
        var target = new LogoutTarget(Guid.NewGuid(), "https://app.example.com/bye", "state-1");

        var sealedTarget = first.Services.GetRequiredService<LogoutRequestProtector>().Protect(tenant, target);

        Assert.Equal(target, second.Services.GetRequiredService<LogoutRequestProtector>().Unprotect(tenant, sealedTarget));
        Assert.Equal("482913", Unprotect(second, Protect(first, "482913")));
    }

    [DockerFact]
    public async Task A_restart_keeps_the_values_valid()
    {
        using var certificate = new TestCertificate();
        var database = await NewDatabaseAsync();
        string value;
        await using (var before = Server(database, certificate))
        {
            value = Protect(before, "482913");
        }

        await using var after = Server(database, certificate);

        Assert.Equal("482913", Unprotect(after, value));
        Assert.Single(await StoredKeysAsync(database));
    }

    [DockerFact]
    public async Task Servers_that_start_together_on_an_empty_table_create_one_key()
    {
        using var certificate = new TestCertificate();
        var database = await NewDatabaseAsync();
        var servers = Enumerable.Range(0, 4).Select(_ => Server(database, certificate)).ToList();
        try
        {
            // The test holds the lock until every server waits for it, so all of them really start on an empty table.
            await using var connection = new NpgsqlConnection(In(database, _postgres.AdminConnectionString));
            await connection.OpenAsync();
            await using var transaction = await connection.BeginTransactionAsync();
            await using var take = new NpgsqlCommand("SELECT pg_advisory_xact_lock(@id)", connection, transaction);
            take.Parameters.AddWithValue("id", DataProtectionKeyRingLoader.LockId);
            await take.ExecuteNonQueryAsync();

            var starts = servers.Select(server => Task.Run(() => server.Services)).ToList();
            await WaitForWaitersAsync(connection, transaction, servers.Count);
            Assert.Empty(await StoredKeysAsync(database));
            await transaction.CommitAsync();
            await Task.WhenAll(starts);

            Assert.Single(await StoredKeysAsync(database));
            var value = Protect(servers[0], "482913");
            Assert.All(servers, server => Assert.Equal("482913", Unprotect(server, value)));
        }
        finally
        {
            foreach (var server in servers)
            {
                await server.DisposeAsync();
            }
        }
    }

    private static async Task WaitForWaitersAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, int count)
    {
        await using var waiting = new NpgsqlCommand(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            connection,
            transaction);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        while ((long)(await waiting.ExecuteScalarAsync(timeout.Token))! < count)
        {
            await Task.Delay(50, timeout.Token);
        }
    }

    [DockerFact]
    public async Task The_certificate_encrypts_the_keys_at_rest()
    {
        using var certificate = new TestCertificate();
        var encrypted = await NewDatabaseAsync();
        var plain = await NewDatabaseAsync();
        await using var withCertificate = Server(encrypted, certificate);
        await using var development = Server(plain, certificate: null);
        _ = withCertificate.Services;
        _ = development.Services;

        var key = Assert.Single(await StoredKeysAsync(encrypted));
        Assert.Contains("EncryptedData", key, StringComparison.Ordinal);
        Assert.DoesNotContain("<masterKey", key, StringComparison.Ordinal);

        // The control: this is how the same element looks without a certificate (Development only).
        Assert.Contains("<masterKey", Assert.Single(await StoredKeysAsync(plain)), StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task After_a_certificate_change_the_previous_certificate_still_opens_old_keys()
    {
        using var old = new TestCertificate();
        using var current = new TestCertificate();
        var database = await NewDatabaseAsync();
        await using var before = Server(database, old);
        var value = Protect(before, "482913");

        await using var after = Server(database, current, previous: old);
        Assert.Equal("482913", Unprotect(after, value));

        // Without the previous certificate, the server cannot open the old key.
        await using var forgotten = Server(database, current);
        Assert.Null(Unprotect(forgotten, value));
    }

    [DockerTheory]
    [InlineData("SELECT xml FROM data_protection_keys", true)]
    [InlineData("INSERT INTO data_protection_keys VALUES ('key-planted', '<key />')", true)]
    [InlineData("UPDATE data_protection_keys SET xml = '<key />'", false)]
    [InlineData("DELETE FROM data_protection_keys", false)]
    public async Task The_roles_have_only_the_rights_that_they_need(string sql, bool platformMay)
    {
        // The application role has no right at all. The platform role can add a key, but not change or delete one.
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await ErrorAsync(_postgres.ConnectionString, sql));
        Assert.Equal(platformMay ? null : PostgresErrorCodes.InsufficientPrivilege, await ErrorAsync(_postgres.PlatformConnectionString, sql));
    }

    private static async Task<string?> ErrorAsync(string connectionString, string sql)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var transaction = await connection.BeginTransactionAsync();
        await using var command = new NpgsqlCommand(sql, connection, transaction);
        try
        {
            await command.ExecuteNonQueryAsync();
            return null;
        }
        catch (PostgresException exception)
        {
            return exception.SqlState;
        }
    }

    [DockerFact]
    public async Task Production_does_not_start_without_a_certificate()
    {
        await using var api = new HeimdallApiFactory(_postgres, environment: "Production");

        var exception = Assert.ThrowsAny<Exception>(() => api.Services);

        Assert.Contains("Heimdall:DataProtection:CertificatePath", exception.ToString(), StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task A_certificate_that_cannot_work_stops_the_server()
    {
        using var ecdsa = new TestCertificate(useEcdsa: true);
        await using var wrongKey = new HeimdallApiFactory(_postgres);
        wrongKey.HostSettings["Heimdall:DataProtection:CertificatePath"] = ecdsa.Path;
        wrongKey.HostSettings["Heimdall:DataProtection:CertificatePassword"] = TestCertificate.Password;
        await using var wrongPath = new HeimdallApiFactory(_postgres);
        wrongPath.HostSettings["Heimdall:DataProtection:CertificatePath"] = "/no/such/file.pfx";

        Assert.Contains("must have an RSA private key", Assert.ThrowsAny<Exception>(() => wrongKey.Services).ToString(), StringComparison.Ordinal);
        Assert.Contains("cannot be read", Assert.ThrowsAny<Exception>(() => wrongPath.Services).ToString(), StringComparison.Ordinal);
    }
}
