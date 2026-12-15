using Heimdall.Application.Common;
using Heimdall.Application.Consents;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Consents;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Persistence.Migrations;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests.Api;

/// <summary>The <c>consents</c> table (D68): one row for each user and client, and the copy of D72.</summary>
[Collection(PostgresGroup.Name)]
public sealed class ConsentStoreTests
{
    private static readonly TokenLifetimes Lifetimes = new(TimeSpan.FromMinutes(5), TimeSpan.FromDays(7), TimeSpan.FromDays(30));

    private readonly PostgresFixture _postgres;

    public ConsentStoreTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private static AsyncServiceScope Scope(HeimdallApiFactory api, TestTenant tenant)
    {
        var scope = api.Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenant.Tenant.Id);
        return scope;
    }

    [DockerFact]
    public async Task A_consent_is_saved_found_and_changed_in_place()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var client = await api.AddWebClientAsync(tenant, requireConsent: true);
        var user = await api.AddUserAsync(tenant, "alice@example.com", "correct horse battery staple");
        var now = DateTimeOffset.UtcNow;

        await using (var scope = Scope(api, tenant))
        {
            var store = scope.ServiceProvider.GetRequiredService<IConsentStore>();
            store.Add(Consent.Grant(Guid.CreateVersion7(), tenant.Tenant.Id, user.Id, client.Id, ["openid", "profile"], now));
            await store.SaveChangesAsync(CancellationToken.None);
        }

        await using (var scope = Scope(api, tenant))
        {
            var store = scope.ServiceProvider.GetRequiredService<IConsentStore>();
            var consent = (await store.FindAsync(tenant.Tenant.Id, user.Id, client.Id, CancellationToken.None))!;
            Assert.Equal(["openid", "profile"], consent.Scopes.Order());
            Assert.True(consent.Covers(["openid"]));
            consent.Approve(["email"], now);
            await store.SaveChangesAsync(CancellationToken.None);
        }

        await using (var scope = Scope(api, tenant))
        {
            var consent = (await scope.ServiceProvider.GetRequiredService<IConsentStore>().FindAsync(tenant.Tenant.Id, user.Id, client.Id, CancellationToken.None))!;
            Assert.Equal(["email", "openid", "profile"], consent.Scopes.Order());
            Assert.Null(consent.RevokedAt);
        }

        Assert.Null(await FindAsync(api, tenant, Guid.CreateVersion7(), client.Id));
    }

    private static async Task<Consent?> FindAsync(HeimdallApiFactory api, TestTenant tenant, Guid userId, Guid clientPk)
    {
        await using var scope = Scope(api, tenant);
        return await scope.ServiceProvider.GetRequiredService<IConsentStore>().FindAsync(tenant.Tenant.Id, userId, clientPk, CancellationToken.None);
    }

    [DockerFact]
    public async Task A_second_consent_for_one_user_and_client_is_refused()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var client = await api.AddWebClientAsync(tenant, requireConsent: true);
        var user = await api.AddUserAsync(tenant, "alice@example.com", "correct horse battery staple");
        var now = DateTimeOffset.UtcNow;
        await using (var scope = Scope(api, tenant))
        {
            var store = scope.ServiceProvider.GetRequiredService<IConsentStore>();
            store.Add(Consent.Grant(Guid.CreateVersion7(), tenant.Tenant.Id, user.Id, client.Id, ["openid"], now));
            await store.SaveChangesAsync(CancellationToken.None);
        }

        await using var second = Scope(api, tenant);
        var again = second.ServiceProvider.GetRequiredService<IConsentStore>();
        again.Add(Consent.Grant(Guid.CreateVersion7(), tenant.Tenant.Id, user.Id, client.Id, ["profile"], now));

        await Assert.ThrowsAsync<ConcurrentUpdateException>(() => again.SaveChangesAsync(CancellationToken.None));
    }

    [DockerFact]
    public async Task The_copy_makes_one_consent_from_the_active_families_of_a_client_that_asks_for_consent()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        var asks = await api.AddWebClientAsync(tenant, "asks", requireConsent: true);
        var open = await api.AddWebClientAsync(tenant, "open", requireConsent: false);
        var alice = await api.AddUserAsync(tenant, "alice@example.com", "correct horse battery staple");
        var bob = await api.AddUserAsync(tenant, "bob@example.com", "correct horse battery staple");
        var carol = await api.AddUserAsync(tenant, "carol@example.com", "correct horse battery staple");
        var first = DateTimeOffset.UtcNow.AddDays(-3);
        var second = DateTimeOffset.UtcNow.AddDays(-1);

        TokenFamily Family(Guid clientPk, Guid userId, string scope, DateTimeOffset at) =>
            TokenFamily.Start(Guid.CreateVersion7(), tenant.Tenant.Id, clientPk, userId, Guid.CreateVersion7(), scope, Lifetimes, at);

        var revoked = Family(asks.Id, carol.Id, "openid", second);
        revoked.Revoke(FamilyRevocationReason.UserLogout, second);
        await using (var scope = Scope(api, tenant))
        {
            var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
            db.TokenFamilies.AddRange(
                Family(asks.Id, alice.Id, "openid offline_access", first),
                Family(asks.Id, alice.Id, "openid profile", second),
                Family(asks.Id, bob.Id, "openid", second),
                Family(open.Id, alice.Id, "openid", second),
                revoked);
            await db.SaveChangesAsync();
        }

        // Run it twice: the second run must change nothing.
        for (var i = 0; i < 2; i++)
        {
            await using var platform = api.Services.GetRequiredService<PlatformDbContextFactory>().Create();
            await platform.Database.ExecuteSqlRawAsync(AddConsents.BackfillSql);
        }

        await using var read = Scope(api, tenant);
        var consents = await read.ServiceProvider.GetRequiredService<HeimdallDbContext>().Consents.AsNoTracking().ToListAsync();
        Assert.Equal(2, consents.Count);
        var forAlice = Assert.Single(consents, c => c.UserId == alice.Id);
        Assert.Equal(asks.Id, forAlice.ClientPk);
        Assert.Equal(["offline_access", "openid", "profile"], forAlice.Scopes.Order());
        Assert.Equal(first.ToUnixTimeSeconds(), forAlice.GrantedAt.ToUnixTimeSeconds());
        Assert.Equal(["openid"], Assert.Single(consents, c => c.UserId == bob.Id).Scopes);
        Assert.DoesNotContain(consents, c => c.UserId == carol.Id || c.ClientPk == open.Id);
    }
}
