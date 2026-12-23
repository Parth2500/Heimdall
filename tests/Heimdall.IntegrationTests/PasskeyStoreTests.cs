using Heimdall.Application.Common;
using Heimdall.Application.Passkeys;
using Heimdall.Domain.Common;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.IntegrationTests;

/// <summary>The passkey tables (D84, D87) as the application role, so row-level security applies.</summary>
[Collection(PostgresGroup.Name)]
public sealed class PasskeyStoreTests
{
    private static readonly DateTimeOffset Now = TestData.Now;

    private readonly PostgresFixture _postgres;

    public PasskeyStoreTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    private async Task<(Guid Tenant, Guid Other, Guid User)> SetUpAsync()
    {
        await using var services = _postgres.CreateServices(connectionString: _postgres.AdminConnectionString);
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();
        var tenant = TestData.NewTenant();
        var other = TestData.NewTenant();
        var user = User.Create(Guid.CreateVersion7(), tenant.Id, "alice@example.com", "$argon2id$not-a-real-hash", Now);
        db.Tenants.AddRange(tenant, other);
        db.Users.Add(user);
        db.Sessions.Add(Session.Start(TokenHash.Compute(user.Id.ToString()), "AAAAAAAAAAAAAAAAAAAAAA", tenant.Id, user.Id, TimeSpan.FromHours(1), Now));
        await db.SaveChangesAsync();
        return (tenant.Id, other.Id, user.Id);
    }

    /// <summary>Each call is one request: a new scope in one tenant.</summary>
    private static async Task<T> InAsync<T>(ServiceProvider services, Guid tenantId, Func<IServiceProvider, Task<T>> act)
    {
        await using var scope = services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenantId);
        return await act(scope.ServiceProvider);
    }

    private static Passkey NewPasskey(Guid tenantId, Guid userId, byte[] credentialId) =>
        Passkey.Register(Guid.CreateVersion7(), tenantId, userId, credentialId, [1, 2, 3], 0, Guid.Empty, "Laptop", true, false, Now);

    private static Task<bool> SaveAsync(ServiceProvider services, Passkey passkey) =>
        InAsync(services, passkey.TenantId, async s =>
        {
            var store = s.GetRequiredService<IPasskeyStore>();
            store.Add(passkey);
            return await store.TrySaveAsync(passkey.TenantId, TokenHash.Compute(passkey.UserId.ToString()), CancellationToken.None);
        });

    [DockerFact]
    public async Task A_passkey_is_found_by_its_credential_in_its_tenant_only()
    {
        var (tenant, other, user) = await SetUpAsync();
        await using var services = _postgres.CreateServices();
        var credential = Guid.NewGuid().ToByteArray();
        await SaveAsync(services, NewPasskey(tenant, user, credential));

        Task<Passkey?> Find(Guid asTenant) => InAsync(services, asTenant, s =>
            s.GetRequiredService<IPasskeyStore>().FindByCredentialIdAsync(tenant, credential, CancellationToken.None));

        Assert.Equal(user, (await Find(tenant))!.UserId);
        Assert.Null(await Find(other));
        await Assert.ThrowsAsync<ConcurrentUpdateException>(() => SaveAsync(services, NewPasskey(tenant, user, credential)));
    }

    [DockerFact]
    public async Task A_passkey_is_not_saved_without_a_live_session()
    {
        var (tenant, _, user) = await SetUpAsync();
        await using var services = _postgres.CreateServices();

        var saved = await InAsync(services, tenant, async s =>
        {
            var store = s.GetRequiredService<IPasskeyStore>();
            store.Add(NewPasskey(tenant, user, Guid.NewGuid().ToByteArray()));
            return await store.TrySaveAsync(tenant, TokenHash.Compute("ended"), CancellationToken.None);
        });

        Assert.False(saved);
        Assert.Empty(await InAsync(services, tenant, s => s.GetRequiredService<IPasskeyStore>().ListAsync(tenant, user, CancellationToken.None)));
    }

    [DockerFact]
    public async Task The_counter_must_rise_unless_it_was_always_zero()
    {
        var (tenant, _, user) = await SetUpAsync();
        await using var services = _postgres.CreateServices();
        var passkey = NewPasskey(tenant, user, Guid.NewGuid().ToByteArray());
        await SaveAsync(services, passkey);

        Task<bool> Use(uint count) => InAsync(services, tenant, s =>
            s.GetRequiredService<IPasskeyStore>().TryRecordUseAsync(tenant, passkey.Id, count, true, Now, CancellationToken.None));

        Assert.True(await Use(0));
        Assert.True(await Use(0));
        Assert.True(await Use(5));
        Assert.False(await Use(5));
        Assert.False(await Use(0));
        Assert.True(await Use(6));
    }

    [DockerFact]
    public async Task A_user_removes_only_their_own_passkey()
    {
        var (tenant, _, user) = await SetUpAsync();
        await using var services = _postgres.CreateServices();
        var passkey = NewPasskey(tenant, user, Guid.NewGuid().ToByteArray());
        await SaveAsync(services, passkey);

        Task<bool> Remove(Guid asUser) => InAsync(services, tenant, s =>
            s.GetRequiredService<IPasskeyStore>().RemoveAsync(tenant, asUser, passkey.Id, CancellationToken.None));

        Assert.False(await Remove(Guid.NewGuid()));
        Assert.True(await Remove(user));
    }

    [DockerFact]
    public async Task A_challenge_works_once_for_its_purpose_tenant_and_time()
    {
        var (tenant, other, _) = await SetUpAsync();
        await using var services = _postgres.CreateServices();
        var id = TokenHash.Compute(Guid.NewGuid().ToString());
        var bytes = new byte[WebAuthnChallenge.ChallengeLength];
        bytes[0] = 7;
        await InAsync(services, tenant, async s =>
        {
            await s.GetRequiredService<IWebAuthnChallengeStore>().AddAsync(
                WebAuthnChallenge.Start(id, tenant, WebAuthnPurpose.SignIn, bytes, null, Now), CancellationToken.None);
            return true;
        });

        Task<WebAuthnChallenge?> Take(Guid asTenant, WebAuthnPurpose purpose, DateTimeOffset at) => InAsync(services, asTenant, s =>
            s.GetRequiredService<IWebAuthnChallengeStore>().TakeAsync(tenant, id, purpose, at, CancellationToken.None));

        Assert.Null(await Take(other, WebAuthnPurpose.SignIn, Now));
        Assert.Null(await Take(tenant, WebAuthnPurpose.Registration, Now));
        Assert.Null(await Take(tenant, WebAuthnPurpose.SignIn, Now.AddMinutes(5)));
        Assert.Equal(bytes, (await Take(tenant, WebAuthnPurpose.SignIn, Now))!.Challenge);
        Assert.Null(await Take(tenant, WebAuthnPurpose.SignIn, Now));
    }
}
