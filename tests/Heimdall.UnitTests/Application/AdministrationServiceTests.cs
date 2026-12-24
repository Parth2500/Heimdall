using Heimdall.Application.Administration;
using Heimdall.Application.Settings;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

/// <summary>The operator use cases (#186, D92 to D95, D104). The integration tests check the SQL.</summary>
public class AdministrationServiceTests
{
    private const string Correlation = "cli-test";
    private const string Jwks = """{"keys":[{"kty":"EC","kid":"k1","use":"sig","crv":"P-256","x":"AA","y":"AA"}]}""";

    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
    private static readonly Guid TenantId = Guid.CreateVersion7();

    private readonly RecordingStore _store = new();
    private readonly InMemoryUserStore _users = new();
    private readonly FakeBreachedPasswordCheck _breached = new();

    private AdministrationService Service(PlatformLimits? limits = null) =>
        new(_store, _users, new FakePasswordHasher(), _breached, limits ?? new PlatformLimits(), new FakeTimeProvider(Now));

    private static ClientRegistration WebApp(ClientType type = ClientType.Confidential) =>
        new("web-app", "Web app", type, [GrantType.AuthorizationCode])
        {
            Scopes = ["openid"],
            RedirectUris = ["https://app.example.com/callback"],
        };

    [Theory]
    [InlineData(true, "true")]
    [InlineData(false, "false")]
    public async Task A_new_tenant_is_active_and_recorded(bool open, string recorded)
    {
        var tenant = await Service().CreateTenantAsync("Acme.Example", "Acme", open, Correlation, CancellationToken.None);

        Assert.Same(tenant, _store.Tenant);
        Assert.Equal("acme.example", tenant.Host);
        Assert.Equal(TenantStatus.Active, tenant.Status);
        Assert.Equal(open, tenant.RegistrationOpen);
        Assert.Equal(AuditEventTypes.TenantCreated, _store.Audit!.Type);
        Assert.Equal(tenant.Id, _store.Audit.TenantId);
        Assert.Equal(Correlation, _store.Audit.CorrelationId);
        Assert.Equal("acme.example", _store.Audit.Data["host"]);
        Assert.Equal(recorded, _store.Audit.Data["registration_open"]);
    }

    [Fact]
    public async Task A_tenant_outside_the_platform_limits_is_refused()
    {
        var limits = new PlatformLimits { AccessToken = new DurationLimit(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2)) };

        await Assert.ThrowsAsync<DomainException>(() => Service(limits).CreateTenantAsync("acme.example", "Acme", true, Correlation, CancellationToken.None));

        Assert.Null(_store.Tenant);
    }

    [Fact]
    public async Task Values_longer_than_their_column_are_refused()
    {
        var service = Service();

        await Assert.ThrowsAsync<DomainException>(() => service.CreateTenantAsync(new string('a', 254), "Acme", true, Correlation, CancellationToken.None));
        await Assert.ThrowsAsync<DomainException>(() => service.CreateTenantAsync("acme.example", new string('a', 201), true, Correlation, CancellationToken.None));
        await Assert.ThrowsAsync<DomainException>(() => service.RegisterClientAsync(TenantId, WebApp() with { ClientId = new string('a', 129) }, Correlation, CancellationToken.None));
        await Assert.ThrowsAsync<DomainException>(() => service.RegisterClientAsync(TenantId, WebApp() with { Name = new string('a', 201) }, Correlation, CancellationToken.None));

        Assert.Null(_store.Audit);
    }

    [Fact]
    public async Task A_confidential_client_is_active_and_gets_a_secret_that_only_the_caller_sees()
    {
        var (client, secret) = await Service().RegisterClientAsync(TenantId, WebApp(), Correlation, CancellationToken.None);

        Assert.Equal(ClientStatus.Active, client.Status);
        Assert.True(client.RequireConsent);
        Assert.Equal(43, secret!.Length);
        Assert.Equal(TokenHash.Compute(secret), _store.SecretHash);
        Assert.Equal(AuditEventTypes.ClientRegistered, _store.Audit!.Type);
        Assert.Equal(client.Id, _store.Audit.ClientPk);
        Assert.Equal("https://app.example.com/callback", _store.Audit.Data["redirect_uris"]);
        Assert.DoesNotContain(_store.Audit.Data.Values, v => v.Contains(secret, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_public_client_and_a_private_key_jwt_client_get_no_secret()
    {
        var spa = await Service().RegisterClientAsync(TenantId, WebApp(ClientType.Public), Correlation, CancellationToken.None);
        Assert.Null(spa.Secret);
        Assert.Null(_store.SecretHash);

        var service = await Service().RegisterClientAsync(TenantId, WebApp() with { Jwks = Jwks }, Correlation, CancellationToken.None);
        Assert.Null(service.Secret);
        Assert.Null(_store.SecretHash);
        Assert.Equal(TokenEndpointAuthMethod.PrivateKeyJwt, service.Client.TokenEndpointAuthMethod);
    }

    [Fact]
    public async Task Every_setting_reaches_the_client()
    {
        var (client, _) = await Service().RegisterClientAsync(
            TenantId,
            WebApp() with
            {
                Audiences = ["https://api.example.com"],
                PostLogoutRedirectUris = ["https://app.example.com/"],
                BackchannelLogoutUri = "https://app.example.com/logout",
                ResourceAudiences = ["https://own.example.com"],
                RequireConsent = false,
                RequireDpop = true,
                RequirePushedAuthorizationRequests = true,
            },
            Correlation,
            CancellationToken.None);

        Assert.Equal(["https://api.example.com"], client.AllowedAudiences);
        Assert.Equal(["https://app.example.com/"], client.PostLogoutRedirectUris);
        Assert.Equal("https://app.example.com/logout", client.BackchannelLogoutUri);
        Assert.Equal(["https://own.example.com"], client.ResourceAudiences);
        Assert.False(client.RequireConsent);
        Assert.True(client.RequireDpop);
        Assert.True(client.RequirePushedAuthorizationRequests);
        Assert.Equal("false", _store.Audit!.Data["require_consent"]);
        Assert.Equal("true", _store.Audit.Data["require_dpop"]);
        Assert.Equal("true", _store.Audit.Data["require_par"]);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(30 * 24 * 60 + 1)]
    public async Task An_overlap_outside_the_range_is_refused(int minutes)
    {
        await Service().RegisterClientAsync(TenantId, WebApp(), Correlation, CancellationToken.None);

        await Assert.ThrowsAsync<DomainException>(() =>
            Service().RotateSecretAsync(TenantId, "web-app", TimeSpan.FromMinutes(minutes), Correlation, CancellationToken.None));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(30)]
    public async Task A_rotation_returns_the_new_secret_and_records_when_the_old_one_ends(int days)
    {
        await Service().RegisterClientAsync(TenantId, WebApp(), Correlation, CancellationToken.None);
        _store.Rotation = new SecretRotation(true, 0, Now.AddDays(days));

        var result = await Service().RotateSecretAsync(TenantId, "web-app", TimeSpan.FromDays(days), Correlation, CancellationToken.None);

        Assert.Equal(RotationOutcome.Rotated, result.Outcome);
        Assert.Equal(TokenHash.Compute(result.Secret!), _store.SecretHash);
        Assert.Equal(Now.AddDays(days), result.OldValidUntil);
        Assert.Equal(AuditEventTypes.ClientSecretRotated, _store.Audit!.Type);
        Assert.Equal(Now.AddDays(days).ToString("O"), _store.Audit.Data["previous_valid_until"]);
    }

    [Fact]
    public async Task A_refused_rotation_returns_no_secret()
    {
        Assert.Equal(
            new RotatedSecret(RotationOutcome.UnknownClient),
            await Service().RotateSecretAsync(TenantId, "web-app", TimeSpan.Zero, Correlation, CancellationToken.None));

        await Service().RegisterClientAsync(TenantId, WebApp(), Correlation, CancellationToken.None);
        _store.Rotation = new SecretRotation(false, 0, null);
        Assert.Equal(
            new RotatedSecret(RotationOutcome.TooManySecrets),
            await Service().RotateSecretAsync(TenantId, "web-app", TimeSpan.FromDays(1), Correlation, CancellationToken.None));

        await Service().RegisterClientAsync(TenantId, WebApp() with { Jwks = Jwks }, Correlation, CancellationToken.None);
        Assert.Equal(
            new RotatedSecret(RotationOutcome.ClientHasNoSecret),
            await Service().RotateSecretAsync(TenantId, "web-app", TimeSpan.Zero, Correlation, CancellationToken.None));
    }

    [Fact]
    public async Task A_user_is_found_by_email_in_any_case_and_by_id()
    {
        var user = User.Create(Guid.CreateVersion7(), TenantId, "alice@example.com", "hash", Now);
        _users.Add(user);

        Assert.NotNull(await Service().DisableUserAsync(TenantId, "Alice@Example.com", Correlation, CancellationToken.None));
        Assert.Equal(user.Id, _store.UserId);
        Assert.Equal(AuditEventTypes.UserDisabled, _store.Audit!.Type);
        Assert.Equal(user.Id, _store.Audit.SubjectUserId);
        Assert.Equal("2", _store.Audit.Data["families_revoked"]);

        Assert.True(await Service().EnableUserAsync(TenantId, user.Id.ToString(), Correlation, CancellationToken.None));
        Assert.Equal(AuditEventTypes.UserEnabled, _store.Audit.Type);

        Assert.Null(await Service().DisableUserAsync(TenantId, "bob@example.com", Correlation, CancellationToken.None));
        Assert.Null(await Service().EnableUserAsync(Guid.CreateVersion7(), "alice@example.com", Correlation, CancellationToken.None));
    }

    [Theory]
    [InlineData(true, "true")]
    [InlineData(false, "false")]
    public async Task A_change_of_sign_up_is_recorded(bool open, string recorded)
    {
        Assert.True(await Service().SetRegistrationAsync(TenantId, open, Correlation, CancellationToken.None));

        Assert.Equal(open, _store.RegistrationOpen);
        Assert.Equal(AuditEventTypes.TenantChanged, _store.Audit!.Type);
        Assert.Equal(recorded, _store.Audit.Data["registration_open"]);
    }

    [Fact]
    public async Task A_created_user_is_active_with_an_unverified_address_and_a_hashed_password()
    {
        const string password = "correct horse battery staple";

        var user = await Service().CreateUserAsync(TenantId, " Alice@Example.com ", password, Correlation, CancellationToken.None);

        Assert.Same(user, _store.User);
        Assert.Equal((TenantId, "alice@example.com", UserStatus.Active), (user.TenantId, user.EmailNormalized, user.Status));
        Assert.Null(user.EmailVerifiedAt);
        Assert.StartsWith(FakePasswordHasher.HashOf(password), user.PasswordHash, StringComparison.Ordinal);
        Assert.Equal([password], _breached.Checked);
        Assert.Equal((AuditEventTypes.UserCreated, user.Id), (_store.Audit!.Type, _store.Audit.SubjectUserId!.Value));
        Assert.Empty(_store.Audit.Data);
    }

    [Theory]
    [InlineData("not an address", "correct horse battery staple", BreachCheckResult.Clean)]
    [InlineData("alice@example.com", "too short", BreachCheckResult.Clean)]
    [InlineData("alice@example.com", "correct horse battery staple", BreachCheckResult.Breached)]
    [InlineData("alice@example.com", "correct horse battery staple", BreachCheckResult.Unavailable)]
    public async Task A_user_with_a_bad_address_or_password_is_refused(string email, string password, BreachCheckResult breach)
    {
        _breached.Result = breach;

        await Assert.ThrowsAsync<DomainException>(() => Service().CreateUserAsync(TenantId, email, password, Correlation, CancellationToken.None));

        Assert.Null(_store.User);
        Assert.Null(_store.Audit);
    }

    /// <summary>Keeps the last change and its audit event.</summary>
    private sealed class RecordingStore : IAdministrationStore
    {
        private Client? _client;

        public Tenant? Tenant { get; private set; }

        public User? User { get; private set; }

        public bool? RegistrationOpen { get; private set; }

        public TokenHash? SecretHash { get; private set; }

        public Guid UserId { get; private set; }

        public AuditEvent? Audit { get; private set; }

        public SecretRotation Rotation { get; set; } = new(true, 0, null);

        public Task<Tenant?> FindTenantAsync(string host, CancellationToken cancellationToken) =>
            Task.FromResult(Tenant?.Host == host ? Tenant : null);

        public Task AddTenantAsync(Tenant tenant, AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            (Tenant, Audit) = (tenant, auditEvent);
            return Task.CompletedTask;
        }

        public Task<bool> SetRegistrationAsync(Guid tenantId, bool open, AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            (RegistrationOpen, Audit) = (open, auditEvent);
            return Task.FromResult(true);
        }

        public Task AddUserAsync(User user, AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            (User, Audit) = (user, auditEvent);
            return Task.CompletedTask;
        }

        public Task<Client?> FindClientAsync(Guid tenantId, string clientId, CancellationToken cancellationToken) =>
            Task.FromResult(_client?.ClientId == clientId ? _client : null);

        public Task AddClientAsync(Client client, TokenHash? secretHash, AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            (_client, SecretHash, Audit) = (client, secretHash, auditEvent);
            return Task.CompletedTask;
        }

        public Task<SecretRotation> RotateSecretAsync(
            Guid tenantId, Guid clientPk, TokenHash secretHash, TimeSpan overlap, DateTimeOffset now, Func<SecretRotation, AuditEvent> audit, CancellationToken cancellationToken)
        {
            (SecretHash, Audit) = (secretHash, audit(Rotation));
            return Task.FromResult(Rotation);
        }

        public Task<UserShutdown> DisableUserAsync(
            Guid tenantId, Guid userId, DateTimeOffset now, Func<UserShutdown, AuditEvent> audit, CancellationToken cancellationToken)
        {
            var result = new UserShutdown(1, 2, 3);
            (UserId, Audit) = (userId, audit(result));
            return Task.FromResult(result);
        }

        public Task<bool> EnableUserAsync(Guid tenantId, Guid userId, AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            (UserId, Audit) = (userId, auditEvent);
            return Task.FromResult(true);
        }
    }
}
