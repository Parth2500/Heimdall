using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using Heimdall.Application.Clients;
using Heimdall.Application.Settings;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Administration;

/// <summary>The values of a new client. <see cref="Client.Create"/> checks them.</summary>
public sealed record ClientRegistration(string ClientId, string Name, ClientType Type, IReadOnlyList<GrantType> Grants)
{
    public IReadOnlyList<string> Scopes { get; init; } = [];

    public IReadOnlyList<string> RedirectUris { get; init; } = [];

    public IReadOnlyList<string> Audiences { get; init; } = [];

    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = [];

    public string? BackchannelLogoutUri { get; init; }

    public IReadOnlyList<string> ResourceAudiences { get; init; } = [];

    /// <summary>The public keys of a <c>private_key_jwt</c> client (D46), or null. Such a client gets no secret.</summary>
    public string? Jwks { get; init; }

    public bool RequireConsent { get; init; } = true;

    public bool RequireDpop { get; init; }

    public bool RequirePushedAuthorizationRequests { get; init; }
}

/// <param name="Secret">The secret, shown only now (D3), or null for a client that has none.</param>
public sealed record RegisteredClient(Client Client, string? Secret);

public enum RotationOutcome
{
    Rotated,
    UnknownClient,

    /// <summary>A public client, or a client with <c>private_key_jwt</c> (D47).</summary>
    ClientHasNoSecret,

    /// <summary>The client already has <see cref="ClientAuthenticator.MaxValidSecrets"/> valid secrets.</summary>
    TooManySecrets,
}

/// <param name="Secret">The new secret, shown only now (D3), or null when nothing changed.</param>
public sealed record RotatedSecret(RotationOutcome Outcome, string? Secret = null, DateTimeOffset? OldValidUntil = null);

/// <summary>
/// The use cases of an operator (#186): create a tenant, open or close its sign-up, register a client, rotate its
/// secret, and create, disable, or enable a user. The caller has the database access of the server, and that access is the authorization (D92).
/// </summary>
/// <remarks>A value that breaks a rule throws a <see cref="DomainException"/>, and nothing changes.</remarks>
public sealed class AdministrationService
{
    /// <summary>The longest time that an old secret may stay valid after a rotation (D94).</summary>
    public static readonly TimeSpan MaxOverlap = TimeSpan.FromDays(30);

    // The column lengths in TenantConfiguration and ClientConfiguration.
    private const int MaxHostLength = 253;
    private const int MaxNameLength = 200;
    private const int MaxClientIdLength = 128;
    private const int MaxUriLength = 2048;

    private readonly IAdministrationStore _store;
    private readonly IUserStore _users;
    private readonly IPasswordHasher _hasher;
    private readonly IBreachedPasswordCheck _breached;
    private readonly PlatformLimits _limits;
    private readonly TimeProvider _time;

    public AdministrationService(
        IAdministrationStore store,
        IUserStore users,
        IPasswordHasher hasher,
        IBreachedPasswordCheck breached,
        PlatformLimits limits,
        TimeProvider time)
    {
        _store = store;
        _users = users;
        _hasher = hasher;
        _breached = breached;
        _limits = limits;
        _time = time;
    }

    public Task<Tenant?> FindTenantAsync(string host, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(host);
        return _store.FindTenantAsync(host.Trim().ToLowerInvariant(), cancellationToken);
    }

    /// <summary>Creates an active tenant with the default lifetimes. The key job creates its first signing key.</summary>
    /// <exception cref="Common.ConcurrentUpdateException">A tenant with this host exists.</exception>
    public async Task<Tenant> CreateTenantAsync(string host, string name, bool registrationOpen, string correlationId, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        var tenant = Tenant.Create(Guid.CreateVersion7(), host, name, TenantSettings.Default, now);
        CheckLength("tenant host", tenant.Host, MaxHostLength);
        CheckLength("tenant name", tenant.Name, MaxNameLength);

        // D16: a platform limit that is tighter than the default must not be passed over here.
        if (new SettingsPolicy(_limits).Validate(tenant.Settings) is { Count: > 0 } problems)
        {
            throw new DomainException("The default tenant settings are outside the platform limits. " + string.Join(" ", problems));
        }

        tenant.SetRegistration(registrationOpen);
        var audit = Audit(tenant.Id, AuditEventTypes.TenantCreated, correlationId, now, data: new()
        {
            ["host"] = tenant.Host,
            ["name"] = tenant.Name,
            ["registration_open"] = registrationOpen ? "true" : "false",
        });
        await _store.AddTenantAsync(tenant, audit, cancellationToken).ConfigureAwait(false);
        return tenant;
    }

    /// <summary>Opens or closes sign-up of a tenant (D63). Returns false when it already has this value.</summary>
    public Task<bool> SetRegistrationAsync(Guid tenantId, bool open, string correlationId, CancellationToken cancellationToken) =>
        _store.SetRegistrationAsync(
            tenantId,
            open,
            Audit(tenantId, AuditEventTypes.TenantChanged, correlationId, _time.GetUtcNow(), data: new()
            {
                ["registration_open"] = open ? "true" : "false",
            }),
            cancellationToken);

    /// <summary>
    /// Creates an active user with a password (D104). The password passes the same checks as at sign-up (D14, D67). Nobody
    /// proved the address with a code, so it stays unverified.
    /// </summary>
    /// <exception cref="Common.ConcurrentUpdateException">The tenant has a user with this email address.</exception>
    public async Task<User> CreateUserAsync(Guid tenantId, string email, string password, string correlationId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (!User.IsValidEmail(email?.Trim()))
        {
            throw new DomainException("The email address is not valid.");
        }

        if (PasswordPolicy.Check(password) is { } problem)
        {
            throw new DomainException(problem);
        }

        switch (await _breached.CheckAsync(password, cancellationToken).ConfigureAwait(false))
        {
            case BreachCheckResult.Breached:
                throw new DomainException("The password is in the list of breached passwords. Choose another one.");
            case BreachCheckResult.Unavailable:
                throw new DomainException("The breached-password check did not answer. Try again later.");
        }

        var now = _time.GetUtcNow();
        var hash = await _hasher.HashAsync(password, cancellationToken).ConfigureAwait(false);
        var user = User.Create(Guid.CreateVersion7(), tenantId, email!, hash, now);
        await _store.AddUserAsync(user, Audit(tenantId, AuditEventTypes.UserCreated, correlationId, now, subjectUserId: user.Id), cancellationToken).ConfigureAwait(false);
        return user;
    }

    /// <summary>Registers an active client. The operator who runs this is the admin who approves it (D93).</summary>
    /// <exception cref="Common.ConcurrentUpdateException">The tenant has a client with this <c>client_id</c>.</exception>
    public async Task<RegisteredClient> RegisterClientAsync(
        Guid tenantId,
        ClientRegistration registration,
        string correlationId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(registration);

        var now = _time.GetUtcNow();
        var client = Client.Create(
            Guid.CreateVersion7(),
            tenantId,
            registration.ClientId,
            registration.Name,
            registration.Type,
            registration.Grants,
            registration.Scopes,
            registration.RedirectUris,
            registration.RequireConsent,
            overrides: null,
            now,
            registration.Audiences,
            registration.RequireDpop);
        client.UpdateLogoutUris(registration.PostLogoutRedirectUris, registration.BackchannelLogoutUri);
        client.UpdateResourceAudiences(registration.ResourceAudiences);
        client.RequirePushedRequests(registration.RequirePushedAuthorizationRequests);
        if (registration.Jwks is { } jwks)
        {
            client.UsePrivateKeyJwt(jwks);
        }

        CheckLength("client_id", client.ClientId, MaxClientIdLength);
        CheckLength("client name", client.Name, MaxNameLength);
        CheckLength("back-channel logout URI", client.BackchannelLogoutUri ?? string.Empty, MaxUriLength);
        client.Approve();

        var secret = client.TokenEndpointAuthMethod == TokenEndpointAuthMethod.ClientSecretBasic ? NewSecret() : null;
        var audit = Audit(tenantId, AuditEventTypes.ClientRegistered, correlationId, now, clientPk: client.Id, data: new()
        {
            ["client_id"] = client.ClientId,
            ["name"] = client.Name,
            ["type"] = client.Type.ToString(),
            ["auth_method"] = client.TokenEndpointAuthMethod.ToString(),
            ["grants"] = string.Join(' ', client.AllowedGrantTypes),
            ["scopes"] = string.Join(' ', client.AllowedScopes),
            ["redirect_uris"] = string.Join(' ', client.RedirectUris),
            ["audiences"] = string.Join(' ', client.AllowedAudiences),
            ["resource_audiences"] = string.Join(' ', client.ResourceAudiences),
            ["post_logout_redirect_uris"] = string.Join(' ', client.PostLogoutRedirectUris),
            ["backchannel_logout_uri"] = client.BackchannelLogoutUri ?? string.Empty,
            ["require_consent"] = client.RequireConsent ? "true" : "false",
            ["require_dpop"] = client.RequireDpop ? "true" : "false",
            ["require_par"] = client.RequirePushedAuthorizationRequests ? "true" : "false",
        });
        await _store.AddClientAsync(client, secret is null ? null : TokenHash.Compute(secret), audit, cancellationToken).ConfigureAwait(false);
        return new RegisteredClient(client, secret);
    }

    /// <summary>
    /// Gives the client a new secret. The previous one works for <paramref name="overlap"/>, so the client can change
    /// without downtime. A zero overlap ends every older secret at once, for a leaked secret (D94).
    /// </summary>
    public async Task<RotatedSecret> RotateSecretAsync(
        Guid tenantId,
        string clientId,
        TimeSpan overlap,
        string correlationId,
        CancellationToken cancellationToken)
    {
        if (overlap < TimeSpan.Zero || overlap > MaxOverlap)
        {
            throw new DomainException($"The overlap must be from 0 to {MaxOverlap.TotalDays:0} days.");
        }

        if (await _store.FindClientAsync(tenantId, clientId, cancellationToken).ConfigureAwait(false) is not { } client)
        {
            return new RotatedSecret(RotationOutcome.UnknownClient);
        }

        if (client.TokenEndpointAuthMethod != TokenEndpointAuthMethod.ClientSecretBasic)
        {
            return new RotatedSecret(RotationOutcome.ClientHasNoSecret);
        }

        var now = _time.GetUtcNow();
        var secret = NewSecret();
        var rotation = await _store.RotateSecretAsync(
            tenantId,
            client.Id,
            TokenHash.Compute(secret),
            overlap,
            now,
            result => Audit(tenantId, AuditEventTypes.ClientSecretRotated, correlationId, now, clientPk: client.Id, data: new()
            {
                ["client_id"] = client.ClientId,
                ["previous_valid_until"] = result.OldValidUntil?.ToString("O", CultureInfo.InvariantCulture) ?? "ended",
                ["ended_now"] = Text(result.EndedNow),
            }),
            cancellationToken).ConfigureAwait(false);

        return rotation.Rotated
            ? new RotatedSecret(RotationOutcome.Rotated, secret, rotation.OldValidUntil)
            : new RotatedSecret(RotationOutcome.TooManySecrets);
    }

    /// <summary>Disables a user and ends every access that the user has (D95). Returns null when the tenant has no such user.</summary>
    /// <param name="emailOrId">The email address, or the user ID (the <c>sub</c> claim).</param>
    public async Task<UserShutdown?> DisableUserAsync(Guid tenantId, string emailOrId, string correlationId, CancellationToken cancellationToken)
    {
        if (await FindUserAsync(tenantId, emailOrId, cancellationToken).ConfigureAwait(false) is not { } user)
        {
            return null;
        }

        var now = _time.GetUtcNow();
        return await _store.DisableUserAsync(
            tenantId,
            user.Id,
            now,
            result => Audit(tenantId, AuditEventTypes.UserDisabled, correlationId, now, subjectUserId: user.Id, data: new()
            {
                ["sessions_ended"] = Text(result.Sessions),
                ["families_revoked"] = Text(result.Families),
                ["codes_deleted"] = Text(result.Codes),
            }),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Enables a disabled user. The user signs in again: the old sessions and tokens stay ended. Returns null when the
    /// tenant has no such user, and false when the user was not disabled.
    /// </summary>
    /// <param name="emailOrId">The email address, or the user ID (the <c>sub</c> claim).</param>
    public async Task<bool?> EnableUserAsync(Guid tenantId, string emailOrId, string correlationId, CancellationToken cancellationToken)
    {
        if (await FindUserAsync(tenantId, emailOrId, cancellationToken).ConfigureAwait(false) is not { } user)
        {
            return null;
        }

        var audit = Audit(tenantId, AuditEventTypes.UserEnabled, correlationId, _time.GetUtcNow(), subjectUserId: user.Id);
        return await _store.EnableUserAsync(tenantId, user.Id, audit, cancellationToken).ConfigureAwait(false);
    }

    // An email address always has an at sign, so it can never look like an ID.
    private Task<User?> FindUserAsync(Guid tenantId, string emailOrId, CancellationToken cancellationToken) =>
        Guid.TryParse(emailOrId, out var id)
            ? _users.FindByIdAsync(tenantId, id, cancellationToken)
            : _users.FindByEmailAsync(tenantId, User.NormalizeEmail(emailOrId), cancellationToken);

    /// <summary>256 random bits, so a fast hash is enough at rest (D3).</summary>
    private static string NewSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static string Text(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static void CheckLength(string name, string value, int max)
    {
        if (value.Length > max)
        {
            throw new DomainException($"The {name} must have at most {max} characters.");
        }
    }

    private static AuditEvent Audit(
        Guid tenantId,
        string type,
        string correlationId,
        DateTimeOffset now,
        Guid? subjectUserId = null,
        Guid? clientPk = null,
        Dictionary<string, string>? data = null) =>
        AuditEvent.Record(
            Guid.CreateVersion7(),
            tenantId,
            type,
            correlationId,
            now,
            subjectUserId: subjectUserId,
            clientPk: clientPk,
            data: data);
}
