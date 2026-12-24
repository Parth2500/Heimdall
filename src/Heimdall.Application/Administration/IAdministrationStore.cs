using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Administration;

/// <param name="Rotated">False when the client already has two valid secrets and the overlap is not zero. Then nothing changed.</param>
/// <param name="EndedNow">The number of older secrets that this call revoked.</param>
/// <param name="OldValidUntil">When the previous secret stops working, or null when no older secret is valid.</param>
public sealed record SecretRotation(bool Rotated, int EndedNow, DateTimeOffset? OldValidUntil);

/// <param name="Sessions">The number of sessions that this call ended.</param>
/// <param name="Families">The number of token families that this call revoked.</param>
/// <param name="Codes">The number of unredeemed authorization codes that this call deleted.</param>
public sealed record UserShutdown(int Sessions, int Families, int Codes);

/// <summary>
/// The changes of an operator (D92 to D95, D104). Each method saves the change and its audit event in one transaction, so there
/// is never a change without a record. The statements are in docs/schema-design.md.
/// </summary>
public interface IAdministrationStore
{
    /// <summary>The tenant with this host, or null. Nothing is tracked.</summary>
    Task<Tenant?> FindTenantAsync(string host, CancellationToken cancellationToken);

    /// <exception cref="Common.ConcurrentUpdateException">A tenant with this host exists.</exception>
    Task AddTenantAsync(Tenant tenant, AuditEvent auditEvent, CancellationToken cancellationToken);

    /// <summary>Opens or closes sign-up (D63). Returns false when it already has this value. Then nothing changed.</summary>
    Task<bool> SetRegistrationAsync(Guid tenantId, bool open, AuditEvent auditEvent, CancellationToken cancellationToken);

    /// <exception cref="Common.ConcurrentUpdateException">The tenant has a user with this email address.</exception>
    Task AddUserAsync(User user, AuditEvent auditEvent, CancellationToken cancellationToken);

    /// <summary>The client with this <c>client_id</c> from the database, not from the cache, or null.</summary>
    Task<Client?> FindClientAsync(Guid tenantId, string clientId, CancellationToken cancellationToken);

    /// <param name="secretHash">The hash of the first secret, or null for a client that has none.</param>
    /// <exception cref="Common.ConcurrentUpdateException">The tenant has a client with this <c>client_id</c>.</exception>
    Task AddClientAsync(Client client, TokenHash? secretHash, AuditEvent auditEvent, CancellationToken cancellationToken);

    /// <summary>
    /// Adds a secret and ends the older one after <paramref name="overlap"/> (D94). It locks the client row first, so two
    /// rotations at the same time cannot leave three valid secrets. A zero overlap revokes every older secret at once.
    /// </summary>
    Task<SecretRotation> RotateSecretAsync(
        Guid tenantId,
        Guid clientPk,
        TokenHash secretHash,
        TimeSpan overlap,
        DateTimeOffset now,
        Func<SecretRotation, AuditEvent> audit,
        CancellationToken cancellationToken);

    /// <summary>
    /// Disables the user, ends every session, revokes every token family (reason <c>user_disabled</c>), deletes every
    /// unredeemed code, and queues the back-channel logouts (D95). It runs all steps for a disabled user too, so an
    /// operator can repeat it.
    /// </summary>
    Task<UserShutdown> DisableUserAsync(
        Guid tenantId,
        Guid userId,
        DateTimeOffset now,
        Func<UserShutdown, AuditEvent> audit,
        CancellationToken cancellationToken);

    /// <summary>Enables a disabled user. Returns false when the user is not disabled. Then nothing changed.</summary>
    Task<bool> EnableUserAsync(Guid tenantId, Guid userId, AuditEvent auditEvent, CancellationToken cancellationToken);
}
