using Heimdall.Domain.Consents;

namespace Heimdall.Application.Consents;

/// <param name="Revoked">True when this call revoked an active consent. False when none was active, so nothing changed.</param>
/// <param name="Families">The number of token families that this call revoked.</param>
/// <param name="Codes">The number of unredeemed authorization codes that this call deleted.</param>
public sealed record ConsentRevocation(bool Revoked, int Families, int Codes)
{
    public static ConsentRevocation None { get; } = new(false, 0, 0);
}

/// <summary>The <c>consents</c> table of one tenant (D68). The statements are in docs/schema-design.md.</summary>
public interface IConsentStore
{
    /// <summary>The consent of this user for this client, tracked for change, or null. A revoked consent is returned too.</summary>
    Task<Consent?> FindAsync(Guid tenantId, Guid userId, Guid clientPk, CancellationToken cancellationToken);

    /// <summary>The active consents of these users, newest first. Nothing is tracked. One query.</summary>
    Task<IReadOnlyList<Consent>> ListActiveAsync(Guid tenantId, IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken);

    void Add(Consent consent);

    /// <summary>
    /// D71, one transaction: sets <c>revoked_at</c> on the active consent, revokes every unrevoked family of the user and
    /// client (reason <c>consent_removed</c>), and deletes every unredeemed code of the user and client. The conditional
    /// update on the consent is the lock, so a second call at the same time matches no row and changes nothing. The
    /// Heimdall session and other clients stay as they are.
    /// </summary>
    Task<ConsentRevocation> RevokeAsync(Guid tenantId, Guid userId, Guid clientPk, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>Saves the changes. A second consent for the same user and client throws a ConcurrentUpdateException (D76).</summary>
    Task SaveChangesAsync(CancellationToken cancellationToken);
}
