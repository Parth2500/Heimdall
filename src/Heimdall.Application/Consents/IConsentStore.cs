using Heimdall.Domain.Consents;

namespace Heimdall.Application.Consents;

/// <summary>The <c>consents</c> table of one tenant (D68). The statements are in docs/schema-design.md.</summary>
public interface IConsentStore
{
    /// <summary>The consent of this user for this client, tracked for change, or null. A revoked consent is returned too.</summary>
    Task<Consent?> FindAsync(Guid tenantId, Guid userId, Guid clientPk, CancellationToken cancellationToken);

    void Add(Consent consent);

    /// <summary>Saves the changes. A second consent for the same user and client throws a ConcurrentUpdateException (D76).</summary>
    Task SaveChangesAsync(CancellationToken cancellationToken);
}
