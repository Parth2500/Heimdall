using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Passkeys;

/// <summary>The passkeys of the request's tenant.</summary>
public interface IPasskeyStore
{
    void Add(Passkey passkey);

    /// <summary>
    /// Saves only while the session is live, and locks the session row until the commit. A password reset therefore either
    /// stops the save or removes the saved passkey (D88). False when the session ended.
    /// </summary>
    /// <exception cref="Common.ConcurrentUpdateException">The tenant already has this credential ID.</exception>
    Task<bool> TrySaveAsync(Guid tenantId, TokenHash sessionHash, CancellationToken cancellationToken);

    /// <summary>The oldest first.</summary>
    Task<IReadOnlyList<Passkey>> ListAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken);

    Task<Passkey?> FindByCredentialIdAsync(Guid tenantId, byte[] credentialId, CancellationToken cancellationToken);

    /// <summary>
    /// Records a sign-in in one statement. False when the counter did not rise from a value above zero (D87), or when the
    /// passkey is gone.
    /// </summary>
    Task<bool> TryRecordUseAsync(Guid tenantId, Guid passkeyId, uint signCount, bool backedUp, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>Removes and saves, together with the pending changes of the request. False when this user has no such passkey.</summary>
    Task<bool> RemoveAsync(Guid tenantId, Guid userId, Guid passkeyId, CancellationToken cancellationToken);
}
