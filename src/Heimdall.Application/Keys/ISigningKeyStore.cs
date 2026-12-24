using Heimdall.Domain.Keys;

namespace Heimdall.Application.Keys;

/// <summary>The <c>signing_keys</c> rows of one tenant. Key material is in <see cref="IKeyMaterialStore"/>.</summary>
public interface ISigningKeyStore
{
    /// <summary>All keys of the tenant, tracked for change.</summary>
    Task<IReadOnlyList<SigningKey>> ListAsync(Guid tenantId, CancellationToken cancellationToken);

    /// <summary>
    /// The tenants whose keys need work: no active or pending key, a pending key ready to activate with no active key,
    /// or an active key that signs since <paramref name="activeSigningSince"/> or earlier. This is a platform query
    /// across tenants, for the key job only.
    /// </summary>
    Task<IReadOnlyList<Guid>> ListTenantsNeedingKeyWorkAsync(
        DateTimeOffset now,
        DateTimeOffset activeSigningSince,
        CancellationToken cancellationToken);

    void Add(SigningKey key);

    /// <summary>
    /// Saves the changes. The database allows one active key and one pending key for each tenant, and a status
    /// change succeeds only from the status that was read. When a concurrent caller changed the keys first, this
    /// throws <see cref="Common.ConcurrentUpdateException"/> and saves nothing.
    /// </summary>
    Task SaveChangesAsync(CancellationToken cancellationToken);
}

/// <param name="Kid">The key identifier for the JWT header.</param>
/// <param name="PrivateKeyRef">The reference that <see cref="IKeyMaterialStore"/> signs with.</param>
public sealed record ActiveSigningKey(string Kid, string PrivateKeyRef);

/// <summary>
/// The key set of each tenant, in memory. The signer and the JWKS read it, so they do not read the database
/// for each request.
/// </summary>
public interface ISigningKeyCache
{
    /// <summary>The key that signs new tokens, or null when the tenant has no active key.</summary>
    ValueTask<ActiveSigningKey?> GetActiveKeyAsync(Guid tenantId, CancellationToken cancellationToken);

    /// <summary>The public keys that belong in the tenant's JWKS now: pending, active, and retired before removal.</summary>
    ValueTask<IReadOnlyList<RsaPublicJwk>> GetPublishedKeysAsync(Guid tenantId, CancellationToken cancellationToken);

    /// <summary>
    /// Same as <see cref="GetPublishedKeysAsync"/>, but when the keys do not load, it returns the last good ones, up to
    /// <see cref="SigningKeyOptions.LastGoodLimit"/> (D95). Only the JWKS uses it. Heimdall's own token checks do not.
    /// </summary>
    ValueTask<IReadOnlyList<RsaPublicJwk>> GetPublishedKeysOrLastGoodAsync(Guid tenantId, CancellationToken cancellationToken);

    /// <summary>
    /// Drops the tenant's key set on this server, and its last good keys too. The next read loads the set again.
    /// </summary>
    void Invalidate(Guid tenantId);
}
