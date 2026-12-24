namespace Heimdall.AspNetCore;

/// <summary>
/// Remembers each used DPoP proof until it is too old to work (RFC 9449, section 11.1). The default store is in the
/// memory of one server. An API on more than one server registers its own store in the service collection, with any
/// lifetime, so that a proof works once on all servers together.
/// </summary>
public interface IDpopReplayStore
{
    /// <summary>
    /// Adds the proof in one atomic operation, for example <c>SET NX</c> in Redis or <c>INSERT ... ON CONFLICT DO
    /// NOTHING</c> in PostgreSQL. A read before the write lets two servers accept the same proof.
    /// <c>IDistributedCache</c> has no atomic add, so it cannot do this.
    /// </summary>
    /// <param name="proofId">A hash of the key and the <c>jti</c> of the proof: 43 base64url characters, case-sensitive.</param>
    /// <param name="lifetime">How long the store must keep the proof, at least.</param>
    /// <param name="cancellationToken">Canceled when the client closes the request.</param>
    /// <returns>
    /// True when the proof is new. False when the store already has it. Throw when the store cannot answer: the request
    /// then fails with an unhandled exception that carries yours. Never return true in that case.
    /// </returns>
    Task<bool> TryUseAsync(string proofId, TimeSpan lifetime, CancellationToken cancellationToken);
}
