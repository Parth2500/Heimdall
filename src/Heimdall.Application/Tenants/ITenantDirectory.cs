using Heimdall.Domain.Tenants;

namespace Heimdall.Application.Tenants;

/// <summary>
/// Finds the tenant of a request from its host name (D21). The implementation holds every host in memory, so a
/// request for an unknown host never reaches the database.
/// </summary>
public interface ITenantDirectory
{
    /// <summary>The tenant for a normalized host (lowercase, no port), or null.</summary>
    /// <remarks>Treat the returned tenant as read-only. Other requests share the same instance.</remarks>
    ValueTask<Tenant?> FindByHostAsync(string host, CancellationToken cancellationToken);

    /// <summary>
    /// Same as <see cref="FindByHostAsync"/>, but when the tenants do not load, it uses the last good ones, up to
    /// <see cref="Keys.SigningKeyOptions.LastGoodLimit"/> (D96). Only discovery and the JWKS use it.
    /// </summary>
    ValueTask<Tenant?> FindByHostOrLastGoodAsync(string host, CancellationToken cancellationToken);

    /// <summary>Drops the host map on this server. The next lookup loads it again.</summary>
    void Invalidate();
}
