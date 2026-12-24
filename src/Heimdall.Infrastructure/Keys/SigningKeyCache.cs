using Heimdall.Application.Keys;
using Heimdall.Domain.Keys;
using Heimdall.Infrastructure.Caching;
using Heimdall.Infrastructure.Persistence;
using Heimdall.Infrastructure.Telemetry;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Heimdall.Infrastructure.Keys;

/// <summary>
/// The key set of each tenant, in memory for <see cref="SigningKeyOptions.ServerCacheLifetime"/>. The signer and the
/// JWKS read it, so neither a token request nor a JWKS request reads <c>signing_keys</c>.
/// </summary>
/// <remarks>
/// A key change on this server invalidates the entry at once. A key change on another server reaches this server
/// when the entry expires. <see cref="SigningKeyOptions.PublishWait"/> includes this delay.
/// When the entry expires and the database does not answer, signing and token checks fail. Only the JWKS keeps the last
/// good keys, up to <see cref="SigningKeyOptions.LastGoodLimit"/> (D96).
/// </remarks>
internal sealed partial class SigningKeyCache : ISigningKeyCache
{
    private readonly IServiceScopeFactory _scopes;
    private readonly TimeProvider _time;
    private readonly TimeSpan _lastGoodLimit;
    private readonly ILogger<SigningKeyCache> _logger;
    private readonly ExpiringCache<Guid, TenantKeySet> _cache;

    public SigningKeyCache(IServiceScopeFactory scopes, SigningKeyOptions options, TimeProvider time, HeimdallMetrics metrics, ILogger<SigningKeyCache> logger)
    {
        _scopes = scopes;
        _time = time;
        _lastGoodLimit = options.LastGoodLimit;
        _logger = logger;
        _cache = new ExpiringCache<Guid, TenantKeySet>(LoadAsync, options.ServerCacheLifetime, time, hit => metrics.CacheLookup("signing_keys", hit));
    }

    public async ValueTask<ActiveSigningKey?> GetActiveKeyAsync(Guid tenantId, CancellationToken cancellationToken) =>
        (await _cache.GetAsync(tenantId, cancellationToken).ConfigureAwait(false)).Active;

    public async ValueTask<IReadOnlyList<RsaPublicJwk>> GetPublishedKeysAsync(Guid tenantId, CancellationToken cancellationToken) =>
        PublishedNow(await _cache.GetAsync(tenantId, cancellationToken).ConfigureAwait(false));

    public async ValueTask<IReadOnlyList<RsaPublicJwk>> GetPublishedKeysOrLastGoodAsync(Guid tenantId, CancellationToken cancellationToken) =>
        PublishedNow(await _cache
            .GetOrLastGoodAsync(tenantId, _lastGoodLimit, exception => LogLastGood(_logger, exception, tenantId), cancellationToken)
            .ConfigureAwait(false));

    public void Invalidate(Guid tenantId) => _cache.Invalidate(tenantId);

    private List<RsaPublicJwk> PublishedNow(TenantKeySet set)
    {
        // A retired key leaves the JWKS at remove_after. The check runs on each read, not only on each load.
        var now = _time.GetUtcNow();
        return set.Published
            .Where(k => k.RemoveAfter is not { } removeAfter || now < removeAfter)
            .Select(k => k.Jwk)
            .ToList();
    }

    private async Task<TenantKeySet> LoadAsync(Guid tenantId)
    {
        var scope = _scopes.CreateAsyncScope();
        await using (scope.ConfigureAwait(false))
        {
            scope.ServiceProvider.GetRequiredService<TenantScope>().Set(tenantId);
            var db = scope.ServiceProvider.GetRequiredService<HeimdallDbContext>();

            var now = _time.GetUtcNow();
            var keys = await db.SigningKeys
                .AsNoTracking()
                .Where(k => k.TenantId == tenantId)
                .ToListAsync(CancellationToken.None)
                .ConfigureAwait(false);

            var active = keys.SingleOrDefault(k => k.CanSign);
            var published = keys
                .Where(k => k.IsPublished(now))
                .OrderBy(k => k.PublishedAt)
                .Select(k => new PublishedKey(RsaPublicJwk.FromJson(k.PublicJwk), k.Status == SigningKeyStatus.Retired ? k.RemoveAfter : null))
                .ToList();

            return new TenantKeySet(active is null ? null : new ActiveSigningKey(active.Kid, active.PrivateKeyRef), published);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The signing keys of tenant {TenantId} did not load. The JWKS serves the last good keys.")]
    private static partial void LogLastGood(ILogger logger, Exception exception, Guid tenantId);

    private sealed record PublishedKey(RsaPublicJwk Jwk, DateTimeOffset? RemoveAfter);

    private sealed record TenantKeySet(ActiveSigningKey? Active, IReadOnlyList<PublishedKey> Published);
}
