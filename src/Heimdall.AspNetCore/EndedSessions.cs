using Microsoft.Extensions.Caching.Distributed;

namespace Heimdall.AspNetCore;

/// <summary>
/// The Heimdall sessions that ended, by <c>sid</c>. Heimdall never uses a <c>sid</c> again after its session ended. So a
/// write is safe to repeat, and an ordinary cache is enough: this needs no atomic add, unlike <see cref="IDpopReplayStore"/>.
/// </summary>
/// <remarks>A failure of the cache is an exception, never an answer. The request then fails.</remarks>
internal sealed class EndedSessions(IDistributedCache cache)
{
    private const string Prefix = "heimdall:ended-session:";

    public Task EndAsync(string sid, TimeSpan lifetime, CancellationToken cancellationToken) =>
        cache.SetAsync(Prefix + sid, [1], new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = lifetime }, cancellationToken);

    public async Task<bool> HasEndedAsync(string sid, CancellationToken cancellationToken) =>
        await cache.GetAsync(Prefix + sid, cancellationToken).ConfigureAwait(false) is not null;
}
