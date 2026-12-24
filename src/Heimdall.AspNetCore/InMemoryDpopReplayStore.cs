using System.Collections.Concurrent;

namespace Heimdall.AspNetCore;

/// <summary>The default store. It knows only the proofs that this server accepted.</summary>
internal sealed class InMemoryDpopReplayStore(TimeProvider time) : IDpopReplayStore
{
    private static readonly long PurgeInterval = TimeSpan.FromMinutes(1).Ticks;

    // The value is the end of the lifetime, in UTC ticks.
    private readonly ConcurrentDictionary<string, long> _used = new(StringComparer.Ordinal);
    private long _nextPurge;

    /// <summary>The number of proofs in memory, for the tests.</summary>
    internal int Count => _used.Count;

    public Task<bool> TryUseAsync(string proofId, TimeSpan lifetime, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().UtcTicks;
        Purge(now);
        return Task.FromResult(_used.TryAdd(proofId, now + lifetime.Ticks));
    }

    private void Purge(long now)
    {
        if (now < Interlocked.Read(ref _nextPurge))
        {
            return;
        }

        Interlocked.Exchange(ref _nextPurge, now + PurgeInterval);
        foreach (var entry in _used.Where(entry => entry.Value < now))
        {
            _used.TryRemove(entry);
        }
    }
}
