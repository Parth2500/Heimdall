using System.Collections.Concurrent;

namespace Heimdall.Infrastructure.Caching;

/// <summary>
/// An in-memory cache whose entries expire after a fixed lifetime. When many requests miss the same key at the
/// same time, only one of them runs the load. A failed load is not cached.
/// </summary>
/// <remarks>
/// After the lifetime, <see cref="GetAsync"/> never returns the old value: when the load fails, it fails too. Only
/// <see cref="GetOrLastGoodAsync"/> can return the old value, up to an age that its caller sets.
/// </remarks>
internal sealed class ExpiringCache<TKey, TValue>
    where TKey : notnull
{
    /// <summary>
    /// How long <see cref="GetOrLastGoodAsync"/> waits for a load when it has an old value. A database that does not
    /// answer must not hold each caller until the connection times out.
    /// </summary>
    internal static readonly TimeSpan LoadWait = TimeSpan.FromSeconds(2);

    private readonly Func<TKey, Task<TValue>> _load;
    private readonly TimeSpan _lifetime;
    private readonly TimeProvider _time;
    private readonly Action<bool>? _onLookup;
    private readonly ConcurrentDictionary<TKey, Entry> _entries = new();

    /// <param name="load">Loads a value. It gets no cancellation token: all waiting callers share the load.</param>
    /// <param name="onLookup">Called with true for a hit and false for a miss that starts a load. For metrics.</param>
    public ExpiringCache(Func<TKey, Task<TValue>> load, TimeSpan lifetime, TimeProvider time, Action<bool>? onLookup = null)
    {
        _load = load;
        _lifetime = lifetime;
        _time = time;
        _onLookup = onLookup;
    }

    /// <summary>The value, at most one lifetime old. Throws when the load fails.</summary>
    public async ValueTask<TValue> GetAsync(TKey key, CancellationToken cancellationToken) =>
        await GetEntry(key).Load.Value.WaitAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Same as <see cref="GetAsync"/>, but when the load fails or takes longer than <see cref="LoadWait"/>, it returns the
    /// value of the last good load. That value must be younger than <paramref name="maxAge"/>. After
    /// <see cref="Invalidate"/> there is no such value.
    /// </summary>
    /// <param name="onLastGood">Called with the failure when the old value is returned. For logs.</param>
    public async ValueTask<TValue> GetOrLastGoodAsync(
        TKey key,
        TimeSpan maxAge,
        Action<Exception> onLastGood,
        CancellationToken cancellationToken)
    {
        var entry = GetEntry(key);
        if (entry.LastGood is not { } lastGood)
        {
            return await entry.Load.Value.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        try
        {
            return await entry.Load.Value.WaitAsync(LoadWait, _time, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (
            !cancellationToken.IsCancellationRequested
            && _time.GetUtcNow() < lastGood.LoadedAt + maxAge

            // An invalidation during the load also drops the old value.
            && _entries.TryGetValue(key, out var current) && ReferenceEquals(current.LastGood, lastGood))
        {
            onLastGood(exception);
            return lastGood.Value;
        }
    }

    public void Invalidate(TKey key) => _entries.TryRemove(key, out _);

    /// <summary>The usable entry of the key. When there is none, it starts a load.</summary>
    private Entry GetEntry(TKey key)
    {
        while (true)
        {
            var now = _time.GetUtcNow();
            if (_entries.TryGetValue(key, out var entry) && entry.IsUsable(now))
            {
                _onLookup?.Invoke(true);
                return entry;
            }

            // Lazy: only the caller that wins the swap below starts the load.
            var fresh = new Entry(new Lazy<Task<TValue>>(() => _load(key)), now, now + _lifetime, entry?.Good());
            var swapped = entry is null
                ? _entries.TryAdd(key, fresh)
                : _entries.TryUpdate(key, fresh, entry);
            if (swapped)
            {
                _onLookup?.Invoke(false);
                return fresh;
            }
        }
    }

    /// <param name="LoadedAt">The start of the load. The value can be this old, so its age counts from here.</param>
    private sealed record GoodValue(TValue Value, DateTimeOffset LoadedAt);

    /// <param name="LastGood">The value of the last load that succeeded before this one.</param>
    private sealed record Entry(Lazy<Task<TValue>> Load, DateTimeOffset StartedAt, DateTimeOffset ExpiresAt, GoodValue? LastGood)
    {
        /// <summary>The value for the next entry to keep: this one, or the older one when this load did not succeed.</summary>
        public GoodValue? Good() =>
            Load.IsValueCreated && Load.Value.IsCompletedSuccessfully ? new GoodValue(Load.Value.Result, StartedAt) : LastGood;

        public bool IsUsable(DateTimeOffset now) =>
            now < ExpiresAt && !(Load.IsValueCreated && (Load.Value.IsFaulted || Load.Value.IsCanceled));
    }
}
