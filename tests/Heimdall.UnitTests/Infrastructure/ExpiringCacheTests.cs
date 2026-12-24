using Heimdall.Infrastructure.Caching;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Infrastructure;

/// <summary>The in-memory cache of tenants, clients, and signing keys, when a load fails or does not end (D95).</summary>
public sealed class ExpiringCacheTests
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan MaxAge = TimeSpan.FromHours(1);

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero));
    private readonly List<Exception> _failures = [];
    private readonly ExpiringCache<string, int> _cache;
    private Func<Task<int>> _load = () => Task.FromResult(1);
    private int _loads;

    public ExpiringCacheTests()
    {
        _cache = new ExpiringCache<string, int>(
            _ =>
            {
                _loads++;
                return _load();
            },
            Lifetime,
            _time);
    }

    private static Task<int> Fail() => Task.FromException<int>(new InvalidOperationException("no database"));

    private Task<int> GetAsync() => _cache.GetAsync("key", CancellationToken.None).AsTask();

    private Task<int> GetOrLastGoodAsync(CancellationToken cancellationToken = default) =>
        _cache.GetOrLastGoodAsync("key", MaxAge, _failures.Add, cancellationToken).AsTask();

    [Fact]
    public async Task Value_is_loaded_once_for_each_lifetime()
    {
        await GetAsync();
        _time.Advance(Lifetime - TimeSpan.FromTicks(1));
        await GetOrLastGoodAsync();
        Assert.Equal(1, _loads);

        _time.Advance(TimeSpan.FromTicks(1));
        await GetAsync();
        Assert.Equal(2, _loads);
    }

    [Fact]
    public async Task Get_fails_when_the_load_fails_and_the_next_call_loads_again()
    {
        await GetAsync();
        _time.Advance(Lifetime);
        _load = Fail;
        await Assert.ThrowsAsync<InvalidOperationException>(GetAsync);

        _load = () => Task.FromResult(2);
        Assert.Equal(2, await GetAsync());
    }

    [Fact]
    public async Task Last_good_value_survives_several_failed_loads_up_to_its_maximum_age()
    {
        await GetAsync();
        _load = Fail;

        _time.Advance(Lifetime);
        Assert.Equal(1, await GetOrLastGoodAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(GetAsync);
        _time.Advance(MaxAge - Lifetime - TimeSpan.FromTicks(1));
        Assert.Equal(1, await GetOrLastGoodAsync());
        Assert.Equal(2, _failures.Count);

        // The age counts from the good load. The failed loads do not extend it.
        _time.Advance(TimeSpan.FromTicks(1));
        await Assert.ThrowsAsync<InvalidOperationException>(() => GetOrLastGoodAsync());
    }

    [Fact]
    public async Task New_value_replaces_the_last_good_one()
    {
        await GetAsync();
        _time.Advance(Lifetime);
        _load = () => Task.FromResult(2);
        Assert.Equal(2, await GetOrLastGoodAsync());

        _time.Advance(Lifetime);
        _load = Fail;
        Assert.Equal(2, await GetOrLastGoodAsync());
    }

    [Fact]
    public async Task First_load_that_fails_has_no_last_good_value()
    {
        _load = Fail;
        await Assert.ThrowsAsync<InvalidOperationException>(() => GetOrLastGoodAsync());
        Assert.Empty(_failures);
    }

    [Fact]
    public async Task Invalidation_drops_the_last_good_value()
    {
        // A key that remove-key takes out on this server must not come back during an outage.
        await GetAsync();
        _cache.Invalidate("key");
        _load = Fail;
        await Assert.ThrowsAsync<InvalidOperationException>(() => GetOrLastGoodAsync());
    }

    [Fact]
    public async Task Invalidation_during_a_load_drops_the_last_good_value()
    {
        await GetAsync();
        _time.Advance(Lifetime);
        var load = new TaskCompletionSource<int>();
        _load = () => load.Task;
        var read = GetOrLastGoodAsync();

        _cache.Invalidate("key");
        load.SetException(new InvalidOperationException("no database"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => read);
    }

    [Fact]
    public async Task Load_that_does_not_end_gives_the_last_good_value_after_the_wait()
    {
        await GetAsync();
        _time.Advance(Lifetime);
        var load = new TaskCompletionSource<int>();
        _load = () => load.Task;

        var lastGood = GetOrLastGoodAsync();
        var strict = GetAsync();
        _time.Advance(ExpiringCache<string, int>.LoadWait - TimeSpan.FromTicks(1));
        Assert.False(lastGood.IsCompleted);
        _time.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(1, await lastGood);
        Assert.IsType<TimeoutException>(Assert.Single(_failures));
        Assert.False(strict.IsCompleted);

        // Both callers shared one load, and its value counts when it arrives.
        load.SetResult(2);
        Assert.Equal(2, await strict);
        Assert.Equal(2, await GetOrLastGoodAsync());
        Assert.Equal(2, _loads);
    }

    [Fact]
    public async Task Caller_that_stops_waiting_gets_no_value()
    {
        await GetAsync();
        _time.Advance(Lifetime);
        _load = () => new TaskCompletionSource<int>().Task;
        using var stop = new CancellationTokenSource();
        var read = GetOrLastGoodAsync(stop.Token);

        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);
        Assert.Empty(_failures);
    }
}
