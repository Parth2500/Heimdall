using System.Globalization;
using System.Text.Json;
using System.Threading.RateLimiting;
using Heimdall.Api.Endpoints;
using Heimdall.Application.Common;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;

namespace Heimdall.Api.Hosting;

/// <summary>One sliding-window limit: <see cref="PermitLimit"/> permits in each <see cref="Window"/>.</summary>
public sealed class RateLimit
{
    public int PermitLimit { get; set; }

    public TimeSpan Window { get; set; } = TimeSpan.FromMinutes(1);
}

/// <summary>
/// Rate limits for each server (threat model, Limits and lifetimes). The counters are in memory, so with N servers a
/// caller gets up to N times each limit. That still caps the CPU and database load of each server, which is the
/// purpose. The per-account sign-in throttle is in the database, so it is exact across servers.
/// </summary>
public sealed class RateLimitOptions
{
    public const string SectionName = "Heimdall:RateLimits";

    /// <summary>Sign-in attempts for each IP. Each attempt costs one Argon2id hash, success or failure.</summary>
    public RateLimit Login { get; set; } = new() { PermitLimit = 5 };

    /// <summary>
    /// The passkey requests of one IP that check no sign-in: the start of a sign-in, and each change of passkeys. No password
    /// hash runs, but each one can read or write rows. The check of a passkey sign-in counts in <see cref="Login"/> (DR-024).
    /// </summary>
    public RateLimit Passkey { get; set; } = new() { PermitLimit = 20 };

    /// <summary>Sign-ups that one IP starts (D61). Each one can send an email, so the window is one hour.</summary>
    public RateLimit Challenge { get; set; } = new() { PermitLimit = 10, Window = TimeSpan.FromHours(1) };

    /// <summary><c>/authorize</c> requests for each IP. Each one can store an authorization request.</summary>
    public RateLimit Authorize { get; set; } = new() { PermitLimit = 120 };

    /// <summary><c>/userinfo</c> requests for each IP. A resource server or backend that calls for many users shares one IP.</summary>
    public RateLimit UserInfo { get; set; } = new() { PermitLimit = 600 };

    /// <summary><c>/userinfo</c> reads for each user of a client, counted only for a token that passed its checks (#136).</summary>
    public RateLimit UserInfoSubject { get; set; } = new() { PermitLimit = 120 };

    /// <summary>Successful <c>/introspect</c> calls for each authenticated client. A resource server calls it often.</summary>
    public RateLimit ClientIntrospection { get; set; } = new() { PermitLimit = 600 };

    /// <summary>
    /// <c>/revoke</c> requests of public clients for each IP. Every request counts: a public client proves nothing, so a
    /// budget for each client would be anyone's to use up (DR-020).
    /// </summary>
    public RateLimit PublicRevocation { get; set; } = new() { PermitLimit = 60 };

    /// <summary><c>/par</c> requests of public clients for each IP. Each one can store a row (DR-020).</summary>
    public RateLimit PublicPush { get; set; } = new() { PermitLimit = 60 };

    /// <summary>Successful <c>/revoke</c> calls for each authenticated confidential client.</summary>
    public RateLimit ClientRevocation { get; set; } = new() { PermitLimit = 300 };

    /// <summary>Failed <c>/token</c> and <c>/revoke</c> requests for each IP. A backend's normal traffic does not count.</summary>
    public RateLimit ClientFailures { get; set; } = new() { PermitLimit = 60 };

    /// <summary>
    /// Token issuances of a public client for each of its users (#153). A budget for the whole client would be one
    /// user's to use up.
    /// </summary>
    public RateLimit PublicClientUserIssuance { get; set; } = new() { PermitLimit = 30 };

    /// <summary>Successful token issuances for each authenticated client. Only the client's own successes count.</summary>
    public RateLimit ClientIssuance { get; set; } = new() { PermitLimit = 300 };

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        foreach (var (name, limit) in new[] { (nameof(Login), Login), (nameof(Passkey), Passkey), (nameof(Authorize), Authorize), (nameof(Challenge), Challenge), (nameof(UserInfo), UserInfo), (nameof(ClientFailures), ClientFailures), (nameof(ClientIssuance), ClientIssuance), (nameof(UserInfoSubject), UserInfoSubject), (nameof(ClientIntrospection), ClientIntrospection), (nameof(PublicRevocation), PublicRevocation), (nameof(ClientRevocation), ClientRevocation), (nameof(PublicPush), PublicPush), (nameof(PublicClientUserIssuance), PublicClientUserIssuance) })
        {
            if (limit.PermitLimit < 1)
            {
                errors.Add($"{name}: {nameof(RateLimit.PermitLimit)} must be at least 1.");
            }

            if (limit.Window < TimeSpan.FromSeconds(1))
            {
                errors.Add($"{name}: {nameof(RateLimit.Window)} must be at least one second.");
            }
        }

        return errors;
    }
}

/// <summary>
/// The limits that count only some requests, which the ASP.NET Core rate limiter middleware cannot do: failures for each
/// IP at /token and /revoke, successful issuances and introspections for each client, userinfo reads for each user, and sign-in
/// attempts that passed the CSRF checks. A check reads the counter without a change; a
/// record takes a permit. Two concurrent requests can pass one check together, so a limit can be exceeded by a few.
/// </summary>
internal sealed class ClientRateLimiter : IDisposable
{
    private readonly PartitionedRateLimiter<string> _failures;
    private readonly PartitionedRateLimiter<string> _issuance;
    private readonly PartitionedRateLimiter<string> _login;
    private readonly PartitionedRateLimiter<string> _challenge;
    private readonly PartitionedRateLimiter<string> _passkeys;
    private readonly PartitionedRateLimiter<string> _subjects;
    private readonly PartitionedRateLimiter<string> _introspection;
    private readonly PartitionedRateLimiter<string> _publicRevocations;
    private readonly PartitionedRateLimiter<string> _revocations;
    private readonly PartitionedRateLimiter<string> _publicPushes;
    private readonly PartitionedRateLimiter<string> _userIssuance;
    private readonly RateLimitOptions _options;

    public ClientRateLimiter(IOptions<RateLimitOptions> options)
    {
        _options = options.Value;
        _failures = Create(_options.ClientFailures);
        _issuance = Create(_options.ClientIssuance);
        _login = Create(_options.Login);
        _challenge = Create(_options.Challenge);
        _passkeys = Create(_options.Passkey);
        _subjects = Create(_options.UserInfoSubject);
        _introspection = Create(_options.ClientIntrospection);
        _publicRevocations = Create(_options.PublicRevocation);
        _revocations = Create(_options.ClientRevocation);
        _publicPushes = Create(_options.PublicPush);
        _userIssuance = Create(_options.PublicClientUserIssuance);
    }

    /// <summary>
    /// Takes one sign-in permit for this IP. Call it after the Origin, content-type, size, and antiforgery checks and
    /// before the password hash. A request that those checks refuse takes no permit, so a page on another site cannot
    /// use up the permits of a visitor (#137).
    /// </summary>
    public bool TryAcquireLogin(HttpContext context, out TimeSpan retryAfter)
    {
        using var lease = _login.AttemptAcquire(RateLimits.IpKey(context));
        retryAfter = lease.TryGetMetadata(MetadataName.RetryAfter, out var wait) ? wait : _options.Login.Window;
        return lease.IsAcquired;
    }

    /// <summary>Takes one permit of <see cref="RateLimitOptions.Passkey"/>, after the CSRF checks, as for sign-in.</summary>
    public bool TryAcquirePasskey(HttpContext context, out TimeSpan retryAfter)
    {
        using var lease = _passkeys.AttemptAcquire(RateLimits.IpKey(context));
        retryAfter = lease.TryGetMetadata(MetadataName.RetryAfter, out var wait) ? wait : _options.Passkey.Window;
        return lease.IsAcquired;
    }

    /// <summary>
    /// Takes one permit for a sign-up that this IP starts (D61). Call it after the CSRF checks, as for sign-in, so a
    /// refused cross-site request takes none.
    /// </summary>
    public bool TryAcquireChallenge(HttpContext context, out TimeSpan retryAfter)
    {
        using var lease = _challenge.AttemptAcquire(RateLimits.IpKey(context));
        retryAfter = lease.TryGetMetadata(MetadataName.RetryAfter, out var wait) ? wait : _options.Challenge.Window;
        return lease.IsAcquired;
    }

    /// <summary>True when this IP has used its failure budget. Check it first, before any database work.</summary>
    public bool IsIpBlocked(HttpContext context) => IsExhausted(_failures, RateLimits.IpKey(context));

    public void RecordFailure(HttpContext context) => _failures.AttemptAcquire(RateLimits.IpKey(context)).Dispose();

    /// <param name="clientId">The client ID from the request. Only a check: a wrong secret consumes nothing here.</param>
    public bool IsClientBlocked(Guid tenantId, string? clientId) =>
        clientId is not null && IsExhausted(_issuance, ClientKey(tenantId, clientId));

    /// <summary>Call after a successful issuance only, so no caller can use up another client's budget.</summary>
    public void RecordIssued(Guid tenantId, string clientId) => _issuance.AttemptAcquire(ClientKey(tenantId, clientId)).Dispose();

    /// <summary>
    /// Takes one <c>/userinfo</c> permit for this user of this client. Call it only with the values of a verified token,
    /// so nobody without such a token can use up the budget, and one client cannot use it up for another.
    /// </summary>
    public bool TryAcquireSubject(Guid tenantId, string clientId, Guid userId)
    {
        using var lease = _subjects.AttemptAcquire(ClientKey(tenantId, clientId) + ":" + userId.ToString("N"));
        return lease.IsAcquired;
    }

    /// <param name="clientId">The client ID from the request. Only a check, as <see cref="IsClientBlocked"/>.</param>
    public bool IsIntrospectionBlocked(Guid tenantId, string? clientId) =>
        clientId is not null && IsExhausted(_introspection, ClientKey(tenantId, clientId));

    /// <summary>Call after a successful introspection only: only a confidential client gets one (D36).</summary>
    public void RecordIntrospected(Guid tenantId, string clientId) => _introspection.AttemptAcquire(ClientKey(tenantId, clientId)).Dispose();

    /// <summary>Takes one permit for a <c>/revoke</c> request without a client credential.</summary>
    public bool TryAcquirePublicRevocation(HttpContext context)
    {
        using var lease = _publicRevocations.AttemptAcquire(RateLimits.IpKey(context));
        return lease.IsAcquired;
    }

    /// <param name="clientId">The client ID from the request. Only a check, as <see cref="IsClientBlocked"/>.</param>
    public bool IsRevocationBlocked(Guid tenantId, string? clientId) =>
        clientId is not null && IsExhausted(_revocations, ClientKey(tenantId, clientId));

    /// <summary>Call after a success with a secret or an assertion only.</summary>
    public void RecordRevoked(Guid tenantId, string clientId) => _revocations.AttemptAcquire(ClientKey(tenantId, clientId)).Dispose();

    /// <summary>
    /// Takes one issuance permit for a user of a public client. Call it only after a code or refresh token of that user
    /// matched.
    /// </summary>
    public bool TryAcquireUserIssuance(Guid tenantId, string clientId, Guid userId)
    {
        using var lease = _userIssuance.AttemptAcquire(ClientKey(tenantId, clientId) + ":" + userId.ToString("N"));
        return lease.IsAcquired;
    }

    public TimeSpan UserIssuanceWindow => _options.PublicClientUserIssuance.Window;

    /// <summary>Takes one permit for a <c>/par</c> request without a client credential.</summary>
    public bool TryAcquirePublicPush(HttpContext context)
    {
        using var lease = _publicPushes.AttemptAcquire(RateLimits.IpKey(context));
        return lease.IsAcquired;
    }

    public TimeSpan PublicPushWindow => _options.PublicPush.Window;

    public TimeSpan PublicRevocationWindow => _options.PublicRevocation.Window;

    public TimeSpan RevocationWindow => _options.ClientRevocation.Window;

    public TimeSpan SubjectWindow => _options.UserInfoSubject.Window;

    public TimeSpan IntrospectionWindow => _options.ClientIntrospection.Window;

    public TimeSpan FailureWindow => _options.ClientFailures.Window;

    public TimeSpan IssuanceWindow => _options.ClientIssuance.Window;

    public void Dispose()
    {
        _failures.Dispose();
        _issuance.Dispose();
        _login.Dispose();
        _challenge.Dispose();
        _passkeys.Dispose();
        _subjects.Dispose();
        _introspection.Dispose();
        _publicRevocations.Dispose();
        _revocations.Dispose();
        _publicPushes.Dispose();
        _userIssuance.Dispose();
    }

    private static string ClientKey(Guid tenantId, string clientId) => tenantId.ToString("N") + ":" + clientId;

    private static bool IsExhausted(PartitionedRateLimiter<string> limiter, string key) =>
        limiter.GetStatistics(key) is { CurrentAvailablePermits: <= 0 };

    private static PartitionedRateLimiter<string> Create(RateLimit limit) =>
        PartitionedRateLimiter.Create<string, string>(key => RateLimitPartition.GetSlidingWindowLimiter(key, _ => RateLimits.SlidingWindow(limit)));
}

/// <summary>Registration and shared parts of the rate limits.</summary>
internal static class RateLimits
{
    public const string AuthorizePolicy = "authorize";
    public const string UserInfoPolicy = "userinfo";

    public static IServiceCollection AddHeimdallRateLimits(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<RateLimitOptions>()
            .Bind(configuration.GetSection(RateLimitOptions.SectionName))
            .Validate(options => options.Validate().Count == 0, "Invalid settings in " + RateLimitOptions.SectionName + ".")
            .ValidateOnStart();
        services.AddSingleton<ClientRateLimiter>();

        services.AddRateLimiter(_ => { });
        services.AddOptions<RateLimiterOptions>().Configure<IOptions<RateLimitOptions>>((limiter, limits) =>
        {
            limiter.AddPolicy(AuthorizePolicy, context => RateLimitPartition.GetSlidingWindowLimiter(IpKey(context), _ => SlidingWindow(limits.Value.Authorize)));
            limiter.AddPolicy(UserInfoPolicy, context => RateLimitPartition.GetSlidingWindowLimiter(IpKey(context), _ => SlidingWindow(limits.Value.UserInfo)));
            limiter.OnRejected = (rejected, cancellationToken) =>
            {
                // A sliding window gives no retry time. The endpoint's own window is the longest wait, so it is safe.
                var policy = rejected.HttpContext.GetEndpoint()?.Metadata.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName;
                var window = policy == UserInfoPolicy ? limits.Value.UserInfo.Window : limits.Value.Authorize.Window;
                var retryAfter = rejected.Lease.TryGetMetadata(MetadataName.RetryAfter, out var wait) ? wait : window;
                return new ValueTask(WriteRejectedAsync(rejected.HttpContext, retryAfter));
            };
        });
        return services;
    }

    /// <summary>
    /// The partition key of a caller (<see cref="SourceKeys.For"/>). The address is the client's after the forwarded
    /// headers step, which trusts only configured proxies.
    /// </summary>
    public static string IpKey(HttpContext context) => SourceKeys.For(context.Connection.RemoteIpAddress);

    public static SlidingWindowRateLimiterOptions SlidingWindow(RateLimit limit) => new()
    {
        PermitLimit = limit.PermitLimit,
        Window = limit.Window,
        SegmentsPerWindow = 6,
        QueueLimit = 0,
    };

    /// <summary>
    /// 429 with <c>Retry-After</c>. The body uses <c>temporarily_unavailable</c> (RFC 6749, section 4.1.2.1), the closest
    /// OAuth error code; OAuth defines no code for rate limits. The response does not say which limit applied.
    /// </summary>
    public static Task WriteRejectedAsync(HttpContext context, TimeSpan? retryAfter)
    {
        OAuthResponses.NoStore(context.Response);
        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        if (retryAfter is { } wait)
        {
            context.Response.Headers.RetryAfter = ((long)Math.Ceiling(wait.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        }

        context.Response.ContentType = "application/json";
        return context.Response.WriteAsync(JsonSerializer.Serialize(new { error = "temporarily_unavailable" }), context.RequestAborted);
    }
}
