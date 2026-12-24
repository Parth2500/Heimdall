using Heimdall.Application.Common;
using Heimdall.Application.Logout;
using Heimdall.Domain.Sessions;

namespace Heimdall.Application.Sessions;

/// <summary>One live session of a user, for the page /account/sessions (D98).</summary>
/// <param name="Current">True for the session of the browser that asks.</param>
public sealed record UserSession(string Sid, bool Current, string? Device, SignInMethod Method, DateTimeOffset AuthTime, DateTimeOffset LastSeenAt);

/// <summary>The sessions of one signed-in account of the browser.</summary>
/// <param name="AppsFromEarlierSignIns">
/// How many sign-ins are over here while an app still holds a refresh token from them (D99).
/// </param>
public sealed record AccountSessions(string Sid, string Email, IReadOnlyList<UserSession> Sessions, int AppsFromEarlierSignIns);

/// <summary>A user lists their sessions on every device, and ends one, all others, or all (D98 to D100).</summary>
public sealed class SessionManagement
{
    private readonly SessionService _browser;
    private readonly ISessionStore _sessions;
    private readonly LogoutService _logout;
    private readonly TimeProvider _time;

    public SessionManagement(SessionService browser, ISessionStore sessions, LogoutService logout, TimeProvider time)
    {
        _browser = browser;
        _sessions = sessions;
        _logout = logout;
        _time = time;
    }

    /// <summary>The live sessions of each signed-in account of this browser, latest activity first.</summary>
    public async Task<IReadOnlyList<AccountSessions>> ListAsync(RequestContext context, string? cookie, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var accounts = (await _browser.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false)).Where(l => l.Live).ToList();
        if (accounts.Count == 0)
        {
            return [];
        }

        var now = _time.GetUtcNow();
        Guid[] userIds = [.. accounts.Select(a => a.User.Id)];
        var sessions = await _sessions.ListOfUsersAsync(context.Tenant.Id, userIds, now, cancellationToken).ConfigureAwait(false);
        var apps = await _sessions.ListAppSignInsAsync(context.Tenant.Id, userIds, now, cancellationToken).ConfigureAwait(false);

        return [.. accounts.Select(account =>
        {
            var live = sessions.Where(s => IsLive(context, s, account, now)).ToList();
            return new AccountSessions(
                account.Session.Sid,
                account.User.Email,
                [.. live.Select(s => new UserSession(s.Sid, s.Sid == account.Session.Sid, s.Device, s.Method, s.AuthTime, s.LastSeenAt))],
                apps.Count(a => a.UserId == account.User.Id && live.All(s => s.Sid != a.Sid)));
        })];
    }

    /// <summary>
    /// Ends one live session of the account that <paramref name="sid"/> names in this browser. False when this browser has
    /// no such live account, or when <paramref name="endSid"/> is no live session of the same user. A <c>sid</c> is not a
    /// secret (D29), so the session must belong to the user whom the cookie proves (D100).
    /// </summary>
    public async Task<bool> EndAsync(RequestContext context, string? cookie, string? sid, string? endSid, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (await FindAccountAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false) is not { } account)
        {
            return false;
        }

        var now = _time.GetUtcNow();
        var sessions = await _sessions.ListOfUsersAsync(context.Tenant.Id, [account.User.Id], now, cancellationToken).ConfigureAwait(false);
        if (sessions.FirstOrDefault(s => s.Sid == endSid && IsLive(context, s, account, now)) is not { } target)
        {
            return false;
        }

        await _logout.EndFromAnotherAsync(context, target, account.Session.Sid, cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Ends every session of the account, and the tokens of every sign-in, also of those that are over here (D99). With
    /// <paramref name="keepCurrent"/>, the session of this browser and its apps stay. False when this browser has no live
    /// account with this <c>sid</c>.
    /// </summary>
    public async Task<bool> EndAllAsync(RequestContext context, string? cookie, string? sid, bool keepCurrent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (await FindAccountAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false) is not { } account)
        {
            return false;
        }

        var current = account.Session.Sid;
        await _logout.EndEverywhereAsync(context, account.User.Id, keepCurrent ? current : null, current, cancellationToken).ConfigureAwait(false);
        return true;
    }

    private async Task<ListedSession?> FindAccountAsync(RequestContext context, string? cookie, string? sid, CancellationToken cancellationToken) =>
        (await _browser.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(l => l.Live && string.Equals(l.Session.Sid, sid, StringComparison.Ordinal));

    // IsValid also checks that the session belongs to the user of the account.
    private static bool IsLive(RequestContext context, Session session, ListedSession account, DateTimeOffset now) =>
        session.IsValid(context.Tenant.Id, account.User, context.Tenant.Settings.SessionIdle, now);
}
