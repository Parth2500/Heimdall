using Heimdall.Domain.Common;

namespace Heimdall.Application.Logout;

/// <summary>A family that a sign-out revoked, for the audit log.</summary>
public sealed record RevokedFamily(Guid FamilyId, Guid ClientPk, Guid UserId);

/// <param name="Ended">True when this call ended the session. False when it was already ended, so nothing changed.</param>
/// <param name="Families">The families that this call revoked.</param>
/// <param name="QueuedClients">The clients that get a back-channel logout (D34).</param>
public sealed record SessionEnd(bool Ended, IReadOnlyList<RevokedFamily> Families, IReadOnlyList<Guid> QueuedClients)
{
    public static SessionEnd None { get; } = new(false, [], []);
}

/// <summary>A session that <see cref="ILogoutStore.EndSessionsOfUserAsync"/> ended.</summary>
public sealed record EndedSession(byte[] IdHash, string Sid);

/// <summary>A family that it revoked, with the <c>sid</c> of its sign-in.</summary>
public sealed record EndedFamily(Guid FamilyId, Guid ClientPk, string? Sid);

/// <param name="Sessions">The sessions that this call ended.</param>
/// <param name="Families">The families that this call revoked, also those of sign-ins whose session was over before.</param>
/// <param name="QueuedSids">One entry for each queued back-channel logout: the <c>sid</c> that it names (D34).</param>
public sealed record UserSessionsEnd(IReadOnlyList<EndedSession> Sessions, IReadOnlyList<EndedFamily> Families, IReadOnlyList<string> QueuedSids);

/// <summary>The sign-out transactions (D33, D99). The statements are in docs/schema-design.md, "End a session" and "End every session of a user".</summary>
public interface ILogoutStore
{
    /// <summary>
    /// One transaction: sets <c>revoked_at</c> on the session when it is not yet set, deletes its unredeemed codes, revokes every unrevoked family with
    /// its <c>sid</c> (reason <c>user_logout</c>), and queues one back-channel logout for each client with a family of
    /// that <c>sid</c> and a registered <c>backchannel_logout_uri</c>. When the session update matches no row, another
    /// request ended it first, and this call changes nothing.
    /// </summary>
    Task<SessionEnd> EndSessionAsync(Guid tenantId, TokenHash sessionIdHash, string sid, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>
    /// One transaction for every sign-in of the user (D99): ends the sessions, deletes the unredeemed codes, revokes the
    /// families (reason <c>user_logout</c>), and queues the back-channel logouts. It also revokes the families of
    /// sign-ins whose session is over or purged. With <paramref name="keepSid"/>, everything of that sign-in stays.
    /// A second call finds nothing to end and queues nothing.
    /// </summary>
    Task<UserSessionsEnd> EndSessionsOfUserAsync(Guid tenantId, Guid userId, string? keepSid, DateTimeOffset now, CancellationToken cancellationToken);
}
