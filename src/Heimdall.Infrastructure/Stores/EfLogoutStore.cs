using Heimdall.Application.Logout;
using Heimdall.Domain.Common;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Heimdall.Infrastructure.Stores;

internal sealed class EfLogoutStore : ILogoutStore
{
    private readonly HeimdallDbContext _db;

    public EfLogoutStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public async Task<SessionEnd> EndSessionAsync(
        Guid tenantId,
        TokenHash sessionIdHash,
        string sid,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var hash = sessionIdHash.ToArray();
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            // docs/schema-design.md, "End a session". The conditional update is the lock: a concurrent sign-out of the
            // same session waits on the row, then matches no row and changes nothing.
            var ended = await _db.Database.SqlQuery<Guid>(
                $"""
                UPDATE sessions SET revoked_at = {now}
                WHERE  tenant_id = {tenantId} AND id_hash = {hash} AND revoked_at IS NULL
                RETURNING user_id AS value
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            if (ended is not [var userId])
            {
                return SessionEnd.None;
            }

            // The codes go before the families, as in EfConsentStore.RevokeAsync: a redemption at the same time either
            // finds no code, or its new family is visible to the family statement below. The user_id has the index.
            await _db.Database.ExecuteSqlAsync(
                $"DELETE FROM authorization_codes WHERE tenant_id = {tenantId} AND user_id = {userId} AND sid = {sid} AND family_id IS NULL",
                cancellationToken).ConfigureAwait(false);

            // D33: every family of this sign-in, also with offline_access. A family that a reuse revoked keeps its reason.
            var families = await _db.Database.SqlQuery<RevokedFamily>(
                $"""
                UPDATE token_families SET revoked_at = {now}, revoked_reason = 'user_logout'
                WHERE  tenant_id = {tenantId} AND sid = {sid} AND revoked_at IS NULL
                RETURNING id AS family_id, client_pk, user_id
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            // D34: one delivery for each client that got tokens in this session, revoked families included, because the
            // client can still hold a session of its own. A redeemed code always has a family, so families are enough.
            var queued = await _db.Database.SqlQuery<Guid>(
                $"""
                INSERT INTO backchannel_logouts (id, tenant_id, client_pk, user_id, sid, created_at, attempts, next_attempt_at)
                SELECT gen_random_uuid(), f.tenant_id, f.client_pk, f.user_id, f.sid, {now}, 0, {now}
                FROM   (SELECT DISTINCT tenant_id, client_pk, user_id, sid
                        FROM   token_families
                        WHERE  tenant_id = {tenantId} AND sid = {sid}) AS f
                JOIN   clients AS c ON c.tenant_id = f.tenant_id AND c.id = f.client_pk
                WHERE  c.backchannel_logout_uri IS NOT NULL
                RETURNING client_pk AS value
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return new SessionEnd(true, families, queued);
        }
    }

    public async Task<UserSessionsEnd> EndSessionsOfUserAsync(
        Guid tenantId,
        Guid userId,
        string? keepSid,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            // docs/schema-design.md, "End every session of a user". The user row is the lock, as in the password reset and
            // DisableUserAsync, so two of these transactions never lock the session rows in a different order. NO KEY: a
            // redemption at the same time inserts a family that references the user, and it must not wait for this one.
            await _db.Database.ExecuteSqlAsync(
                $"SELECT 1 FROM users WHERE tenant_id = {tenantId} AND id = {userId} FOR NO KEY UPDATE",
                cancellationToken).ConfigureAwait(false);

            // With no session to keep, the test for NULL also ends the rows with no sid, which are not distinct from NULL.
            var sessions = await _db.Database.SqlQuery<EndedSession>(
                $"""
                UPDATE sessions SET revoked_at = {now}
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND ({keepSid}::text IS NULL OR sid IS DISTINCT FROM {keepSid}) AND revoked_at IS NULL
                RETURNING id_hash, sid
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            // The codes go before the families, for the reason in EndSessionAsync.
            await _db.Database.ExecuteSqlAsync(
                $"""
                DELETE FROM authorization_codes
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND ({keepSid}::text IS NULL OR sid IS DISTINCT FROM {keepSid}) AND family_id IS NULL
                """,
                cancellationToken).ConfigureAwait(false);

            // By user, not by the sessions above: a refresh token outlives the session of its sign-in (D99).
            var families = await _db.Database.SqlQuery<EndedFamily>(
                $"""
                UPDATE token_families SET revoked_at = {now}, revoked_reason = 'user_logout'
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND ({keepSid}::text IS NULL OR sid IS DISTINCT FROM {keepSid}) AND revoked_at IS NULL
                RETURNING id AS family_id, client_pk, sid
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            // D34: one delivery for each client and sign-in that ended here. An older sign-in, which ended before, already
            // had its delivery, so a second call queues nothing.
            var sids = sessions.Select(s => s.Sid).Concat(families.Select(f => f.Sid).OfType<string>()).Distinct().ToArray();
            var queued = await _db.Database.SqlQuery<string>(
                $"""
                INSERT INTO backchannel_logouts (id, tenant_id, client_pk, user_id, sid, created_at, attempts, next_attempt_at)
                SELECT gen_random_uuid(), f.tenant_id, f.client_pk, f.user_id, f.sid, {now}, 0, {now}
                FROM   (SELECT DISTINCT tenant_id, client_pk, user_id, sid
                        FROM   token_families
                        WHERE  tenant_id = {tenantId} AND user_id = {userId} AND sid = ANY({sids})) AS f
                JOIN   clients AS c ON c.tenant_id = f.tenant_id AND c.id = f.client_pk
                WHERE  c.backchannel_logout_uri IS NOT NULL
                RETURNING sid AS value
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return new UserSessionsEnd(sessions, families, queued);
        }
    }
}
