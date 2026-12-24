using Heimdall.Application.Logout;
using Heimdall.Application.Registration;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Heimdall.Infrastructure.Stores;

internal sealed class EfPasswordResetStore : IPasswordResetStore
{
    private readonly HeimdallDbContext _db;

    public EfPasswordResetStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public Task<PasswordReset> ResetAsync(Guid tenantId, Guid userId, string newPasswordHash, DateTimeOffset now, CancellationToken cancellationToken) =>
        SetPasswordAsync(tenantId, userId, verifiedHash: null, newPasswordHash, now, cancellationToken);

    public Task<PasswordReset> ChangeAsync(Guid tenantId, Guid userId, string verifiedHash, string newPasswordHash, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(verifiedHash);
        return SetPasswordAsync(tenantId, userId, verifiedHash, newPasswordHash, now, cancellationToken);
    }

    /// <param name="verifiedHash">The hash that the user's current password matched, or null for a reset.</param>
    private async Task<PasswordReset> SetPasswordAsync(
        Guid tenantId,
        Guid userId,
        string? verifiedHash,
        string newPasswordHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var isReset = verifiedHash is null;
        var reason = SnakeCaseEnumConverter<FamilyRevocationReason>.Write(isReset ? FamilyRevocationReason.PasswordReset : FamilyRevocationReason.PasswordChange);
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            // docs/schema-design.md, "Reset a password". The first statement is the lock and the guard: a disabled or
            // missing user matches no row, and the rest does not run. For a change, neither does a user whose hash is no
            // longer the one that the current password matched: a reset came first, and it must win.
            var changed = await _db.Database.ExecuteSqlAsync(
                $"""
                UPDATE users SET password_hash = {newPasswordHash}, password_changed_at = {now}
                WHERE  tenant_id = {tenantId} AND id = {userId} AND status = 'active'
                  AND  ({verifiedHash}::text IS NULL OR password_hash = {verifiedHash})
                """,
                cancellationToken).ConfigureAwait(false);
            if (changed == 0)
            {
                return PasswordReset.None;
            }

            // D65: no checkbox to keep the sessions. A person resets a password when someone else may have it.
            await _db.Database.ExecuteSqlAsync(
                $"UPDATE sessions SET revoked_at = {now} WHERE tenant_id = {tenantId} AND user_id = {userId} AND revoked_at IS NULL",
                cancellationToken).ConfigureAwait(false);

            // D88: whoever had the account may have added a passkey. It must not outlive the reset.
            // A change keeps them: the user is signed in, and can look at the list (D106).
            var passkeys = isReset
                ? await _db.Passkeys
                    .Where(p => p.TenantId == tenantId && p.UserId == userId)
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false)
                : 0;

            // The codes go before the families, for the reason in EfLogoutStore.EndSessionAsync (DR-031).
            await _db.Database.ExecuteSqlAsync(
                $"DELETE FROM authorization_codes WHERE tenant_id = {tenantId} AND user_id = {userId} AND family_id IS NULL",
                cancellationToken).ConfigureAwait(false);

            var families = await _db.Database.SqlQuery<RevokedFamily>(
                $"""
                UPDATE token_families SET revoked_at = {now}, revoked_reason = {reason}
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND revoked_at IS NULL
                RETURNING id AS family_id, client_pk, user_id
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            // D34: one delivery for each client and sign-in of this user, revoked families included.
            await _db.Database.ExecuteSqlAsync(
                $"""
                INSERT INTO backchannel_logouts (id, tenant_id, client_pk, user_id, sid, created_at, attempts, next_attempt_at)
                SELECT gen_random_uuid(), f.tenant_id, f.client_pk, f.user_id, f.sid, {now}, 0, {now}
                FROM   (SELECT DISTINCT tenant_id, client_pk, user_id, sid
                        FROM   token_families
                        WHERE  tenant_id = {tenantId} AND user_id = {userId} AND sid IS NOT NULL) AS f
                JOIN   clients AS c ON c.tenant_id = f.tenant_id AND c.id = f.client_pk
                WHERE  c.backchannel_logout_uri IS NOT NULL
                """,
                cancellationToken).ConfigureAwait(false);

            // The notice that a change queued. A reset queues its notice later, so this saves nothing for it.
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return new PasswordReset(true, families, passkeys);
        }
    }
}
