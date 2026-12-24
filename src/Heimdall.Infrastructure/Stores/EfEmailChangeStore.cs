using Heimdall.Application.Credentials;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Heimdall.Infrastructure.Stores;

internal sealed class EfEmailChangeStore : IEmailChangeStore
{
    private readonly HeimdallDbContext _db;

    public EfEmailChangeStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public async Task<bool> ApplyAsync(
        Guid tenantId,
        Guid userId,
        Guid challengeId,
        string oldEmailNormalized,
        string newEmailNormalized,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            // docs/schema-design.md, "Change an email address". The delete is the lock: one code has one effect.
            var taken = await _db.Database.ExecuteSqlAsync(
                $"DELETE FROM email_challenges WHERE tenant_id = {tenantId} AND id = {challengeId} AND purpose = 'email_change'",
                cancellationToken).ConfigureAwait(false);
            if (taken == 0 || !await UpdateUserAsync(tenantId, userId, oldEmailNormalized, newEmailNormalized, now, cancellationToken).ConfigureAwait(false))
            {
                // The notice in the context must not go out with a later save of this request.
                _db.ChangeTracker.Clear();
                return false;
            }

            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
    }

    private async Task<bool> UpdateUserAsync(
        Guid tenantId,
        Guid userId,
        string oldEmailNormalized,
        string newEmailNormalized,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        try
        {
            return await _db.Database.ExecuteSqlAsync(
                $"""
                UPDATE users SET email = {newEmailNormalized}, email_normalized = {newEmailNormalized}, email_verified_at = {now}
                WHERE  tenant_id = {tenantId} AND id = {userId} AND status = 'active' AND email_normalized = {oldEmailNormalized}
                """,
                cancellationToken).ConfigureAwait(false) == 1;
        }
        catch (PostgresException exception) when (exception.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            // The address got an account after the challenge started. The unique index decides, not an earlier read.
            return false;
        }
    }
}
