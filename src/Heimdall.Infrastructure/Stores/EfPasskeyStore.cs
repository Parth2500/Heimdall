using Heimdall.Application.Common;
using Heimdall.Application.Passkeys;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Heimdall.Infrastructure.Stores;

/// <summary><c>passkeys</c>. Row-level security applies: every statement runs in the request's tenant.</summary>
internal sealed class EfPasskeyStore : IPasskeyStore
{
    private readonly HeimdallDbContext _db;

    public EfPasskeyStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public void Add(Passkey passkey) => _db.Passkeys.Add(passkey);

    public async Task<bool> TrySaveAsync(Guid tenantId, TokenHash sessionHash, CancellationToken cancellationToken)
    {
        var idHash = sessionHash.AsSpan().ToArray();
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            var live = await _db.Database.SqlQuery<int>(
                $"""
                SELECT 1 AS "Value" FROM sessions
                WHERE  tenant_id = {tenantId} AND id_hash = {idHash} AND revoked_at IS NULL
                FOR SHARE
                """)
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            if (live.Count == 0)
            {
                _db.ChangeTracker.Clear();
                return false;
            }

            try
            {
                await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
            {
                _db.ChangeTracker.Clear();
                throw new ConcurrentUpdateException("This credential is already registered.", exception);
            }

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
    }

    public async Task<IReadOnlyList<Passkey>> ListAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        await _db.Passkeys.AsNoTracking()
            .Where(p => p.TenantId == tenantId && p.UserId == userId)
            .OrderBy(p => p.CreatedAt)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    public Task<Passkey?> FindByCredentialIdAsync(Guid tenantId, byte[] credentialId, CancellationToken cancellationToken) =>
        _db.Passkeys.AsNoTracking().SingleOrDefaultAsync(p => p.TenantId == tenantId && p.CredentialId == credentialId, cancellationToken);

    public async Task<bool> TryRecordUseAsync(Guid tenantId, Guid passkeyId, uint signCount, bool backedUp, DateTimeOffset now, CancellationToken cancellationToken)
    {
        long count = signCount;

        // The condition is in the statement, so two answers with the same counter cannot both pass.
        var updated = await _db.Passkeys
            .Where(p => p.TenantId == tenantId && p.Id == passkeyId && (p.SignCount == 0 || p.SignCount < count))
            .ExecuteUpdateAsync(
                set => set.SetProperty(p => p.SignCount, count).SetProperty(p => p.BackedUp, backedUp).SetProperty(p => p.LastUsedAt, now),
                cancellationToken)
            .ConfigureAwait(false);
        return updated == 1;
    }

    public async Task<bool> RemoveAsync(Guid tenantId, Guid userId, Guid passkeyId, CancellationToken cancellationToken)
    {
        var passkey = await _db.Passkeys
            .SingleOrDefaultAsync(p => p.TenantId == tenantId && p.UserId == userId && p.Id == passkeyId, cancellationToken)
            .ConfigureAwait(false);
        if (passkey is null)
        {
            _db.ChangeTracker.Clear();
            return false;
        }

        // One save deletes the passkey and writes what the caller added, such as the notice email.
        _db.Passkeys.Remove(passkey);
        try
        {
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateConcurrencyException)
        {
            _db.ChangeTracker.Clear();
            return false;
        }

        return true;
    }
}
