using Heimdall.Application.Common;
using Heimdall.Application.Passkeys;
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

    public async Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            _db.ChangeTracker.Clear();
            throw new ConcurrentUpdateException("This credential is already registered.", exception);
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

    public async Task<bool> RemoveAsync(Guid tenantId, Guid userId, Guid passkeyId, CancellationToken cancellationToken) =>
        await _db.Passkeys
            .Where(p => p.TenantId == tenantId && p.UserId == userId && p.Id == passkeyId)
            .ExecuteDeleteAsync(cancellationToken)
            .ConfigureAwait(false) == 1;
}
