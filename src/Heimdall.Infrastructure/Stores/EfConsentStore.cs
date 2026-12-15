using Heimdall.Application.Common;
using Heimdall.Application.Consents;
using Heimdall.Domain.Consents;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Heimdall.Infrastructure.Stores;

/// <summary>
/// <c>consents</c>. Row-level security applies. The store shares the request's context with the authorization store, so an
/// approval and the request decision save together (D68).
/// </summary>
internal sealed class EfConsentStore : IConsentStore
{
    private readonly HeimdallDbContext _db;

    public EfConsentStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public Task<Consent?> FindAsync(Guid tenantId, Guid userId, Guid clientPk, CancellationToken cancellationToken) =>
        _db.Consents.SingleOrDefaultAsync(c => c.TenantId == tenantId && c.UserId == userId && c.ClientPk == clientPk, cancellationToken);

    public void Add(Consent consent) => _db.Consents.Add(consent);

    public async Task<ConsentRevocation> RevokeAsync(Guid tenantId, Guid userId, Guid clientPk, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            var revoked = await _db.Database.ExecuteSqlAsync(
                $"""
                UPDATE consents SET revoked_at = {now}
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND client_pk = {clientPk} AND revoked_at IS NULL
                """,
                cancellationToken).ConfigureAwait(false);
            if (revoked == 0)
            {
                return ConsentRevocation.None;
            }

            // A family that a reuse or a sign-out already revoked keeps its reason. The access tokens die with the family (D44).
            var families = await _db.Database.ExecuteSqlAsync(
                $"""
                UPDATE token_families SET revoked_at = {now}, revoked_reason = 'consent_removed'
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND client_pk = {clientPk} AND revoked_at IS NULL
                """,
                cancellationToken).ConfigureAwait(false);

            // A code that was issued before the revocation must not start a new family after it. A redeemed code stays:
            // the family points to it.
            var codes = await _db.Database.ExecuteSqlAsync(
                $"""
                DELETE FROM authorization_codes
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND client_pk = {clientPk} AND family_id IS NULL
                """,
                cancellationToken).ConfigureAwait(false);

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return new ConsentRevocation(true, families, codes);
        }
    }

    public async Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            _db.ChangeTracker.Clear();
            throw new ConcurrentUpdateException("A consent for this user and client already exists.", exception);
        }
    }
}
