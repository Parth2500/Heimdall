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
