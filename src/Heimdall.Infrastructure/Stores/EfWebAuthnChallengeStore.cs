using Heimdall.Application.Passkeys;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Heimdall.Infrastructure.Stores;

/// <summary><c>webauthn_challenges</c> (D84). Row-level security applies to each statement.</summary>
internal sealed class EfWebAuthnChallengeStore : IWebAuthnChallengeStore
{
    private readonly HeimdallDbContext _db;

    public EfWebAuthnChallengeStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public async Task AddAsync(WebAuthnChallenge challenge, CancellationToken cancellationToken)
    {
        _db.WebAuthnChallenges.Add(challenge);
        await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<WebAuthnChallenge?> TakeAsync(Guid tenantId, TokenHash idHash, WebAuthnPurpose purpose, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var id = idHash.ToArray();
        var wanted = purpose == WebAuthnPurpose.Registration ? "registration" : "sign_in";

        // EF cannot add its tenant filter to a DELETE. The statement names the tenant, and row-level security applies.
        var taken = await _db.WebAuthnChallenges
            .FromSql($"""
                DELETE FROM webauthn_challenges
                WHERE  tenant_id = {tenantId} AND id_hash = {id} AND purpose = {wanted} AND expires_at > {now}
                RETURNING *
                """)
            .IgnoreQueryFilters()
            .AsNoTracking()
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        return taken.SingleOrDefault();
    }
}
