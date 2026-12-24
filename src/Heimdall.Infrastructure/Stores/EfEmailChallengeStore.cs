using Heimdall.Application.Common;
using Heimdall.Application.Registration;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Heimdall.Infrastructure.Stores;

/// <summary>
/// <c>email_challenges</c>. Each change after the insert is one statement (docs/schema-design.md, "Check a sign-up
/// code"), so parallel requests cannot pass the attempt limit or use one challenge twice. Row-level security applies:
/// every statement runs in the request's tenant. The insert shares the request's context with the email outbox.
/// </summary>
internal sealed class EfEmailChallengeStore : IEmailChallengeStore
{
    private readonly HeimdallDbContext _db;

    public EfEmailChallengeStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public void Add(EmailChallenge challenge) => _db.EmailChallenges.Add(challenge);

    public async Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            // The cookie hash is unique. A clash of 256 random bits means a bug, so it is not a normal retry.
            _db.ChangeTracker.Clear();
            throw new ConcurrentUpdateException("A challenge with this cookie already exists.", exception);
        }
    }

    public async Task<MailCounts> CountAsync(Guid tenantId, string emailNormalized, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var minute = now.AddMinutes(-1);
        var hour = now.AddHours(-1);
        var day = now.AddDays(-1);
        var rows = await _db.EmailChallenges.AsNoTracking()
            .Where(c => c.TenantId == tenantId && c.EmailNormalized == emailNormalized && c.CreatedAt > day)
            .Select(c => c.CreatedAt)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        return new MailCounts(rows.Count(t => t > minute), rows.Count(t => t > hour), rows.Count);
    }

    public async Task<EmailChallenge?> TakeAttemptAsync(Guid tenantId, TokenHash cookieHash, TokenHash? sessionHash, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var hash = cookieHash.ToArray();
        var session = sessionHash?.ToArray();
        var max = EmailChallenge.MaxAttempts;
        var rows = await _db.EmailChallenges
            .FromSql($"""
                UPDATE email_challenges
                SET    attempts = attempts + 1
                WHERE  tenant_id = {tenantId} AND cookie_hash = {hash} AND session_hash IS NOT DISTINCT FROM {session}::bytea
                  AND  attempts < {max} AND expires_at > {now} AND verified_at IS NULL
                RETURNING *
                """)
            .IgnoreQueryFilters() // The statement names the tenant, and row-level security applies. The filter cannot wrap an UPDATE.
            .AsNoTracking()
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
        return rows.SingleOrDefault();
    }

    public async Task<bool> MarkVerifiedAsync(Guid tenantId, Guid id, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var until = now + EmailChallenge.Lifetime;
        var changed = await _db.Database.ExecuteSqlAsync(
            $"""
            UPDATE email_challenges
            SET    verified_at = {now}, expires_at = {until}
            WHERE  tenant_id = {tenantId} AND id = {id} AND verified_at IS NULL AND expires_at > {now}
            """,
            cancellationToken).ConfigureAwait(false);
        return changed == 1;
    }

    public Task<EmailChallenge?> FindVerifiedAsync(Guid tenantId, TokenHash cookieHash, DateTimeOffset now, CancellationToken cancellationToken) =>
        _db.EmailChallenges.AsNoTracking().SingleOrDefaultAsync(
            c => c.TenantId == tenantId && c.CookieHash == cookieHash && c.VerifiedAt != null && c.ExpiresAt > now,
            cancellationToken);

    public async Task<bool> DeleteAsync(Guid tenantId, Guid id, CancellationToken cancellationToken) =>
        await _db.Database.ExecuteSqlAsync(
            $"DELETE FROM email_challenges WHERE tenant_id = {tenantId} AND id = {id}",
            cancellationToken).ConfigureAwait(false) == 1;
}
