using Heimdall.Application.Administration;
using Heimdall.Application.Clients;
using Heimdall.Application.Common;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Heimdall.Infrastructure.Stores;

/// <summary>
/// The changes of an operator. The audit event goes through the same database context as the change, not through the
/// batching audit log, so both commit or neither does (D92).
/// </summary>
internal sealed class EfAdministrationStore : IAdministrationStore
{
    private readonly HeimdallDbContext _db;

    public EfAdministrationStore(HeimdallDbContext db)
    {
        _db = db;
    }

    public Task<Tenant?> FindTenantAsync(string host, CancellationToken cancellationToken) =>
        _db.Tenants.AsNoTracking().SingleOrDefaultAsync(t => t.Host == host, cancellationToken);

    public Task AddTenantAsync(Tenant tenant, AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        _db.Tenants.Add(tenant);
        _db.AuditEvents.Add(auditEvent);
        return SaveNewAsync("A tenant with this host already exists.", cancellationToken);
    }

    public Task<bool> SetRegistrationAsync(Guid tenantId, bool open, AuditEvent auditEvent, CancellationToken cancellationToken) =>
        ChangeOneAsync(
            $"UPDATE tenants SET registration_open = {open} WHERE id = {tenantId} AND registration_open <> {open}",
            auditEvent,
            cancellationToken);

    public Task AddUserAsync(User user, AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        _db.Users.Add(user);
        _db.AuditEvents.Add(auditEvent);
        return SaveNewAsync("The tenant already has a user with this email address.", cancellationToken);
    }

    public Task<Client?> FindClientAsync(Guid tenantId, string clientId, CancellationToken cancellationToken) =>
        _db.Clients.AsNoTracking().SingleOrDefaultAsync(c => c.TenantId == tenantId && c.ClientId == clientId, cancellationToken);

    public Task AddClientAsync(Client client, TokenHash? secretHash, AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        _db.Clients.Add(client);
        if (secretHash is { } hash)
        {
            _db.ClientSecrets.Add(NewSecret(client.TenantId, client.Id, hash, client.CreatedAt));
        }

        _db.AuditEvents.Add(auditEvent);
        return SaveNewAsync("The tenant already has a client with this client_id.", cancellationToken);
    }

    public async Task<SecretRotation> RotateSecretAsync(
        Guid tenantId,
        Guid clientPk,
        TokenHash secretHash,
        TimeSpan overlap,
        DateTimeOffset now,
        Func<SecretRotation, AuditEvent> audit,
        CancellationToken cancellationToken)
    {
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            // docs/schema-design.md, "Rotate a client secret". The row lock makes a second rotation wait, so it counts
            // the secret that the first one added.
            await _db.Database.ExecuteSqlAsync(
                $"SELECT 1 FROM clients WHERE tenant_id = {tenantId} AND id = {clientPk} FOR UPDATE",
                cancellationToken).ConfigureAwait(false);

            var valid = await _db.ClientSecrets
                .Where(s => s.TenantId == tenantId && s.ClientPk == clientPk && s.RevokedAt == null && (s.ExpiresAt == null || s.ExpiresAt > now))
                .ToListAsync(cancellationToken).ConfigureAwait(false);

            SecretRotation result;
            if (overlap == TimeSpan.Zero)
            {
                valid.ForEach(s => s.RevokedAt = now);
                result = new SecretRotation(true, valid.Count, null);
            }
            else if (valid.Count >= ClientAuthenticator.MaxValidSecrets)
            {
                return new SecretRotation(false, 0, null);
            }
            else
            {
                // An earlier expiry stays: a rotation never makes an old secret live longer.
                var until = now + overlap;
                valid.ForEach(s => s.ExpiresAt = s.ExpiresAt < until ? s.ExpiresAt : until);
                result = new SecretRotation(true, 0, valid.SingleOrDefault()?.ExpiresAt);
            }

            _db.ClientSecrets.Add(NewSecret(tenantId, clientPk, secretHash, now));
            _db.AuditEvents.Add(audit(result));
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return result;
        }
    }

    public async Task<UserShutdown> DisableUserAsync(
        Guid tenantId,
        Guid userId,
        DateTimeOffset now,
        Func<UserShutdown, AuditEvent> audit,
        CancellationToken cancellationToken)
    {
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            // docs/schema-design.md, "Disable a user".
            await _db.Database.ExecuteSqlAsync(
                $"UPDATE users SET status = 'disabled' WHERE tenant_id = {tenantId} AND id = {userId}",
                cancellationToken).ConfigureAwait(false);

            // The codes go before the families, as in EfConsentStore.RevokeAsync: a redemption at the same time either
            // finds no code, or its new family is visible to the family statement below.
            var codes = await _db.Database.ExecuteSqlAsync(
                $"DELETE FROM authorization_codes WHERE tenant_id = {tenantId} AND user_id = {userId} AND family_id IS NULL",
                cancellationToken).ConfigureAwait(false);

            var sessions = await _db.Database.ExecuteSqlAsync(
                $"UPDATE sessions SET revoked_at = {now} WHERE tenant_id = {tenantId} AND user_id = {userId} AND revoked_at IS NULL",
                cancellationToken).ConfigureAwait(false);

            // D34: one delivery for each client and sign-in of this user, revoked families included, as in
            // EfPasswordResetStore. A repeated call can send a second logout token, which changes nothing at the client.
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

            var families = await _db.Database.ExecuteSqlAsync(
                $"""
                UPDATE token_families SET revoked_at = {now}, revoked_reason = 'user_disabled'
                WHERE  tenant_id = {tenantId} AND user_id = {userId} AND revoked_at IS NULL
                """,
                cancellationToken).ConfigureAwait(false);

            var result = new UserShutdown(sessions, families, codes);
            _db.AuditEvents.Add(audit(result));
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return result;
        }
    }

    public Task<bool> EnableUserAsync(Guid tenantId, Guid userId, AuditEvent auditEvent, CancellationToken cancellationToken) =>
        ChangeOneAsync(
            $"UPDATE users SET status = 'active' WHERE tenant_id = {tenantId} AND id = {userId} AND status = 'disabled'",
            auditEvent,
            cancellationToken);

    /// <summary>Runs one conditional statement. Saves the audit event only when the statement changed a row.</summary>
    private async Task<bool> ChangeOneAsync(FormattableString statement, AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using (transaction.ConfigureAwait(false))
        {
            var changed = await _db.Database.ExecuteSqlAsync(statement, cancellationToken).ConfigureAwait(false);
            if (changed == 0)
            {
                return false;
            }

            _db.AuditEvents.Add(auditEvent);
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
    }

    private static ClientSecretRecord NewSecret(Guid tenantId, Guid clientPk, TokenHash hash, DateTimeOffset now) => new()
    {
        Id = Guid.CreateVersion7(),
        TenantId = tenantId,
        ClientPk = clientPk,
        SecretHash = hash,
        CreatedAt = now,
    };

    // One SaveChanges is one transaction: the new rows and the audit event.
    private async Task SaveNewAsync(string conflict, CancellationToken cancellationToken)
    {
        try
        {
            await _db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            _db.ChangeTracker.Clear();
            throw new ConcurrentUpdateException(conflict, exception);
        }
    }
}
