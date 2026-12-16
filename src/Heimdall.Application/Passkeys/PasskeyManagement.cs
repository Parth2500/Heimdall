using Heimdall.Application.Audit;
using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Sessions;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Passkeys;

public sealed record AccountPasskeys(string Sid, string Email, IReadOnlyList<Passkey> Passkeys);

/// <summary>Lists and removes the passkeys of the signed-in accounts of one browser (D85).</summary>
public sealed class PasskeyManagement
{
    private readonly SessionService _sessions;
    private readonly IPasskeyStore _passkeys;
    private readonly IEmailOutbox _outbox;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public PasskeyManagement(SessionService sessions, IPasskeyStore passkeys, IEmailOutbox outbox, IAuditLog audit, TimeProvider time)
    {
        _sessions = sessions;
        _passkeys = passkeys;
        _outbox = outbox;
        _audit = audit;
        _time = time;
    }

    public async Task<IReadOnlyList<AccountPasskeys>> ListAsync(RequestContext context, string? cookie, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var accounts = new List<AccountPasskeys>();
        foreach (var listed in (await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false)).Where(l => l.Live))
        {
            var passkeys = await _passkeys.ListAsync(context.Tenant.Id, listed.User.Id, cancellationToken).ConfigureAwait(false);
            accounts.Add(new AccountPasskeys(listed.Session.Sid, listed.User.Email, passkeys));
        }

        return accounts;
    }

    public async Task<PasskeyFailure> RemoveAsync(
        RequestContext context, string? cookie, string? sid, Guid passkeyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var account = (await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(l => l.Live && string.Equals(l.Session.Sid, sid, StringComparison.Ordinal));
        if (account is null)
        {
            return PasskeyFailure.NoAccount;
        }

        var now = _time.GetUtcNow();
        if (!account.Session.IsAuthenticatedWithin(PasskeyRegistration.RecentSignIn, now))
        {
            return PasskeyFailure.ReauthenticationRequired;
        }

        var user = account.User;
        var existing = await _passkeys.ListAsync(context.Tenant.Id, user.Id, cancellationToken).ConfigureAwait(false);
        if (existing.All(p => p.Id != passkeyId))
        {
            return PasskeyFailure.Invalid;
        }

        // The removal saves the email with it, so no passkey goes away without a notice.
        _outbox.Enqueue(context.Tenant.Id, user.Email, EmailTemplate.PasskeyRemoved, new EmailValues(context.Tenant.Name));
        if (!await _passkeys.RemoveAsync(context.Tenant.Id, user.Id, passkeyId, cancellationToken).ConfigureAwait(false))
        {
            return PasskeyFailure.Invalid;
        }

        await _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                AuditEventTypes.PasskeyRemoved,
                context.CorrelationId,
                now,
                context.SourceIp,
                actorUserId: user.Id,
                subjectUserId: user.Id,
                data: new Dictionary<string, string> { ["passkey_id"] = passkeyId.ToString() }),
            cancellationToken).ConfigureAwait(false);
        return PasskeyFailure.None;
    }
}
