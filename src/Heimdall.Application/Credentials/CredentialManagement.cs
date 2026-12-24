using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using Heimdall.Application.Audit;
using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Registration;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Credentials;

public enum CredentialFailure
{
    None,

    /// <summary>The <c>sid</c> names no signed-in account of this browser, or the input or the code is wrong.</summary>
    Invalid,

    /// <summary>The current password is wrong, or the sign-in throttle refuses to check it.</summary>
    WrongPassword,

    /// <summary>The new password breaks the password policy (D14).</summary>
    WeakPassword,

    /// <summary>The new password is the current one.</summary>
    SamePassword,

    /// <summary>The new password is in the breached-password list (D67).</summary>
    BreachedPassword,

    /// <summary>The breached-password check did not answer (D67).</summary>
    CheckUnavailable,

    /// <summary>The new address is the address of the account.</summary>
    SameEmail,

    /// <summary>This deployment cannot send a code, so nobody can prove a new address (D108).</summary>
    EmailUnavailable,
}

/// <param name="Cookie">The new session cookie of this browser, after a success.</param>
public sealed record PasswordChangeResult(CredentialFailure Failure, string? Cookie = null);

/// <param name="Secret">The challenge cookie secret, after a success.</param>
public sealed record EmailChangeStart(CredentialFailure Failure, string? Secret = null);

/// <summary>
/// A signed-in user changes the password or the email address (#191, D105 to D108). Both need the current password in the
/// same request. A session cookie alone is not enough, also right after the sign-in, because these two values are the way
/// back into the account.
/// </summary>
public sealed class CredentialManagement
{
    private readonly SessionService _sessions;
    private readonly UserAuthenticator _authenticator;
    private readonly IUserStore _users;
    private readonly IPasswordResetStore _passwords;
    private readonly IEmailChangeStore _emails;
    private readonly IEmailChallengeStore _challenges;
    private readonly IEmailOutbox _outbox;
    private readonly EmailAvailability _email;
    private readonly IPasswordHasher _hasher;
    private readonly IBreachedPasswordCheck _breached;
    private readonly RegistrationOptions _options;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public CredentialManagement(
        SessionService sessions,
        UserAuthenticator authenticator,
        IUserStore users,
        IPasswordResetStore passwords,
        IEmailChangeStore emails,
        IEmailChallengeStore challenges,
        IEmailOutbox outbox,
        EmailAvailability email,
        IPasswordHasher hasher,
        IBreachedPasswordCheck breached,
        RegistrationOptions options,
        IAuditLog audit,
        TimeProvider time)
    {
        _sessions = sessions;
        _authenticator = authenticator;
        _users = users;
        _passwords = passwords;
        _emails = emails;
        _challenges = challenges;
        _outbox = outbox;
        _email = email;
        _hasher = hasher;
        _breached = breached;
        _options = options;
        _audit = audit;
        _time = time;
    }

    /// <summary>False when Heimdall cannot send a code or cannot protect one (D58, D108). The page then offers no change.</summary>
    public bool CanChangeEmail => _email.CanSend && _options.CodeKey is not null;

    /// <summary>
    /// Changes the password of the account that <paramref name="sid"/> names in this browser. It ends every session and
    /// every token family of the user, and then starts a new session for this browser (D106). The passkeys stay.
    /// </summary>
    /// <exception cref="PasswordHasherBusyException">The server is at its hashing limit.</exception>
    public async Task<PasswordChangeResult> ChangePasswordAsync(
        RequestContext context,
        string? cookie,
        string? sid,
        string? currentPassword,
        string? newPassword,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (await FindAccountAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false) is not { } account)
        {
            return new PasswordChangeResult(CredentialFailure.Invalid);
        }

        // The checks that cost nothing come before the hashes.
        if (string.IsNullOrEmpty(newPassword) || PasswordPolicy.IsTooLongToHash(newPassword) || PasswordPolicy.Check(newPassword) is not null)
        {
            return new PasswordChangeResult(CredentialFailure.WeakPassword);
        }

        // The sign-in check, with its throttle and its audit events: a thief with the cookie must not guess freely here.
        var login = await _authenticator.AuthenticateAsync(context, account.User.Email, currentPassword, cancellationToken).ConfigureAwait(false);
        if (login.User is not { } user || user.Id != account.User.Id)
        {
            return new PasswordChangeResult(CredentialFailure.WrongPassword);
        }

        if (string.Equals(currentPassword, newPassword, StringComparison.Ordinal))
        {
            return new PasswordChangeResult(CredentialFailure.SamePassword);
        }

        switch (await _breached.CheckAsync(newPassword, cancellationToken).ConfigureAwait(false))
        {
            case BreachCheckResult.Breached:
                return new PasswordChangeResult(CredentialFailure.BreachedPassword);
            case BreachCheckResult.Unavailable:
                return new PasswordChangeResult(CredentialFailure.CheckUnavailable);
        }

        var hash = await _hasher.HashAsync(newPassword, cancellationToken).ConfigureAwait(false);
        Notify(context, user.Email, EmailTemplate.PasswordChangedByUser);
        var change = await _passwords
            .ChangeAsync(context.Tenant.Id, user.Id, user.PasswordHash, hash, _time.GetUtcNow(), cancellationToken)
            .ConfigureAwait(false);
        if (!change.Changed)
        {
            // A reset or another change came first, so the password that this request checked is no longer the current one.
            return new PasswordChangeResult(CredentialFailure.WrongPassword);
        }

        await AuditAsync(
            context,
            AuditEventTypes.PasswordChanged,
            user.Id,
            new() { ["families_revoked"] = change.Families.Count.ToString(CultureInfo.InvariantCulture) },
            cancellationToken).ConfigureAwait(false);

        // A new session, not the old one: a copy of the old cookie is worthless now. The list has at most four other
        // accounts, so it always has room.
        var signIn = await _sessions.StartSessionAsync(context, user, cookie, cancellationToken).ConfigureAwait(false);
        return new PasswordChangeResult(CredentialFailure.None, signIn.Cookie);
    }

    /// <summary>
    /// Starts an email change: checks the password, stores a challenge that only this session can use, and sends a code to the
    /// new address (D107). The answer does not show whether the address already has an account (D59).
    /// </summary>
    /// <exception cref="PasswordHasherBusyException">The server is at its hashing limit.</exception>
    public async Task<EmailChangeStart> StartEmailChangeAsync(
        RequestContext context,
        string? cookie,
        string? sid,
        string? password,
        string? newEmail,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!CanChangeEmail)
        {
            return new EmailChangeStart(CredentialFailure.EmailUnavailable);
        }

        var address = newEmail?.Trim();
        if (!User.IsValidEmail(address)
            || await FindAccountAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false) is not { } account)
        {
            return new EmailChangeStart(CredentialFailure.Invalid);
        }

        var normalized = User.NormalizeEmail(address!);
        if (string.Equals(normalized, account.User.EmailNormalized, StringComparison.Ordinal))
        {
            return new EmailChangeStart(CredentialFailure.SameEmail);
        }

        var login = await _authenticator.AuthenticateAsync(context, account.User.Email, password, cancellationToken).ConfigureAwait(false);
        if (login.User?.Id != account.User.Id)
        {
            return new EmailChangeStart(CredentialFailure.WrongPassword);
        }

        var now = _time.GetUtcNow();
        var tenant = context.Tenant;
        var secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

        // D61: over the limit, the answer stays the same and Heimdall sends nothing.
        if ((await _challenges.CountAsync(tenant.Id, normalized, now, cancellationToken).ConfigureAwait(false)).AtLimit)
        {
            return new EmailChangeStart(CredentialFailure.None, secret);
        }

        // Both paths do the same work, as at sign-up. For a taken address, nobody sees the code.
        var taken = await _users.FindByEmailAsync(tenant.Id, normalized, cancellationToken).ConfigureAwait(false) is not null;
        var code = EmailCodes.New();
        var challengeId = Guid.CreateVersion7();
        _challenges.Add(EmailChallenge.StartEmailChange(
            challengeId,
            tenant.Id,
            normalized,
            EmailCodes.Hmac(_options.CodeKey!, tenant.Id, challengeId, code),
            TokenHash.Compute(secret),
            account.Session.IdHash,
            now));
        _outbox.Enqueue(
            tenant.Id,
            address!,
            taken ? EmailTemplate.EmailChangeAddressInUse : EmailTemplate.EmailChangeCode,
            new EmailValues(tenant.Name, taken ? null : code));
        await _challenges.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        // The audit log holds no code and no address (D58).
        await AuditAsync(context, AuditEventTypes.EmailChangeStarted, account.User.Id, null, cancellationToken).ConfigureAwait(false);
        return new EmailChangeStart(CredentialFailure.None, secret);
    }

    /// <summary>
    /// Checks the code and changes the address. The challenge works only with its cookie and with the session that started
    /// it, so a password change or a sign-out in the meantime stops it (D107). Sessions and token families stay.
    /// </summary>
    public async Task<CredentialFailure> ConfirmEmailChangeAsync(
        RequestContext context,
        string? cookie,
        string? sid,
        string? secret,
        string? code,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!CanChangeEmail)
        {
            return CredentialFailure.EmailUnavailable;
        }

        if (string.IsNullOrEmpty(secret)
            || !EmailCodes.IsSixDigits(code)
            || await FindAccountAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false) is not { } account)
        {
            return CredentialFailure.Invalid;
        }

        var tenantId = context.Tenant.Id;
        var user = account.User;
        var now = _time.GetUtcNow();
        var challenge = await _challenges
            .TakeAttemptAsync(tenantId, TokenHash.Compute(secret), account.Session.IdHash, now, cancellationToken)
            .ConfigureAwait(false);
        if (challenge is null)
        {
            return CredentialFailure.Invalid;
        }

        if (!CryptographicOperations.FixedTimeEquals(EmailCodes.Hmac(_options.CodeKey!, tenantId, challenge.Id, code!), challenge.CodeHmac))
        {
            await AuditAsync(context, AuditEventTypes.EmailChangeCodeFailed, user.Id, null, cancellationToken).ConfigureAwait(false);
            return CredentialFailure.Invalid;
        }

        // To the old address: its owner must learn that it no longer opens the account. It commits with the change.
        Notify(context, user.Email, EmailTemplate.EmailChanged);
        if (!await _emails
            .ApplyAsync(tenantId, user.Id, challenge.Id, user.EmailNormalized, challenge.EmailNormalized, now, cancellationToken)
            .ConfigureAwait(false))
        {
            return CredentialFailure.Invalid;
        }

        await AuditAsync(context, AuditEventTypes.EmailChanged, user.Id, null, cancellationToken).ConfigureAwait(false);
        return CredentialFailure.None;
    }

    // D108: a notice that can never arrive would only fill the log with failed sends.
    private void Notify(RequestContext context, string recipient, EmailTemplate template)
    {
        if (_email.CanSend)
        {
            _outbox.Enqueue(context.Tenant.Id, recipient, template, new EmailValues(context.Tenant.Name));
        }
    }

    private async Task<ListedSession?> FindAccountAsync(RequestContext context, string? cookie, string? sid, CancellationToken cancellationToken) =>
        (await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(l => l.Live && string.Equals(l.Session.Sid, sid, StringComparison.Ordinal));

    private Task AuditAsync(RequestContext context, string type, Guid userId, Dictionary<string, string>? data, CancellationToken cancellationToken) =>
        _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                type,
                context.CorrelationId,
                _time.GetUtcNow(),
                context.SourceIp,
                actorUserId: userId,
                subjectUserId: userId,
                data: data),
            cancellationToken);
}
