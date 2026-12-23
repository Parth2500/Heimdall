using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Heimdall.Application.Audit;
using Heimdall.Application.Authorization;
using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Registration;

/// <summary>Settings of registration. The Api reads them from configuration.</summary>
public sealed class RegistrationOptions
{
    /// <summary>
    /// The key of the code HMAC (D58). It comes from configuration or a secret store, never from the database. It is
    /// null when nobody set one, and then registration answers "unavailable" and starts nothing.
    /// </summary>
    public byte[]? CodeKey { get; set; }

    public const int MinimumKeyLength = 32;
}

public enum RegistrationFailure
{
    None,

    /// <summary>No code key is set. The operator must fix the configuration.</summary>
    Unavailable,

    /// <summary>The tenant refuses sign-ups (D63).</summary>
    Closed,

    /// <summary>The input or the challenge is wrong. One answer for every cause, so it shows no fact about an account (D59).</summary>
    Invalid,

    /// <summary>The password breaks the password policy (D14).</summary>
    WeakPassword,

    /// <summary>The password is in the breached-password list (D14, D67).</summary>
    BreachedPassword,

    /// <summary>The breached-password check did not answer. The user tries again later (D67).</summary>
    CheckUnavailable,

    /// <summary>The browser holds five signed-in accounts. The user is created, but not signed in.</summary>
    SessionLimit,
}

/// <param name="Secret">The challenge cookie secret. Null on a failure.</param>
public sealed record StartResult(string? Secret, RegistrationFailure Failure)
{
    public bool Succeeded => Failure == RegistrationFailure.None;
}

/// <param name="SignIn">The new session, when the sign-up created one.</param>
public sealed record CompleteResult(RegistrationFailure Failure, SignInResult? SignIn = null)
{
    public bool Succeeded => Failure == RegistrationFailure.None;
}

/// <summary>
/// Sign-up (D57 to D64). The user enters a name and an address, gets a code by email, enters the code, and sets a
/// password. Heimdall creates the user row only at the last step (D62). Sign-up gives the same answer for every address
/// (D59): a known address gets an email with no code, and both paths do the same work.
/// </summary>
/// <remarks>
/// A challenge works only with its challenge cookie (D58). The service sees the cookie secret as a string, and the
/// stores see only its hash. A code check is one conditional statement that counts the attempt (D57).
/// </remarks>
public sealed class RegistrationService
{
    // D61: at most 1 email each minute, 3 each hour, and 10 each day for one address.
    private const int PerMinute = 1;
    private const int PerHour = 3;
    private const int PerDay = 10;

    private readonly IUserStore _users;
    private readonly IEmailChallengeStore _challenges;
    private readonly IPasswordResetStore _resets;
    private readonly IEmailOutbox _outbox;
    private readonly IAuthorizationStore _requests;
    private readonly SessionService _sessions;
    private readonly IPasswordHasher _hasher;
    private readonly IBreachedPasswordCheck _breached;
    private readonly RegistrationOptions _options;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public RegistrationService(
        IUserStore users,
        IEmailChallengeStore challenges,
        IPasswordResetStore resets,
        IEmailOutbox outbox,
        IAuthorizationStore requests,
        SessionService sessions,
        IPasswordHasher hasher,
        IBreachedPasswordCheck breached,
        RegistrationOptions options,
        IAuditLog audit,
        TimeProvider time)
    {
        _users = users;
        _challenges = challenges;
        _resets = resets;
        _outbox = outbox;
        _requests = requests;
        _sessions = sessions;
        _hasher = hasher;
        _breached = breached;
        _options = options;
        _audit = audit;
        _time = time;
    }

    /// <summary>Starts a sign-up: stores a challenge, queues one email, and returns the secret of the challenge cookie.</summary>
    public async Task<StartResult> StartSignUpAsync(
        RequestContext context,
        string? name,
        string? email,
        string? requestId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (_options.CodeKey is null)
        {
            return Fail(RegistrationFailure.Unavailable);
        }

        var tenant = context.Tenant;
        if (!tenant.RegistrationOpen || tenant.Status != TenantStatus.Active)
        {
            return Fail(RegistrationFailure.Closed);
        }

        var now = _time.GetUtcNow();
        if (!User.IsValidEmail(email?.Trim()) || !TryCheckName(name, out var checkedName) || !Guid.TryParse(requestId, out var request))
        {
            return Fail(RegistrationFailure.Invalid);
        }

        // D64: sign-up starts only from a stored authorization request, as sign-in does. No return URL comes from the browser.
        if (await _requests.FindRequestAsync(tenant.Id, request, cancellationToken).ConfigureAwait(false) is not { } stored || stored.IsExpired(now))
        {
            return Fail(RegistrationFailure.Invalid);
        }

        var address = email!.Trim();
        var normalized = User.NormalizeEmail(address);
        var secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

        // D61: over the limit, the answer stays the same and Heimdall sends nothing.
        var counts = await _challenges.CountAsync(tenant.Id, normalized, now, cancellationToken).ConfigureAwait(false);
        if (counts.LastMinute >= PerMinute || counts.LastHour >= PerHour || counts.LastDay >= PerDay)
        {
            return new StartResult(secret, RegistrationFailure.None);
        }

        // One read for a known and an unknown address, then the same two writes (D59). The code exists in both cases. For a
        // known address nobody sees it, so no one can redeem the challenge.
        var known = await _users.FindByEmailAsync(tenant.Id, normalized, cancellationToken).ConfigureAwait(false) is not null;
        var code = RandomNumberGenerator.GetInt32(1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        var challengeId = Guid.CreateVersion7();
        _challenges.Add(EmailChallenge.Start(
            challengeId,
            tenant.Id,
            EmailChallengePurpose.SignUp,
            normalized,
            checkedName,
            CodeHmac(tenant.Id, challengeId, code),
            TokenHash.Compute(secret),
            request,
            now));
        _outbox.Enqueue(
            tenant.Id,
            address,
            known ? EmailTemplate.SignUpAccountExists : EmailTemplate.SignUpCode,
            new EmailValues(tenant.Name, known ? null : code));
        await _challenges.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        // The audit log holds no code and no address (D58).
        await AuditAsync(context, AuditEventTypes.RegistrationStarted, null, "sign_up", cancellationToken).ConfigureAwait(false);
        return new StartResult(secret, RegistrationFailure.None);
    }

    /// <summary>
    /// Starts a password reset (D59, D61, D64). It works like <see cref="StartSignUpAsync"/>, and a closed sign-up does not
    /// stop it. A known active account gets a code. Any other address gets an email with no code, and both paths do the
    /// same work.
    /// </summary>
    public async Task<StartResult> StartResetAsync(RequestContext context, string? email, string? requestId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (_options.CodeKey is null)
        {
            return Fail(RegistrationFailure.Unavailable);
        }

        var tenant = context.Tenant;
        if (tenant.Status != TenantStatus.Active)
        {
            return Fail(RegistrationFailure.Closed);
        }

        var now = _time.GetUtcNow();
        if (!User.IsValidEmail(email?.Trim()) || !Guid.TryParse(requestId, out var request))
        {
            return Fail(RegistrationFailure.Invalid);
        }

        if (await _requests.FindRequestAsync(tenant.Id, request, cancellationToken).ConfigureAwait(false) is not { } stored || stored.IsExpired(now))
        {
            return Fail(RegistrationFailure.Invalid);
        }

        var address = email!.Trim();
        var normalized = User.NormalizeEmail(address);
        var secret = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var counts = await _challenges.CountAsync(tenant.Id, normalized, now, cancellationToken).ConfigureAwait(false);
        if (counts.LastMinute >= PerMinute || counts.LastHour >= PerHour || counts.LastDay >= PerDay)
        {
            return new StartResult(secret, RegistrationFailure.None);
        }

        var known = await _users.FindByEmailAsync(tenant.Id, normalized, cancellationToken).ConfigureAwait(false) is { Status: UserStatus.Active };
        var code = RandomNumberGenerator.GetInt32(1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        var challengeId = Guid.CreateVersion7();
        _challenges.Add(EmailChallenge.Start(
            challengeId,
            tenant.Id,
            EmailChallengePurpose.Reset,
            normalized,
            null,
            CodeHmac(tenant.Id, challengeId, code),
            TokenHash.Compute(secret),
            request,
            now));
        _outbox.Enqueue(
            tenant.Id,
            address,
            known ? EmailTemplate.ResetCode : EmailTemplate.ResetNoAccount,
            new EmailValues(tenant.Name, known ? code : null));
        await _challenges.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await AuditAsync(context, AuditEventTypes.RegistrationStarted, null, "reset", cancellationToken).ConfigureAwait(false);
        return new StartResult(secret, RegistrationFailure.None);
    }

    /// <summary>Checks the code. It returns false for every wrong cookie, wrong code, used-up challenge, and expired challenge.</summary>
    public async Task<bool> VerifyCodeAsync(RequestContext context, string? secret, string? code, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (_options.CodeKey is null || string.IsNullOrEmpty(secret) || !IsSixDigits(code))
        {
            return false;
        }

        // A code of the wrong shape cannot be right, so it takes no attempt: nobody can use up the attempts of a challenge by
        // sending junk. A real guess always takes one.
        var now = _time.GetUtcNow();
        var challenge = await _challenges.TakeAttemptAsync(context.Tenant.Id, TokenHash.Compute(secret), now, cancellationToken).ConfigureAwait(false);
        if (challenge is null)
        {
            return false;
        }

        var expected = CodeHmac(context.Tenant.Id, challenge.Id, code!);
        if (!CryptographicOperations.FixedTimeEquals(expected, challenge.CodeHmac))
        {
            await AuditAsync(context, AuditEventTypes.RegistrationCodeFailed, null, "wrong code", cancellationToken).ConfigureAwait(false);
            return false;
        }

        return await _challenges.MarkVerifiedAsync(context.Tenant.Id, challenge.Id, now, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The last step: a verified challenge and a password. A sign-up challenge creates the user (D62). A reset challenge
    /// changes the password and ends every session and token family (D65). Both sign the user in. The challenge ends
    /// first, so one challenge has one effect. A challenge works for its own purpose only (D57).
    /// </summary>
    /// <exception cref="PasswordHasherBusyException">The server is at its hashing limit.</exception>
    public async Task<CompleteResult> CompleteAsync(
        RequestContext context,
        string? secret,
        string? password,
        string? sessionCookie,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (_options.CodeKey is null)
        {
            return new CompleteResult(RegistrationFailure.Unavailable);
        }

        var tenant = context.Tenant;
        var now = _time.GetUtcNow();
        if (string.IsNullOrEmpty(secret)
            || await _challenges.FindVerifiedAsync(tenant.Id, TokenHash.Compute(secret), now, cancellationToken).ConfigureAwait(false) is not { } challenge
            || (challenge.Purpose == EmailChallengePurpose.SignUp && !tenant.RegistrationOpen))
        {
            return new CompleteResult(RegistrationFailure.Invalid);
        }

        // The check that costs nothing comes before the hash (D14). A wrong password does not end the challenge.
        if (string.IsNullOrEmpty(password) || PasswordPolicy.IsTooLongToHash(password) || PasswordPolicy.Check(password) is not null)
        {
            return new CompleteResult(RegistrationFailure.WeakPassword);
        }

        // D67: after the free check and before the costly hash. The challenge stays, so the user can try another password.
        switch (await _breached.CheckAsync(password, cancellationToken).ConfigureAwait(false))
        {
            case BreachCheckResult.Breached:
                return new CompleteResult(RegistrationFailure.BreachedPassword);
            case BreachCheckResult.Unavailable:
                return new CompleteResult(RegistrationFailure.CheckUnavailable);
        }

        var hash = await _hasher.HashAsync(password, cancellationToken).ConfigureAwait(false);
        if (!await _challenges.DeleteAsync(tenant.Id, challenge.Id, cancellationToken).ConfigureAwait(false))
        {
            return new CompleteResult(RegistrationFailure.Invalid);
        }

        if (challenge.Purpose == EmailChallengePurpose.Reset)
        {
            return await CompleteResetAsync(context, challenge, hash, sessionCookie, cancellationToken).ConfigureAwait(false);
        }

        var user = User.Register(Guid.CreateVersion7(), tenant.Id, challenge.EmailNormalized, hash, challenge.Name!, now);
        _users.Add(user);
        try
        {
            await _users.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ConcurrentUpdateException)
        {
            // The address got an account after the challenge started. The user starts again and gets the "account exists" email.
            return new CompleteResult(RegistrationFailure.Invalid);
        }

        await AuditAsync(context, AuditEventTypes.RegistrationCompleted, user.Id, null, cancellationToken).ConfigureAwait(false);
        var signIn = await _sessions.StartSessionAsync(context, user, sessionCookie, cancellationToken).ConfigureAwait(false);
        return signIn.Succeeded ? new CompleteResult(RegistrationFailure.None, signIn) : new CompleteResult(RegistrationFailure.SessionLimit, signIn);
    }

    private async Task<CompleteResult> CompleteResetAsync(
        RequestContext context,
        EmailChallenge challenge,
        string hash,
        string? sessionCookie,
        CancellationToken cancellationToken)
    {
        var tenant = context.Tenant;
        var now = _time.GetUtcNow();
        var user = await _users.FindByEmailAsync(tenant.Id, challenge.EmailNormalized, cancellationToken).ConfigureAwait(false);
        if (user is not { Status: UserStatus.Active })
        {
            return new CompleteResult(RegistrationFailure.Invalid);
        }

        var reset = await _resets.ResetAsync(tenant.Id, user.Id, hash, now, cancellationToken).ConfigureAwait(false);
        if (!reset.Changed)
        {
            return new CompleteResult(RegistrationFailure.Invalid);
        }

        // D66: the owner of the account learns of the change. The email carries no code and no password.
        _outbox.Enqueue(tenant.Id, user.Email, EmailTemplate.PasswordChanged, new EmailValues(tenant.Name));
        await _challenges.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await AuditAsync(context, AuditEventTypes.PasswordReset, user.Id, $"{reset.Families.Count} token families revoked, {reset.Passkeys} passkeys removed", cancellationToken).ConfigureAwait(false);

        // The session is new, so the reset did not end it (D65). The user is signed in on this browser only.
        var signIn = await _sessions.StartSessionAsync(context, user, sessionCookie, cancellationToken).ConfigureAwait(false);
        return signIn.Succeeded ? new CompleteResult(RegistrationFailure.None, signIn) : new CompleteResult(RegistrationFailure.SessionLimit, signIn);
    }

    private static StartResult Fail(RegistrationFailure failure) => new(null, failure);

    private static bool TryCheckName(string? name, out string? checkedName)
    {
        try
        {
            checkedName = User.CheckName(name);
            return true;
        }
        catch (DomainException)
        {
            checkedName = null;
            return false;
        }
    }

    private static bool IsSixDigits(string? code) => code is { Length: 6 } && code.All(char.IsAsciiDigit);

    /// <summary>D58: an HMAC with a key outside the database, over the tenant, the challenge, and the code.</summary>
    private byte[] CodeHmac(Guid tenantId, Guid challengeId, string code) =>
        HMACSHA256.HashData(_options.CodeKey!, Encoding.UTF8.GetBytes($"{tenantId:N}:{challengeId:N}:{code}"));

    private Task AuditAsync(RequestContext context, string type, Guid? userId, string? detail, CancellationToken cancellationToken) =>
        _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                type,
                context.CorrelationId,
                _time.GetUtcNow(),
                context.SourceIp,
                subjectUserId: userId,
                data: detail is null ? null : new Dictionary<string, string> { ["detail"] = detail }),
            cancellationToken);
}
