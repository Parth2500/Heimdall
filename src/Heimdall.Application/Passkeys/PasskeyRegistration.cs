using System.Buffers.Text;
using System.Security.Cryptography;
using Heimdall.Application.Audit;
using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Sessions;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Passkeys;

public enum PasskeyFailure
{
    None,

    /// <summary>The <c>sid</c> names no signed-in account of this browser.</summary>
    NoAccount,

    /// <summary>D85: the sign-in is too old. The user signs in again, then retries.</summary>
    ReauthenticationRequired,

    /// <summary>D86: the user already has the most passkeys.</summary>
    LimitReached,

    /// <summary>A bad name, an unknown or used challenge, or an answer that does not verify.</summary>
    Invalid,
}

public sealed record RegistrationOptionsResult(PasskeyFailure Failure, string? ChallengeId = null, string? OptionsJson = null);

/// <summary>Adds a passkey to a signed-in account (D83 to D86).</summary>
public sealed class PasskeyRegistration
{
    /// <summary>D85: a stolen session cookie must not add a lasting key long after the sign-in.</summary>
    public static readonly TimeSpan RecentSignIn = TimeSpan.FromMinutes(10);

    private readonly SessionService _sessions;
    private readonly IPasskeyStore _passkeys;
    private readonly IWebAuthnChallengeStore _challenges;
    private readonly IWebAuthn _webAuthn;
    private readonly IEmailOutbox _outbox;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public PasskeyRegistration(
        SessionService sessions,
        IPasskeyStore passkeys,
        IWebAuthnChallengeStore challenges,
        IWebAuthn webAuthn,
        IEmailOutbox outbox,
        IAuditLog audit,
        TimeProvider time)
    {
        _sessions = sessions;
        _passkeys = passkeys;
        _challenges = challenges;
        _webAuthn = webAuthn;
        _outbox = outbox;
        _audit = audit;
        _time = time;
    }

    public async Task<RegistrationOptionsResult> StartAsync(RequestContext context, string? cookie, string? sid, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var (failure, account, existing) = await AllowedAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false);
        if (failure != PasskeyFailure.None)
        {
            return new RegistrationOptionsResult(failure);
        }

        var challengeId = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var challenge = RandomNumberGenerator.GetBytes(WebAuthnChallenge.ChallengeLength);
        await _challenges.AddAsync(
            WebAuthnChallenge.Start(
                TokenHash.Compute(challengeId),
                context.Tenant.Id,
                WebAuthnPurpose.Registration,
                challenge,
                account!.Session.IdHash,
                _time.GetUtcNow()),
            cancellationToken).ConfigureAwait(false);

        var options = _webAuthn.CreationOptions(RelyingPartyOf(context), account.User, challenge, [.. existing.Select(p => p.CredentialId)]);
        return new RegistrationOptionsResult(PasskeyFailure.None, challengeId, options);
    }

    public async Task<PasskeyFailure> FinishAsync(
        RequestContext context,
        string? cookie,
        string? sid,
        string? challengeId,
        string? name,
        string? credentialJson,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var (failure, account, existing) = await AllowedAsync(context, cookie, sid, cancellationToken).ConfigureAwait(false);
        if (failure != PasskeyFailure.None)
        {
            return failure;
        }

        var trimmed = name?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > Passkey.MaxNameLength
            || string.IsNullOrEmpty(challengeId) || string.IsNullOrEmpty(credentialJson))
        {
            return PasskeyFailure.Invalid;
        }

        var now = _time.GetUtcNow();
        var challenge = await _challenges
            .TakeAsync(context.Tenant.Id, TokenHash.Compute(challengeId), WebAuthnPurpose.Registration, now, cancellationToken)
            .ConfigureAwait(false);

        // D84: the challenge of another session would put that browser's key on this account.
        if (challenge is null || challenge.SessionHash != account!.Session.IdHash)
        {
            return PasskeyFailure.Invalid;
        }

        var user = account.User;
        var credential = await _webAuthn
            .VerifyRegistrationAsync(RelyingPartyOf(context), user, challenge.Challenge, [.. existing.Select(p => p.CredentialId)], credentialJson, cancellationToken)
            .ConfigureAwait(false);
        if (credential is null)
        {
            return PasskeyFailure.Invalid;
        }

        var passkey = Passkey.Register(
            Guid.CreateVersion7(),
            context.Tenant.Id,
            user.Id,
            credential.CredentialId,
            credential.PublicKey,
            credential.SignCount,
            credential.Aaguid,
            trimmed,
            credential.BackupEligible,
            credential.BackedUp,
            now);
        _passkeys.Add(passkey);

        // One save writes the passkey and the email together, so no passkey is added without a notice (D85).
        _outbox.Enqueue(context.Tenant.Id, user.Email, EmailTemplate.PasskeyAdded, new EmailValues(context.Tenant.Name));
        try
        {
            if (!await _passkeys.TrySaveAsync(context.Tenant.Id, account.Session.IdHash, cancellationToken).ConfigureAwait(false))
            {
                return PasskeyFailure.NoAccount;
            }
        }
        catch (ConcurrentUpdateException)
        {
            return PasskeyFailure.Invalid;
        }

        await _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                AuditEventTypes.PasskeyRegistered,
                context.CorrelationId,
                now,
                context.SourceIp,
                actorUserId: user.Id,
                subjectUserId: user.Id,
                data: new Dictionary<string, string> { ["passkey_id"] = passkey.Id.ToString(), ["aaguid"] = passkey.Aaguid.ToString() }),
            cancellationToken).ConfigureAwait(false);
        return PasskeyFailure.None;
    }

    private static RelyingParty RelyingPartyOf(RequestContext context) =>
        new(context.Tenant.Host, context.Issuer, context.Tenant.Name);

    private async Task<(PasskeyFailure Failure, ListedSession? Account, IReadOnlyList<Passkey> Existing)> AllowedAsync(
        RequestContext context, string? cookie, string? sid, CancellationToken cancellationToken)
    {
        var account = (await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false))
            .FirstOrDefault(l => l.Live && string.Equals(l.Session.Sid, sid, StringComparison.Ordinal));
        if (account is null)
        {
            return (PasskeyFailure.NoAccount, null, []);
        }

        if (!account.Session.IsAuthenticatedWithin(RecentSignIn, _time.GetUtcNow()))
        {
            return (PasskeyFailure.ReauthenticationRequired, null, []);
        }

        // shortcut: count and insert are not atomic, so two tabs can reach 11. The limit only stops table filling.
        var existing = await _passkeys.ListAsync(context.Tenant.Id, account.User.Id, cancellationToken).ConfigureAwait(false);
        return existing.Count >= Passkey.MaxForEachUser
            ? (PasskeyFailure.LimitReached, null, [])
            : (PasskeyFailure.None, account, existing);
    }
}
