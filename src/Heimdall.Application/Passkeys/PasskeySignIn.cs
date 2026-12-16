using System.Buffers.Text;
using System.Security.Cryptography;
using Heimdall.Application.Audit;
using Heimdall.Application.Common;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Passkeys;

public sealed record PasskeySignInOptions(string ChallengeId, string OptionsJson);

/// <summary>Signs a user in with a passkey (D79, D83, D84, D87, D90). Every refusal looks the same to the caller.</summary>
public sealed class PasskeySignIn
{
    private readonly SessionService _sessions;
    private readonly IUserStore _users;
    private readonly IPasskeyStore _passkeys;
    private readonly IWebAuthnChallengeStore _challenges;
    private readonly IWebAuthn _webAuthn;
    private readonly IAuditLog _audit;
    private readonly TimeProvider _time;

    public PasskeySignIn(
        SessionService sessions,
        IUserStore users,
        IPasskeyStore passkeys,
        IWebAuthnChallengeStore challenges,
        IWebAuthn webAuthn,
        IAuditLog audit,
        TimeProvider time)
    {
        _sessions = sessions;
        _users = users;
        _passkeys = passkeys;
        _challenges = challenges;
        _webAuthn = webAuthn;
        _audit = audit;
        _time = time;
    }

    public async Task<PasskeySignInOptions> StartAsync(RequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        var challengeId = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var challenge = RandomNumberGenerator.GetBytes(WebAuthnChallenge.ChallengeLength);
        await _challenges.AddAsync(
            WebAuthnChallenge.Start(TokenHash.Compute(challengeId), context.Tenant.Id, WebAuthnPurpose.SignIn, challenge, null, _time.GetUtcNow()),
            cancellationToken).ConfigureAwait(false);
        return new PasskeySignInOptions(challengeId, _webAuthn.AssertionOptions(RelyingParty.Of(context), challenge));
    }

    /// <param name="sid">On "Confirm it is you", the account that the page names. The passkey must belong to it (D90).</param>
    public async Task<SignInResult> FinishAsync(
        RequestContext context,
        string? cookie,
        string? challengeId,
        string? credentialJson,
        string? sid,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (string.IsNullOrEmpty(challengeId) || string.IsNullOrEmpty(credentialJson)
            || _webAuthn.ReadCredentialId(credentialJson) is not { } credentialId)
        {
            return SignInResult.Failed;
        }

        var now = _time.GetUtcNow();
        var challenge = await _challenges
            .TakeAsync(context.Tenant.Id, TokenHash.Compute(challengeId), WebAuthnPurpose.SignIn, now, cancellationToken)
            .ConfigureAwait(false);
        if (challenge is null)
        {
            return SignInResult.Failed;
        }

        var passkey = await _passkeys.FindByCredentialIdAsync(context.Tenant.Id, credentialId, cancellationToken).ConfigureAwait(false);
        if (passkey is null)
        {
            return await RefuseAsync(context, null, "unknown passkey", cancellationToken).ConfigureAwait(false);
        }

        var assertion = await _webAuthn
            .VerifyAssertionAsync(RelyingParty.Of(context), challenge.Challenge, passkey, credentialJson, cancellationToken)
            .ConfigureAwait(false);
        if (assertion is null)
        {
            return await RefuseAsync(context, passkey.UserId, "passkey not verified", cancellationToken).ConfigureAwait(false);
        }

        var user = await _users.FindByIdAsync(context.Tenant.Id, passkey.UserId, cancellationToken).ConfigureAwait(false);
        string? reason = null;
        if (user is not { Status: UserStatus.Active })
        {
            reason = "user disabled";
        }
        else if (context.Tenant.Status != TenantStatus.Active)
        {
            reason = "tenant suspended";
        }
        else if (sid is not null && !(await _sessions.ListAsync(context, cookie, cancellationToken).ConfigureAwait(false))
            .Any(l => l.User.Id == user.Id && string.Equals(l.Session.Sid, sid, StringComparison.Ordinal)))
        {
            reason = "passkey of another account";
        }
        else if (!await _passkeys.TryRecordUseAsync(context.Tenant.Id, passkey.Id, assertion.SignCount, assertion.BackedUp, now, cancellationToken)
            .ConfigureAwait(false))
        {
            // D87: a lower counter can mean a copy of the authenticator.
            reason = "signature counter did not rise";
        }

        if (reason is not null)
        {
            return await RefuseAsync(context, passkey.UserId, reason, cancellationToken).ConfigureAwait(false);
        }

        await WriteAuditAsync(context, AuditEventTypes.LoginSucceeded, user!.Id, ("method", "passkey"), cancellationToken).ConfigureAwait(false);
        return await _sessions.StartSessionAsync(context, user, cookie, cancellationToken, SignInMethod.Passkey).ConfigureAwait(false);
    }

    private async Task<SignInResult> RefuseAsync(RequestContext context, Guid? userId, string reason, CancellationToken cancellationToken)
    {
        await WriteAuditAsync(context, AuditEventTypes.LoginFailed, userId, ("reason", reason), cancellationToken).ConfigureAwait(false);
        return SignInResult.Failed;
    }

    private Task WriteAuditAsync(RequestContext context, string type, Guid? userId, (string Key, string Value) detail, CancellationToken cancellationToken) =>
        _audit.WriteAsync(
            AuditEvent.Record(
                Guid.CreateVersion7(),
                context.Tenant.Id,
                type,
                context.CorrelationId,
                _time.GetUtcNow(),
                context.SourceIp,
                subjectUserId: userId,
                data: new Dictionary<string, string> { [detail.Key] = detail.Value }),
            cancellationToken);
}
