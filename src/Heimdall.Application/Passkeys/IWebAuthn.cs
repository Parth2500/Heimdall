using Heimdall.Application.Common;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Passkeys;

/// <summary>Who the passkey belongs to: the tenant host, its issuer origin, and its name (D81). Never from the request.</summary>
public sealed record RelyingParty(string Id, string Origin, string Name)
{
    public static RelyingParty Of(RequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return new(context.Tenant.Host, context.Issuer, context.Tenant.Name);
    }
}

/// <summary>What the authenticator proved at a sign-in.</summary>
public sealed record VerifiedAssertion(uint SignCount, bool BackedUp);

/// <summary>What the authenticator proved at registration.</summary>
public sealed record RegisteredCredential(
    byte[] CredentialId, byte[] PublicKey, uint SignCount, Guid Aaguid, bool BackupEligible, bool BackedUp);

/// <summary>The WebAuthn protocol (D80). Heimdall does not verify the signatures with its own code.</summary>
public interface IWebAuthn
{
    /// <summary>The options that the page gives to <c>navigator.credentials.create</c>, as JSON.</summary>
    string CreationOptions(RelyingParty relyingParty, User user, byte[] challenge, IReadOnlyList<byte[]> existingCredentialIds);

    /// <summary>Checks the answer of the authenticator. Null when it does not pass.</summary>
    Task<RegisteredCredential?> VerifyRegistrationAsync(
        RelyingParty relyingParty,
        User user,
        byte[] challenge,
        IReadOnlyList<byte[]> existingCredentialIds,
        string credentialJson,
        CancellationToken cancellationToken);

    /// <summary>The options that the page gives to <c>navigator.credentials.get</c>. No credential list (D83).</summary>
    string AssertionOptions(RelyingParty relyingParty, byte[] challenge);

    /// <summary>Null when the answer names no credential.</summary>
    byte[]? ReadCredentialId(string credentialJson);

    /// <summary>
    /// Checks the signature, the origin, the challenge, the user verification, and the user handle. It does not check the
    /// signature counter: the store does that in one statement (D87). Null when a check fails.
    /// </summary>
    Task<VerifiedAssertion?> VerifyAssertionAsync(
        RelyingParty relyingParty, byte[] challenge, Passkey passkey, string credentialJson, CancellationToken cancellationToken);
}
