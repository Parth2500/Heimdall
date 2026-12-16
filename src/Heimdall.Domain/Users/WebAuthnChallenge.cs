using Heimdall.Domain.Common;

namespace Heimdall.Domain.Users;

/// <summary>What a WebAuthn challenge is for. An answer for one purpose does not work for the other.</summary>
public enum WebAuthnPurpose
{
    Registration = 1,
    SignIn = 2,
}

/// <summary>
/// One challenge that waits for the answer of an authenticator (D84). It works once, for 5 minutes. A registration
/// challenge is bound to the session that asked for it, so another browser cannot add its key to the account.
/// </summary>
public sealed class WebAuthnChallenge
{
    /// <summary>D84: how long the answer may take.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>256 random bits. WebAuthn asks for at least 128.</summary>
    public const int ChallengeLength = 32;

#pragma warning disable CS8618 // EF Core sets the properties after it calls this constructor.
    private WebAuthnChallenge()
    {
    }
#pragma warning restore CS8618

    private WebAuthnChallenge(TokenHash idHash, Guid tenantId, WebAuthnPurpose purpose, byte[] challenge, TokenHash? sessionHash, DateTimeOffset expiresAt)
    {
        IdHash = idHash;
        TenantId = tenantId;
        Purpose = purpose;
        Challenge = challenge;
        SessionHash = sessionHash;
        ExpiresAt = expiresAt;
    }

    /// <summary>The hash of the random ID that the browser holds.</summary>
    public TokenHash IdHash { get; private set; }

    public Guid TenantId { get; private set; }

    public WebAuthnPurpose Purpose { get; private set; }

    public byte[] Challenge { get; private set; }

    public TokenHash? SessionHash { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public static WebAuthnChallenge Start(
        TokenHash idHash, Guid tenantId, WebAuthnPurpose purpose, byte[] challenge, TokenHash? sessionHash, DateTimeOffset now)
    {
        Guard.NotEmpty(tenantId, nameof(tenantId));
        ArgumentNullException.ThrowIfNull(challenge);
        if (challenge.Length != ChallengeLength)
        {
            throw new DomainException($"A challenge has {ChallengeLength} bytes.");
        }

        if ((purpose == WebAuthnPurpose.Registration) != (sessionHash is not null))
        {
            throw new DomainException("A registration challenge has a session. A sign-in challenge has none.");
        }

        return new WebAuthnChallenge(idHash, tenantId, purpose, [.. challenge], sessionHash, now + Lifetime);
    }
}
