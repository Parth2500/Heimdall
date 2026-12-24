using Heimdall.Domain.Common;

namespace Heimdall.Domain.Users;

/// <summary>What an email challenge proves control of the address for. One challenge has one purpose (D57).</summary>
public enum EmailChallengePurpose
{
    SignUp = 1,
    Reset = 2,

    /// <summary>A signed-in user moves the account to this address (D107).</summary>
    EmailChange = 3,
}

/// <summary>
/// One stored attempt to prove control of an email address (D57, D58). Heimdall sends a six-digit code and keeps only its
/// HMAC. A challenge works only with its challenge cookie, so Heimdall keeps only a hash of the cookie secret. The code
/// works once, for 10 minutes, and for 5 attempts. The attempt counter and the verified time change by single SQL
/// statements in the store, so parallel guesses cannot pass the limit.
/// </summary>
public sealed class EmailChallenge
{
    /// <summary>D57: a code works for this long. A verified challenge gets the same time for the password step.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    /// <summary>D57: the guesses for one challenge.</summary>
    public const int MaxAttempts = 5;

    /// <summary>HMAC-SHA-256 gives 32 bytes.</summary>
    public const int CodeHmacLength = 32;

#pragma warning disable CS8618 // EF Core sets the properties after it calls this constructor.
    private EmailChallenge()
    {
    }
#pragma warning restore CS8618

    private EmailChallenge(
        Guid id,
        Guid tenantId,
        EmailChallengePurpose purpose,
        string emailNormalized,
        string? name,
        byte[] codeHmac,
        TokenHash cookieHash,
        Guid? requestId,
        TokenHash? sessionHash,
        DateTimeOffset now)
    {
        Id = id;
        TenantId = tenantId;
        Purpose = purpose;
        EmailNormalized = emailNormalized;
        Name = name;
        CodeHmac = codeHmac;
        CookieHash = cookieHash;
        RequestId = requestId;
        SessionHash = sessionHash;
        CreatedAt = now;
        ExpiresAt = now + Lifetime;
    }

    public Guid Id { get; private set; }

    public Guid TenantId { get; private set; }

    public EmailChallengePurpose Purpose { get; private set; }

    /// <summary>The normalized address. A sign-up for a known address gets a challenge too (D59), and nobody can use it.</summary>
    public string EmailNormalized { get; private set; }

    /// <summary>The display name of a sign-up. Null for the other purposes.</summary>
    public string? Name { get; private set; }

    /// <summary>The HMAC of the code (D58).</summary>
    public byte[] CodeHmac { get; private set; }

    /// <summary>The hash of the challenge cookie secret (D58).</summary>
    public TokenHash CookieHash { get; private set; }

    /// <summary>The stored authorization request that started the flow (D64). Null for an email change.</summary>
    public Guid? RequestId { get; private set; }

    /// <summary>
    /// The session that asked for an email change (D107). Only that session can enter the code. Null for the other purposes.
    /// </summary>
    public TokenHash? SessionHash { get; private set; }

    public int Attempts { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    /// <summary>When the user entered the right code. The password step needs it.</summary>
    public DateTimeOffset? VerifiedAt { get; private set; }

    public static EmailChallenge Start(
        Guid id,
        Guid tenantId,
        EmailChallengePurpose purpose,
        string emailNormalized,
        string? name,
        byte[] codeHmac,
        TokenHash cookieHash,
        Guid requestId,
        DateTimeOffset now)
    {
        Guard.NotEmpty(requestId, nameof(requestId));
        if (purpose is not (EmailChallengePurpose.SignUp or EmailChallengePurpose.Reset))
        {
            throw new DomainException("Only a sign-up or a reset starts from an authorization request.");
        }

        if (purpose == EmailChallengePurpose.SignUp)
        {
            name = User.CheckName(name);
        }
        else if (name is not null)
        {
            throw new DomainException("A reset challenge has no name.");
        }

        return Create(id, tenantId, purpose, emailNormalized, name, codeHmac, cookieHash, requestId, null, now);
    }

    /// <summary>An email change of a signed-in user. It starts from a session, not from an authorization request (D107).</summary>
    public static EmailChallenge StartEmailChange(
        Guid id,
        Guid tenantId,
        string newEmailNormalized,
        byte[] codeHmac,
        TokenHash cookieHash,
        TokenHash sessionHash,
        DateTimeOffset now) =>
        Create(id, tenantId, EmailChallengePurpose.EmailChange, newEmailNormalized, null, codeHmac, cookieHash, null, sessionHash, now);

    private static EmailChallenge Create(
        Guid id,
        Guid tenantId,
        EmailChallengePurpose purpose,
        string emailNormalized,
        string? name,
        byte[] codeHmac,
        TokenHash cookieHash,
        Guid? requestId,
        TokenHash? sessionHash,
        DateTimeOffset now)
    {
        Guard.NotEmpty(id, nameof(id));
        Guard.NotEmpty(tenantId, nameof(tenantId));
        ArgumentNullException.ThrowIfNull(codeHmac);
        if (codeHmac.Length != CodeHmacLength)
        {
            throw new DomainException($"The code HMAC must be {CodeHmacLength} bytes long.");
        }

        return new EmailChallenge(
            id,
            tenantId,
            purpose,
            Guard.NotBlank(emailNormalized, nameof(emailNormalized)),
            name,
            codeHmac,
            cookieHash,
            requestId,
            sessionHash,
            now);
    }
}
