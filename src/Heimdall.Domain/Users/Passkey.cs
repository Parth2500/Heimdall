using Heimdall.Domain.Common;

namespace Heimdall.Domain.Users;

/// <summary>
/// One WebAuthn credential of a user (D79, D83). Heimdall keeps the public key only. The private key never leaves the
/// authenticator.
/// </summary>
public sealed class Passkey
{
    /// <summary>D86: the passkeys of one user.</summary>
    public const int MaxForEachUser = 10;

    /// <summary>D86: the length of a name that the user gives.</summary>
    public const int MaxNameLength = 64;

    /// <summary>The longest credential ID that WebAuthn allows.</summary>
    public const int MaxCredentialIdLength = 1023;

#pragma warning disable CS8618 // EF Core sets the properties after it calls this constructor.
    private Passkey()
    {
    }
#pragma warning restore CS8618

    private Passkey(Guid id, Guid tenantId, Guid userId, byte[] credentialId, byte[] publicKey)
    {
        Id = id;
        TenantId = tenantId;
        UserId = userId;
        CredentialId = credentialId;
        PublicKey = publicKey;
    }

    public Guid Id { get; private set; }

    public Guid TenantId { get; private set; }

    public Guid UserId { get; private set; }

    public byte[] CredentialId { get; private set; }

    /// <summary>The public key in COSE form, as the authenticator sent it.</summary>
    public byte[] PublicKey { get; private set; }

    /// <summary>The signature counter (D87). Synced passkeys always send zero.</summary>
    public long SignCount { get; private set; }

    /// <summary>The authenticator model. For display only: without attestation it proves nothing (D82).</summary>
    public Guid Aaguid { get; private set; }

    public string Name { get; private set; } = "";

    public bool BackupEligible { get; private set; }

    public bool BackedUp { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset? LastUsedAt { get; private set; }

    public static Passkey Register(
        Guid id,
        Guid tenantId,
        Guid userId,
        byte[] credentialId,
        byte[] publicKey,
        uint signCount,
        Guid aaguid,
        string name,
        bool backupEligible,
        bool backedUp,
        DateTimeOffset now)
    {
        Guard.NotEmpty(id, nameof(id));
        Guard.NotEmpty(tenantId, nameof(tenantId));
        Guard.NotEmpty(userId, nameof(userId));
        ArgumentNullException.ThrowIfNull(credentialId);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (credentialId.Length is 0 or > MaxCredentialIdLength)
        {
            throw new DomainException($"A credential ID has 1 to {MaxCredentialIdLength} bytes.");
        }

        if (publicKey.Length == 0)
        {
            throw new DomainException("A passkey needs a public key.");
        }

        var trimmed = Guard.NotBlank(name, nameof(name));
        if (trimmed.Length > MaxNameLength)
        {
            throw new DomainException($"A passkey name has at most {MaxNameLength} characters.");
        }

        return new Passkey(id, tenantId, userId, [.. credentialId], [.. publicKey])
        {
            SignCount = signCount,
            Aaguid = aaguid,
            Name = trimmed,
            BackupEligible = backupEligible,
            BackedUp = backedUp,
            CreatedAt = now,
        };
    }
}
