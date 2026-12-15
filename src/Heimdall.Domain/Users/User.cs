using Heimdall.Domain.Common;

namespace Heimdall.Domain.Users;

public enum UserStatus
{
    Active,
    Disabled,
}

public sealed class User
{
    private User(
        Guid id,
        Guid tenantId,
        string email,
        string emailNormalized,
        string passwordHash,
        UserStatus status,
        DateTimeOffset createdAt)
    {
        Id = id;
        TenantId = tenantId;
        Email = email;
        EmailNormalized = emailNormalized;
        PasswordHash = passwordHash;
        Status = status;
        CreatedAt = createdAt;
        PasswordChangedAt = createdAt;
    }

    /// <summary>The value of the <c>sub</c> claim. It never changes and is never reused.</summary>
    public Guid Id { get; }

    public Guid TenantId { get; }

    public string Email { get; }

    /// <summary>Lowercase form of the email. It is unique within a tenant.</summary>
    public string EmailNormalized { get; }

    /// <summary>An Argon2id hash. The domain never sees the plain password (D3).</summary>
    public string PasswordHash { get; private set; }

    public UserStatus Status { get; private set; }

    public DateTimeOffset CreatedAt { get; }

    /// <summary>Sessions created before this time are no longer valid.</summary>
    public DateTimeOffset PasswordChangedAt { get; private set; }

    /// <summary>The display name from sign-up (D62), or null for a user that an operator created. At most <see cref="MaxNameLength"/> characters.</summary>
    public string? Name { get; private set; }

    /// <summary>When the user proved control of the address with a code (D62). Null when nobody proved it.</summary>
    public DateTimeOffset? EmailVerifiedAt { get; private set; }

    public const int MaxNameLength = 100;

    /// <summary>
    /// A cheap shape check: one or more characters, an at sign, one or more characters, no space. The code that was sent
    /// proves the address (D57), so the check does not try to parse RFC 5322. At most 254 characters (RFC 5321).
    /// </summary>
    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 254)
        {
            return false;
        }

        var at = email.IndexOf('@', StringComparison.Ordinal);
        return at > 0 && at < email.Length - 1 && email.IndexOf('@', at + 1) < 0 && !email.Any(char.IsWhiteSpace);
    }

    public static string NormalizeEmail(string email) => Guard.NotBlank(email, nameof(email)).ToLowerInvariant();

    public static User Create(Guid id, Guid tenantId, string email, string passwordHash, DateTimeOffset now)
    {
        Guard.NotEmpty(id, nameof(id));
        Guard.NotEmpty(tenantId, nameof(tenantId));

        var trimmed = Guard.NotBlank(email, nameof(email));
        if (!IsValidEmail(trimmed))
        {
            throw new DomainException("The email address is not valid.");
        }

        return new User(
            id,
            tenantId,
            trimmed,
            NormalizeEmail(trimmed),
            Guard.NotBlank(passwordHash, nameof(passwordHash)),
            UserStatus.Active,
            now);
    }

    /// <summary>
    /// A user that signed up. Heimdall creates the row only after the code and the password are accepted, so the address
    /// is already proven (D62).
    /// </summary>
    public static User Register(Guid id, Guid tenantId, string email, string passwordHash, string name, DateTimeOffset now)
    {
        var user = Create(id, tenantId, email, passwordHash, now);
        user.Name = CheckName(name);
        user.EmailVerifiedAt = now;
        return user;
    }

    /// <summary>The name without surrounding space. It is not empty, has at most <see cref="MaxNameLength"/> characters, and has no control characters.</summary>
    public static string CheckName(string? name)
    {
        var trimmed = Guard.NotBlank(name, nameof(name)).Trim();
        if (trimmed.Length > MaxNameLength || trimmed.Any(char.IsControl))
        {
            throw new DomainException("The name is not valid.");
        }

        return trimmed;
    }

    public void ChangePassword(string newPasswordHash, DateTimeOffset now)
    {
        PasswordHash = Guard.NotBlank(newPasswordHash, nameof(newPasswordHash));
        PasswordChangedAt = now;
    }

    /// <summary>
    /// Replaces the hash of the same password with a hash that uses stronger parameters. The password did not
    /// change, so <see cref="PasswordChangedAt"/> stays and the user's sessions stay valid.
    /// </summary>
    public void UpgradePasswordHash(string newPasswordHash) =>
        PasswordHash = Guard.NotBlank(newPasswordHash, nameof(newPasswordHash));

    public void Disable() => Status = UserStatus.Disabled;

    public void Enable() => Status = UserStatus.Active;
}
