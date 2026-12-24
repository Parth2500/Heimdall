using System.Text.RegularExpressions;
using Heimdall.Domain.Common;

namespace Heimdall.Domain.Users;

public enum UserStatus
{
    Active,
    Disabled,
}

public sealed partial class User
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

    public string Email { get; private set; }

    /// <summary>Lowercase form of the email. It is unique within a tenant.</summary>
    public string EmailNormalized { get; private set; }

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
    /// Accepts a plain address only: a dot-atom local part (at most 64 characters), an at sign, and a domain of letters,
    /// digits, and hyphens. It refuses a display name, an angle bracket, a comma, a quote, a comment, and any space.
    /// Heimdall sends the code to this exact text and stores it as the verified address (D57, D62). A looser check could
    /// let the mail parser read a different recipient than the stored address ("Bob&lt;a@evil.example&gt;"). At most 254
    /// characters (RFC 5321).
    /// </summary>
    /// <remarks>shortcut: no quoted local part and no non-ASCII address (RFC 6531). Add them when a user needs one.</remarks>
    public static bool IsValidEmail(string? email) =>
        email is { Length: <= 254 } && PlainAddress().IsMatch(email) && email.IndexOf('@', StringComparison.Ordinal) <= 64;

    [GeneratedRegex(@"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex PlainAddress();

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
    /// Sets an address that the user proved with a code (D107). The <see cref="Id"/> stays, so the <c>sub</c> claim, the
    /// sessions, and the token families stay too.
    /// </summary>
    public void ChangeEmail(string newEmail, DateTimeOffset now)
    {
        var trimmed = newEmail?.Trim();
        if (!IsValidEmail(trimmed))
        {
            throw new DomainException("The email address is not valid.");
        }

        Email = trimmed!;
        EmailNormalized = NormalizeEmail(trimmed!);
        EmailVerifiedAt = now;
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
