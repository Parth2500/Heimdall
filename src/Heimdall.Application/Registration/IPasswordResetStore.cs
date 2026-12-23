using Heimdall.Application.Logout;

namespace Heimdall.Application.Registration;

/// <param name="Changed">False when the user is missing or disabled. Then nothing changed.</param>
/// <param name="Families">The families that this reset revoked.</param>
/// <param name="Passkeys">The number of passkeys that this reset removed.</param>
public sealed record PasswordReset(bool Changed, IReadOnlyList<RevokedFamily> Families, int Passkeys)
{
    public static PasswordReset None { get; } = new(false, [], 0);
}

/// <summary>The password reset transaction (D65). The statements are in docs/schema-design.md, "Reset a password".</summary>
public interface IPasswordResetStore
{
    /// <summary>
    /// One transaction: sets the new hash and <c>password_changed_at</c> of an active user, ends every session of the user,
    /// removes every passkey of the user (D88),
    /// revokes every unrevoked family of the user (reason <c>password_reset</c>), and queues one back-channel logout for
    /// each client with a family of the user and a registered <c>backchannel_logout_uri</c>. When the user is missing or
    /// disabled, the call changes nothing.
    /// </summary>
    Task<PasswordReset> ResetAsync(Guid tenantId, Guid userId, string newPasswordHash, DateTimeOffset now, CancellationToken cancellationToken);
}
