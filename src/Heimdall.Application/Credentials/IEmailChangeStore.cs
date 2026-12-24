namespace Heimdall.Application.Credentials;

/// <summary>The transaction of an email change (D107). The statements are in docs/schema-design.md, "Change an email address".</summary>
public interface IEmailChangeStore
{
    /// <summary>
    /// One transaction: deletes the challenge, sets the proven address and <c>email_verified_at</c> of an active user, and
    /// saves the emails that the caller queued. False when the challenge is gone, the user is disabled, the address of the
    /// user is no longer <paramref name="oldEmailNormalized"/>, or another account took the new address. Then nothing changed.
    /// </summary>
    Task<bool> ApplyAsync(
        Guid tenantId,
        Guid userId,
        Guid challengeId,
        string oldEmailNormalized,
        string newEmailNormalized,
        DateTimeOffset now,
        CancellationToken cancellationToken);
}
