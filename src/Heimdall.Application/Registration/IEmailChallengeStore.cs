using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Registration;

/// <summary>The challenges that one address started in the last minute, hour, and day (D61).</summary>
public sealed record MailCounts(int LastMinute, int LastHour, int LastDay);

/// <summary>The <c>email_challenges</c> table of one tenant. It shares the request's unit of work with the email outbox.</summary>
public interface IEmailChallengeStore
{
    void Add(EmailChallenge challenge);

    /// <summary>Saves the added challenge and the outbox row in one transaction.</summary>
    Task SaveChangesAsync(CancellationToken cancellationToken);

    /// <summary>How many challenges this normalized address started in the last minute, hour, and day. Counts every purpose.</summary>
    Task<MailCounts> CountAsync(Guid tenantId, string emailNormalized, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>
    /// One conditional statement that adds 1 to <c>attempts</c> only when the challenge exists, has fewer than 5 attempts,
    /// is not expired, and is not verified. It returns the challenge, or null. Parallel guesses cannot pass the limit (D57).
    /// </summary>
    Task<EmailChallenge?> TakeAttemptAsync(Guid tenantId, TokenHash cookieHash, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>
    /// Marks the challenge verified, once, and gives the password step the same time as a code has (D57). Returns false
    /// when another request verified it first.
    /// </summary>
    Task<bool> MarkVerifiedAsync(Guid tenantId, Guid id, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>The verified, unexpired challenge of this cookie, or null.</summary>
    Task<EmailChallenge?> FindVerifiedAsync(Guid tenantId, TokenHash cookieHash, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>Deletes the challenge. Returns false when it is already gone, so one challenge creates one account.</summary>
    Task<bool> DeleteAsync(Guid tenantId, Guid id, CancellationToken cancellationToken);
}
