using Heimdall.Application.Credentials;
using Heimdall.Application.Email;
using Heimdall.Application.Registration;
using Heimdall.Application.Users;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.UnitTests.Application;

/// <summary>
/// A test fake of the challenge store and the email outbox. They share one save, as they share one database context.
/// Each method has the conditions of the SQL statement in <c>EfEmailChallengeStore</c>.
/// </summary>
internal sealed class InMemoryEmailChallengeStore : IEmailChallengeStore, IEmailOutbox
{
    private readonly List<EmailChallenge> _added = [];
    private readonly List<(Guid Tenant, string To, EmailTemplate Template, EmailValues Values)> _queued = [];

    public List<EmailChallenge> Challenges { get; } = [];

    public List<(Guid Tenant, string To, EmailTemplate Template, EmailValues Values)> Mails { get; } = [];

    /// <summary>When set, the count of every address.</summary>
    public MailCounts? Counts { get; set; }

    /// <summary>When true, another request deletes the challenge just before this one does.</summary>
    public bool LoseDelete { get; set; }

    /// <summary>When true, another request verifies the challenge just before this one does.</summary>
    public bool LoseVerify { get; set; }

    public void Add(EmailChallenge challenge) => _added.Add(challenge);

    public void Enqueue(Guid tenantId, string recipient, EmailTemplate kind, EmailValues values) => _queued.Add((tenantId, recipient, kind, values));

    public Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        Challenges.AddRange(_added);
        Mails.AddRange(_queued);
        _added.Clear();
        _queued.Clear();
        return Task.CompletedTask;
    }

    public Task<MailCounts> CountAsync(Guid tenantId, string emailNormalized, DateTimeOffset now, CancellationToken cancellationToken)
    {
        int Since(TimeSpan age) => Challenges.Count(c => c.TenantId == tenantId && c.EmailNormalized == emailNormalized && c.CreatedAt > now - age);
        return Task.FromResult(Counts ?? new MailCounts(Since(TimeSpan.FromMinutes(1)), Since(TimeSpan.FromHours(1)), Since(TimeSpan.FromDays(1))));
    }

    public Task<EmailChallenge?> TakeAttemptAsync(Guid tenantId, TokenHash cookieHash, TokenHash? sessionHash, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var challenge = Challenges.SingleOrDefault(c =>
            c.TenantId == tenantId && c.CookieHash == cookieHash && c.SessionHash == sessionHash && c.Attempts < EmailChallenge.MaxAttempts && c.ExpiresAt > now && c.VerifiedAt is null);
        if (challenge is not null)
        {
            InMemoryTokenStore.Set(challenge, nameof(EmailChallenge.Attempts), challenge.Attempts + 1);
        }

        return Task.FromResult(challenge);
    }

    public Task<bool> MarkVerifiedAsync(Guid tenantId, Guid id, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var challenge = Challenges.SingleOrDefault(c => c.TenantId == tenantId && c.Id == id && c.VerifiedAt is null && c.ExpiresAt > now);
        if (challenge is null || LoseVerify)
        {
            return Task.FromResult(false);
        }

        InMemoryTokenStore.Set<DateTimeOffset?>(challenge, nameof(EmailChallenge.VerifiedAt), now);
        InMemoryTokenStore.Set(challenge, nameof(EmailChallenge.ExpiresAt), now + EmailChallenge.Lifetime);
        return Task.FromResult(true);
    }

    public Task<EmailChallenge?> FindVerifiedAsync(Guid tenantId, TokenHash cookieHash, DateTimeOffset now, CancellationToken cancellationToken) =>
        Task.FromResult(Challenges.SingleOrDefault(c => c.TenantId == tenantId && c.CookieHash == cookieHash && c.VerifiedAt is not null && c.ExpiresAt > now));

    public Task<bool> DeleteAsync(Guid tenantId, Guid id, CancellationToken cancellationToken) =>
        Task.FromResult(Challenges.RemoveAll(c => c.TenantId == tenantId && c.Id == id) == 1 && !LoseDelete);
}

/// <summary>A test fake of the reset transaction. It changes the password only. The integration tests check the rest.</summary>
internal sealed class FakePasswordResetStore(InMemoryUserStore users) : IPasswordResetStore
{
    /// <summary>What a reset that changes something reports.</summary>
    public PasswordReset Result { get; set; } = new(true, [], 0);

    public Task<PasswordReset> ResetAsync(Guid tenantId, Guid userId, string newPasswordHash, DateTimeOffset now, CancellationToken cancellationToken)
    {
        if (Result.Changed)
        {
            users.Users.Single(u => u.TenantId == tenantId && u.Id == userId).ChangePassword(newPasswordHash, now);
        }

        return Task.FromResult(Result);
    }

    /// <summary>When true, a reset sets another hash just before this change.</summary>
    public bool LoseChange { get; set; }

    /// <summary>The outbox that a change saves with itself.</summary>
    public InMemoryEmailChallengeStore? Outbox { get; init; }

    public async Task<PasswordReset> ChangeAsync(
        Guid tenantId, Guid userId, string verifiedHash, string newPasswordHash, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var user = users.Users.Single(u => u.TenantId == tenantId && u.Id == userId);
        if (LoseChange || user.PasswordHash != verifiedHash)
        {
            return PasswordReset.None;
        }

        user.ChangePassword(newPasswordHash, now);
        await (Outbox?.SaveChangesAsync(cancellationToken) ?? Task.CompletedTask);
        return Result;
    }
}

/// <summary>A test fake of the email change transaction, with the conditions of <c>EfEmailChangeStore</c>.</summary>
internal sealed class InMemoryEmailChangeStore(InMemoryUserStore users, InMemoryEmailChallengeStore challenges) : IEmailChangeStore
{
    public async Task<bool> ApplyAsync(
        Guid tenantId, Guid userId, Guid challengeId, string oldEmailNormalized, string newEmailNormalized, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var user = users.Users.Single(u => u.TenantId == tenantId && u.Id == userId);
        if (user.EmailNormalized != oldEmailNormalized
            || users.Users.Any(u => u.TenantId == tenantId && u.EmailNormalized == newEmailNormalized)
            || !await challenges.DeleteAsync(tenantId, challengeId, cancellationToken))
        {
            return false;
        }

        user.ChangeEmail(newEmailNormalized, now);
        await challenges.SaveChangesAsync(cancellationToken);
        return true;
    }
}

/// <summary>Records each password that it checks, and gives the answer that the test sets.</summary>
internal sealed class FakeBreachedPasswordCheck : IBreachedPasswordCheck
{
    public BreachCheckResult Result { get; set; } = BreachCheckResult.Clean;

    public List<string> Checked { get; } = [];

    public Task<BreachCheckResult> CheckAsync(string password, CancellationToken cancellationToken)
    {
        Checked.Add(password);
        return Task.FromResult(Result);
    }
}
