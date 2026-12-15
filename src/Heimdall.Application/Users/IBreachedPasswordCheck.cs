namespace Heimdall.Application.Users;

public enum BreachCheckResult
{
    /// <summary>The password is not in the list.</summary>
    Clean,

    /// <summary>The password is in the list (D14).</summary>
    Breached,

    /// <summary>The check could not run. The caller must not accept the password (D67).</summary>
    Unavailable,
}

/// <summary>
/// The breached-password check of D14 and D67. It runs at sign-up and at password reset, never at sign-in. An
/// implementation never sends the password out and never throws for a network failure.
/// </summary>
public interface IBreachedPasswordCheck
{
    Task<BreachCheckResult> CheckAsync(string password, CancellationToken cancellationToken);
}

/// <summary>Accepts every password. It is the setting for a deployment that turns the check off.</summary>
public sealed class NoBreachedPasswordCheck : IBreachedPasswordCheck
{
    public Task<BreachCheckResult> CheckAsync(string password, CancellationToken cancellationToken) =>
        Task.FromResult(BreachCheckResult.Clean);
}
