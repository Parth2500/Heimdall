using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.Application.Passkeys;

/// <summary>The waiting WebAuthn challenges of the request's tenant (D84).</summary>
public interface IWebAuthnChallengeStore
{
    Task AddAsync(WebAuthnChallenge challenge, CancellationToken cancellationToken);

    /// <summary>
    /// Removes and returns the challenge in one statement, so it works once. Null when it is unknown, expired, used, or
    /// for another purpose.
    /// </summary>
    Task<WebAuthnChallenge?> TakeAsync(Guid tenantId, TokenHash idHash, WebAuthnPurpose purpose, DateTimeOffset now, CancellationToken cancellationToken);
}
