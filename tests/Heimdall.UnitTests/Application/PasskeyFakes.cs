using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Passkeys;
using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.UnitTests.Application;

internal sealed class PasskeyFakes : IPasskeyStore, IWebAuthnChallengeStore, IWebAuthn, IEmailOutbox
{
    private readonly List<WebAuthnChallenge> _challenges = [];

    public List<Passkey> Passkeys { get; } = [];

    public List<(string, EmailTemplate)> Emails { get; } = [];

    public RelyingParty? RelyingParty { get; private set; }

    public bool Refuse { get; set; }

    public bool Duplicate { get; set; }

    public void Add(Passkey passkey) => Passkeys.Add(passkey);

    public bool SessionEnded { get; set; }

    public Task<bool> TrySaveAsync(Guid tenantId, TokenHash sessionHash, CancellationToken cancellationToken) =>
        Duplicate ? throw new ConcurrentUpdateException("duplicate", new InvalidOperationException()) : Task.FromResult(!SessionEnded);

    public Task<IReadOnlyList<Passkey>> ListAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<Passkey>>([.. Passkeys.Where(p => p.UserId == userId)]);

    public bool CounterFell { get; set; }

    public Task<Passkey?> FindByCredentialIdAsync(Guid tenantId, byte[] credentialId, CancellationToken cancellationToken) =>
        Task.FromResult(Passkeys.Find(p => p.CredentialId.AsSpan().SequenceEqual(credentialId)));

    public Task<bool> TryRecordUseAsync(Guid tenantId, Guid id, uint signCount, bool backedUp, DateTimeOffset now, CancellationToken cancellationToken) =>
        Task.FromResult(!CounterFell);

    public bool AlreadyRemoved { get; set; }

    public Task<bool> RemoveAsync(Guid tenantId, Guid userId, Guid id, CancellationToken cancellationToken) =>
        Task.FromResult(!AlreadyRemoved && Passkeys.RemoveAll(p => p.UserId == userId && p.Id == id) == 1);

    public Task AddAsync(WebAuthnChallenge challenge, CancellationToken cancellationToken)
    {
        _challenges.Add(challenge);
        return Task.CompletedTask;
    }

    public Task<WebAuthnChallenge?> TakeAsync(Guid tenantId, TokenHash idHash, WebAuthnPurpose purpose, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var found = _challenges.Find(c => c.IdHash == idHash && c.Purpose == purpose);
        _challenges.RemoveAll(c => c == found);
        return Task.FromResult(found);
    }

    public string CreationOptions(RelyingParty relyingParty, User user, byte[] challenge, IReadOnlyList<byte[]> existingCredentialIds) => "{}";

    public Task<RegisteredCredential?> VerifyRegistrationAsync(
        RelyingParty relyingParty, User user, byte[] challenge, IReadOnlyList<byte[]> existingCredentialIds, string credentialJson, CancellationToken cancellationToken)
    {
        RelyingParty = relyingParty;
        return Task.FromResult(Refuse ? null : new RegisteredCredential([1, 2, 3], [4], 0, Guid.Empty, false, false));
    }

    public string AssertionOptions(RelyingParty relyingParty, byte[] challenge) => "{}";

    public byte[]? ReadCredentialId(string credentialJson) => credentialJson == "{}" ? [1, 2, 3] : null;

    public Task<VerifiedAssertion?> VerifyAssertionAsync(
        RelyingParty relyingParty, byte[] challenge, Passkey passkey, string credentialJson, CancellationToken cancellationToken) =>
        Task.FromResult(Refuse ? null : new VerifiedAssertion(1, false));

    public void Enqueue(Guid tenantId, string recipient, EmailTemplate kind, EmailValues values) => Emails.Add((recipient, kind));
}
