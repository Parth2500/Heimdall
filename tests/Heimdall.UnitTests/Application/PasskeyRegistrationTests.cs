using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Passkeys;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

public class PasskeyRegistrationTests
{
    private const string Sid = "AAAAAAAAAAAAAAAAAAAAAA";

    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now);
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserStore _users = new();
    private readonly RecordingAuditLog _audit = new();
    private readonly Fakes _fakes = new();
    private readonly PasskeyRegistration _service;
    private readonly User _alice;
    private readonly string _cookie;

    public PasskeyRegistrationTests()
    {
        var sessions = new InMemorySessionStore { Users = _users };
        var authenticator = new UserAuthenticator(
            _users, new FakePasswordHasher(), new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        _service = new PasskeyRegistration(
            new SessionService(authenticator, sessions, _audit, _time), _fakes, _fakes, _fakes, _fakes, _audit, _time);
        _alice = User.Create(Guid.CreateVersion7(), _tenant.Id, "alice@example.com", "hash", Now.AddDays(-1));
        _users.Add(_alice);
        _cookie = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        sessions.Add(Session.Start(TokenHash.Compute(_cookie), Sid, _tenant.Id, _alice.Id, TimeSpan.FromHours(12), Now));
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"));

    private async Task<string> StartAsync() =>
        (await _service.StartAsync(Context, _cookie, Sid, CancellationToken.None)).ChallengeId!;

    private Task<PasskeyFailure> FinishAsync(string? challengeId, string? name = " Laptop ", string? credential = "{}") =>
        _service.FinishAsync(Context, _cookie, Sid, challengeId, name, credential, CancellationToken.None);

    [Fact]
    public async Task A_passkey_gets_one_email_and_one_audit_event()
    {
        Assert.Equal(PasskeyFailure.None, await FinishAsync(await StartAsync()));

        var passkey = Assert.Single(_fakes.Passkeys);
        Assert.Equal("Laptop", passkey.Name);
        Assert.Equal(_alice.Id, passkey.UserId);
        Assert.Equal([(_alice.Email, EmailTemplate.PasskeyAdded)], _fakes.Emails);
        Assert.Single(_audit.Events, e => e.Type == AuditEventTypes.PasskeyRegistered);
        Assert.Equal(new RelyingParty("acme.example.com", "https://acme.example.com", "Acme"), _fakes.RelyingParty);
    }

    [Theory]
    [InlineData(null, "{}")]
    [InlineData("  ", "{}")]
    [InlineData("12345678901234567890123456789012345678901234567890123456789012345", "{}")]
    [InlineData("Laptop", null)]
    public async Task A_bad_name_or_a_missing_answer_adds_nothing(string? name, string? credential)
    {
        Assert.Equal(PasskeyFailure.Invalid, await FinishAsync(await StartAsync(), name, credential));
        Assert.Empty(_fakes.Passkeys);
    }

    [Fact]
    public async Task A_missing_challenge_or_a_refused_answer_adds_nothing()
    {
        Assert.Equal(PasskeyFailure.Invalid, await FinishAsync(null));
        _fakes.Refuse = true;
        Assert.Equal(PasskeyFailure.Invalid, await FinishAsync(await StartAsync()));
        Assert.Empty(_fakes.Emails);
    }

    [Fact]
    public async Task A_duplicate_credential_writes_no_audit_event()
    {
        _fakes.Duplicate = true;

        Assert.Equal(PasskeyFailure.Invalid, await FinishAsync(await StartAsync()));
        Assert.DoesNotContain(_audit.Events, e => e.Type == AuditEventTypes.PasskeyRegistered);
    }

    [Fact]
    public async Task A_session_that_ends_during_the_check_adds_no_audit_event()
    {
        _fakes.SessionEnded = true;

        Assert.Equal(PasskeyFailure.NoAccount, await FinishAsync(await StartAsync()));
        Assert.DoesNotContain(_audit.Events, e => e.Type == AuditEventTypes.PasskeyRegistered);
    }

    [Fact]
    public async Task An_unknown_sid_or_an_old_sign_in_is_refused()
    {
        var unknown = await _service.StartAsync(Context, _cookie, "BBBBBBBBBBBBBBBBBBBBBB", CancellationToken.None);
        _time.Advance(PasskeyRegistration.RecentSignIn + TimeSpan.FromSeconds(1));
        var old = await _service.StartAsync(Context, _cookie, Sid, CancellationToken.None);

        Assert.Equal(PasskeyFailure.NoAccount, unknown.Failure);
        Assert.Equal(PasskeyFailure.ReauthenticationRequired, old.Failure);
    }

    private sealed class Fakes : IPasskeyStore, IWebAuthnChallengeStore, IWebAuthn, IEmailOutbox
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

        public Task<Passkey?> FindByCredentialIdAsync(Guid tenantId, byte[] credentialId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<bool> TryRecordUseAsync(Guid tenantId, Guid id, uint signCount, bool backedUp, DateTimeOffset now, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<bool> RemoveAsync(Guid tenantId, Guid userId, Guid id, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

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

        public void Enqueue(Guid tenantId, string recipient, EmailTemplate kind, EmailValues values) => Emails.Add((recipient, kind));
    }
}
