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

public class PasskeyManagementTests
{
    private const string Sid = "AAAAAAAAAAAAAAAAAAAAAA";

    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now);
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserStore _users = new();
    private readonly RecordingAuditLog _audit = new();
    private readonly PasskeyFakes _fakes = new();
    private readonly PasskeyManagement _service;
    private readonly Passkey _passkey;
    private readonly string _cookie;

    public PasskeyManagementTests()
    {
        var sessions = new InMemorySessionStore { Users = _users };
        var authenticator = new UserAuthenticator(
            _users, new FakePasswordHasher(), new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        _service = new PasskeyManagement(new SessionService(authenticator, sessions, _audit, _time), _fakes, _fakes, _audit, _time);
        var alice = User.Create(Guid.CreateVersion7(), _tenant.Id, "alice@example.com", "hash", Now.AddDays(-1));
        _users.Add(alice);
        _cookie = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        sessions.Add(Session.Start(TokenHash.Compute(_cookie), Sid, _tenant.Id, alice.Id, TimeSpan.FromHours(12), Now));
        _passkey = Passkey.Register(Guid.CreateVersion7(), _tenant.Id, alice.Id, [1, 2, 3], [4], 0, Guid.Empty, "Laptop", false, false, Now);
        _fakes.Add(_passkey);
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"));

    private Task<PasskeyFailure> RemoveAsync(Guid id, string sid = Sid) =>
        _service.RemoveAsync(Context, _cookie, sid, id, CancellationToken.None);

    [Fact]
    public async Task The_list_has_the_passkeys_of_each_signed_in_account()
    {
        var account = Assert.Single(await _service.ListAsync(Context, _cookie, CancellationToken.None));

        Assert.Equal((Sid, "alice@example.com"), (account.Sid, account.Email));
        Assert.Equal(_passkey, Assert.Single(account.Passkeys));
        Assert.Empty(await _service.ListAsync(Context, null, CancellationToken.None));
    }

    [Fact]
    public async Task A_removal_gets_one_email_and_one_audit_event()
    {
        Assert.Equal(PasskeyFailure.None, await RemoveAsync(_passkey.Id));

        Assert.Empty(_fakes.Passkeys);
        Assert.Equal([("alice@example.com", EmailTemplate.PasskeyRemoved)], _fakes.Emails);
        Assert.Single(_audit.Events, e => e.Type == AuditEventTypes.PasskeyRemoved);
    }

    [Fact]
    public async Task An_unknown_passkey_or_account_removes_nothing()
    {
        Assert.Equal(PasskeyFailure.Invalid, await RemoveAsync(Guid.CreateVersion7()));
        Assert.Equal(PasskeyFailure.NoAccount, await RemoveAsync(_passkey.Id, "BBBBBBBBBBBBBBBBBBBBBB"));
        Assert.Empty(_fakes.Emails);
    }

    [Fact]
    public async Task A_passkey_that_another_request_removed_writes_no_audit_event()
    {
        _fakes.AlreadyRemoved = true;

        Assert.Equal(PasskeyFailure.Invalid, await RemoveAsync(_passkey.Id));
        Assert.DoesNotContain(_audit.Events, e => e.Type == AuditEventTypes.PasskeyRemoved);
    }

    [Fact]
    public async Task An_old_sign_in_removes_nothing()
    {
        _time.Advance(PasskeyRegistration.RecentSignIn + TimeSpan.FromSeconds(1));

        Assert.Equal(PasskeyFailure.ReauthenticationRequired, await RemoveAsync(_passkey.Id));
        Assert.Single(_fakes.Passkeys);
    }
}
