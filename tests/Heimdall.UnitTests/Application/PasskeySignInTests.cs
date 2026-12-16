using System.Net;
using Heimdall.Application.Common;
using Heimdall.Application.Passkeys;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

public class PasskeySignInTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now);
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserStore _users = new();
    private readonly InMemorySessionStore _sessions;
    private readonly RecordingAuditLog _audit = new();
    private readonly PasskeyFakes _fakes = new();
    private readonly PasskeySignIn _service;
    private readonly User _alice;

    public PasskeySignInTests()
    {
        _sessions = new InMemorySessionStore { Users = _users };
        var authenticator = new UserAuthenticator(
            _users, new FakePasswordHasher(), new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        _service = new PasskeySignIn(
            new SessionService(authenticator, _sessions, _audit, _time), _users, _fakes, _fakes, _fakes, _audit, _time);
        _alice = User.Create(Guid.CreateVersion7(), _tenant.Id, "alice@example.com", "hash", Now.AddDays(-1));
        _users.Add(_alice);
        _fakes.Add(Passkey.Register(Guid.CreateVersion7(), _tenant.Id, _alice.Id, [1, 2, 3], [4], 0, Guid.Empty, "Laptop", false, false, Now));
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"));

    private async Task<SignInResult> SignInAsync(string? credential = "{}", string? sid = null, string? challengeId = null)
    {
        var started = await _service.StartAsync(Context, CancellationToken.None);
        return await _service.FinishAsync(Context, null, challengeId ?? started.ChallengeId, credential, sid, CancellationToken.None);
    }

    private string Reason() => _audit.Events.Single(e => e.Type == AuditEventTypes.LoginFailed).Data["reason"];

    [Fact]
    public async Task A_verified_passkey_starts_a_passkey_session()
    {
        var result = await SignInAsync();

        Assert.True(result.Succeeded);
        Assert.Equal(SignInMethod.Passkey, Assert.Single(_sessions.Sessions).Method);
        Assert.Single(_audit.Events, e => e.Type == AuditEventTypes.LoginSucceeded);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("not json", null)]
    [InlineData("{}", "unknown")]
    public async Task A_missing_answer_or_challenge_signs_nobody_in(string? credential, string? challengeId)
    {
        Assert.False((await SignInAsync(credential, challengeId: challengeId)).Succeeded);
        Assert.Empty(_sessions.Sessions);
    }

    [Fact]
    public async Task An_unknown_passkey_is_refused()
    {
        _fakes.Passkeys.Clear();

        Assert.False((await SignInAsync()).Succeeded);
        Assert.Contains("unknown passkey", Reason(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signature_that_does_not_verify_is_refused()
    {
        _fakes.Refuse = true;

        Assert.False((await SignInAsync()).Succeeded);
        Assert.Contains("not verified", Reason(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_disabled_user_is_refused()
    {
        _alice.Disable();

        Assert.False((await SignInAsync()).Succeeded);
        Assert.Contains("user disabled", Reason(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_suspended_tenant_is_refused()
    {
        _tenant.Suspend();

        Assert.False((await SignInAsync()).Succeeded);
        Assert.Contains("tenant suspended", Reason(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_passkey_of_an_account_that_the_page_does_not_name_is_refused()
    {
        Assert.False((await SignInAsync(sid: "AAAAAAAAAAAAAAAAAAAAAA")).Succeeded);
        Assert.Contains("another account", Reason(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_counter_that_did_not_rise_is_refused_and_audited()
    {
        _fakes.CounterFell = true;

        Assert.False((await SignInAsync()).Succeeded);
        Assert.Contains("counter", Reason(), StringComparison.Ordinal);
    }
}
