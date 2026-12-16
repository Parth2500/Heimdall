using System.Buffers.Text;
using System.Net;
using Heimdall.Application.Common;
using Heimdall.Application.Consents;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Consents;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

public class ConsentManagementTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now);
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryConsentStore _consents = new();
    private readonly InMemoryClientStore _clients = new();
    private readonly InMemoryUserStore _users = new();
    private readonly InMemorySessionStore _sessions;
    private readonly RecordingAuditLog _audit = new();
    private readonly ConsentManagement _service;
    private readonly User _alice;
    private readonly User _bob;
    private readonly Client _app;

    public ConsentManagementTests()
    {
        _sessions = new InMemorySessionStore { Users = _users };
        var authenticator = new UserAuthenticator(
            _users, new FakePasswordHasher(), new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        _service = new ConsentManagement(_consents, _clients, new SessionService(authenticator, _sessions, _audit, _time), _audit, _time);
        _alice = User.Create(Guid.CreateVersion7(), _tenant.Id, "alice@example.com", "hash", Now.AddDays(-1));
        _bob = User.Create(Guid.CreateVersion7(), _tenant.Id, "bob@example.com", "hash", Now.AddDays(-1));
        _users.Add(_alice);
        _users.Add(_bob);
        _app = AddClient("huginn", "Huginn chat");
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"));

    private Client AddClient(string clientId, string name)
    {
        var client = Client.Create(
            Guid.CreateVersion7(), _tenant.Id, clientId, name, ClientType.Public, [GrantType.AuthorizationCode],
            ["openid", "profile"], ["https://chat.example.com/callback"], true, overrides: null, Now);
        client.Approve();
        _clients.Add(client);
        return client;
    }

    private (string Id, string Sid) SignedIn(User user, string sid, bool ended = false)
    {
        var id = Base64Url.EncodeToString(Guid.NewGuid().ToByteArray().Concat(Guid.NewGuid().ToByteArray()).ToArray());
        var session = Session.Start(TokenHash.Compute(id), sid, _tenant.Id, user.Id, TimeSpan.FromHours(12), Now);
        if (ended)
        {
            session.Revoke(Now);
        }

        _sessions.Add(session);
        return (id, sid);
    }

    private void Allow(User user, Client client, params string[] scopes) =>
        _consents.Consents.Add(Consent.Grant(Guid.CreateVersion7(), _tenant.Id, user.Id, client.Id, scopes, Now));

    [Fact]
    public async Task A_revocation_is_audited_with_the_client_and_the_counts()
    {
        _consents.NextRevocation = new ConsentRevocation(true, 2, 1);

        Assert.True(await _service.RevokeForUserAsync(Context, _alice.Id, _app.Id, "huginn", CancellationToken.None));

        var audit = Assert.Single(_audit.Events);
        Assert.Equal(AuditEventTypes.ConsentRevoked, audit.Type);
        Assert.Equal(_alice.Id, audit.ActorUserId);
        Assert.Equal(_app.Id, audit.ClientPk);
        Assert.Equal("huginn", audit.Data["client_id"]);
        Assert.Equal("2", audit.Data["families_revoked"]);
        Assert.Equal("1", audit.Data["codes_deleted"]);
    }

    [Fact]
    public async Task No_active_consent_means_no_change_and_no_audit_event()
    {
        Assert.False(await _service.RevokeForUserAsync(Context, _alice.Id, _app.Id, "huginn", CancellationToken.None));
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task The_list_shows_the_apps_of_each_signed_in_account_and_skips_ended_ones()
    {
        var (aliceId, _) = SignedIn(_alice, "AliceSid00000000000000");
        var (bobId, _) = SignedIn(_bob, "BobSid0000000000000000", ended: true);
        var other = AddClient("other", "Other app");
        Allow(_alice, _app, "profile", "openid");
        Allow(_alice, other, "openid");
        Allow(_bob, _app, "openid");
        var cookie = SessionList.Format([aliceId, bobId]);

        var accounts = await _service.ListAsync(Context, cookie, CancellationToken.None);

        var account = Assert.Single(accounts);
        Assert.Equal("alice@example.com", account.Email);
        Assert.Equal(["huginn", "other"], account.Apps.Select(a => a.ClientId).Order());
        Assert.Equal(["openid", "profile"], account.Apps.Single(a => a.ClientId == "huginn").Scopes);
    }

    [Fact]
    public async Task The_list_without_a_cookie_is_empty()
    {
        Assert.Empty(await _service.ListAsync(Context, null, CancellationToken.None));
    }

    [Fact]
    public async Task Removal_uses_the_user_of_the_sid_and_audits_it()
    {
        var (id, sid) = SignedIn(_alice, "AliceSid00000000000000");
        _consents.NextRevocation = new ConsentRevocation(true, 1, 0);

        Assert.True(await _service.RevokeAsync(Context, SessionList.Format([id]), sid, "huginn", CancellationToken.None));

        Assert.Equal(_alice.Id, Assert.Single(_audit.Events).SubjectUserId);
    }

    [Theory]
    [InlineData("OtherSid000000000000000", "huginn")]
    [InlineData("AliceSid00000000000000", "unknown-client")]
    [InlineData("AliceSid00000000000000", "")]
    [InlineData(null, "huginn")]
    public async Task Removal_with_a_sid_that_is_not_in_the_browser_or_an_unknown_client_is_refused(string? sid, string clientId)
    {
        var (id, _) = SignedIn(_alice, "AliceSid00000000000000");
        _consents.NextRevocation = new ConsentRevocation(true, 1, 0);

        Assert.False(await _service.RevokeAsync(Context, SessionList.Format([id]), sid, clientId, CancellationToken.None));
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task Removal_for_an_ended_session_is_refused()
    {
        var (id, sid) = SignedIn(_alice, "AliceSid00000000000000", ended: true);

        Assert.False(await _service.RevokeAsync(Context, SessionList.Format([id]), sid, "huginn", CancellationToken.None));
    }
}
