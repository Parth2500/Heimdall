using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using Heimdall.Application.Common;
using Heimdall.Application.Logout;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Tokens;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

/// <summary>The session list and "sign out everywhere" (D98 to D100).</summary>
public class SessionManagementTests
{
    private const string Here = "sid-of-this-browser-01";
    private const string Phone = "sid-of-the-phone-00002";
    private const string Old = "sid-of-an-old-one-0003";
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
    private static readonly TokenLifetimes Lifetimes = new(TimeSpan.FromMinutes(5), TimeSpan.FromDays(7), TimeSpan.FromDays(30));

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now.AddDays(-2));
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserStore _users = new();
    private readonly InMemorySessionStore _sessions;
    private readonly InMemoryTokenStore _tokens = new();
    private readonly InMemoryLogoutStore _logouts;
    private readonly RecordingAuditLog _audit = new();
    private readonly SessionManagement _service;
    private readonly User _alice;
    private readonly User _bob;
    private readonly Client _app;

    public SessionManagementTests()
    {
        _app = Client.Create(
            Guid.CreateVersion7(), _tenant.Id, "app", "App", ClientType.Public, [GrantType.AuthorizationCode],
            ["openid"], ["https://app.example.com/callback"], false, overrides: null, Now);
        _app.UpdateLogoutUris([], "https://app.example.com/backchannel");
        _sessions = new InMemorySessionStore { Users = _users };
        _logouts = new InMemoryLogoutStore { Sessions = _sessions, Tokens = _tokens, Clients = [_app] };
        var authenticator = new UserAuthenticator(
            _users, new FakePasswordHasher(), new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        var browser = new SessionService(authenticator, _sessions, _audit, _time);
        var logout = new LogoutService(new InMemoryClientStore(), browser, new FakeIdTokenHintValidator(), _logouts, _audit, _time);
        _service = new SessionManagement(browser, _sessions, logout, _time);
        _alice = User.Create(Guid.CreateVersion7(), _tenant.Id, "alice@example.com", "hash", Now.AddDays(-1));
        _bob = User.Create(Guid.CreateVersion7(), _tenant.Id, "bob@example.com", "hash", Now.AddDays(-1));
        _users.Add(_alice);
        _users.Add(_bob);
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"), "Firefox/146");

    private string SignedIn(User user, string sid, TimeSpan? ago = null, string? device = null, SignInMethod method = SignInMethod.Password)
    {
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        _sessions.Add(Session.Start(TokenHash.Compute(id), sid, _tenant.Id, user.Id, TimeSpan.FromHours(12), Now - (ago ?? TimeSpan.Zero), method, device));
        return id;
    }

    private TokenFamily AddFamily(User user, string? sid)
    {
        var family = TokenFamily.Start(Guid.CreateVersion7(), _tenant.Id, _app.Id, user.Id, Guid.CreateVersion7(), "openid", Lifetimes, Now, sid: sid);
        _tokens.Families.Add(family);
        return family;
    }

    private Session SessionOf(string sid) => _sessions.Sessions.Single(s => s.Sid == sid);

    [Fact]
    public async Task The_list_has_the_live_sessions_of_every_device_and_marks_this_one()
    {
        var cookie = SignedIn(_alice, Here, TimeSpan.FromMinutes(5), "Firefox on Linux");
        SignedIn(_alice, Phone, TimeSpan.FromMinutes(1), "Safari on iPhone", SignInMethod.Passkey);
        SignedIn(_bob, Old);

        var account = Assert.Single(await _service.ListAsync(Context, cookie, CancellationToken.None));

        Assert.Equal((Here, "alice@example.com", 0), (account.Sid, account.Email, account.AppsFromEarlierSignIns));
        Assert.Equal(
            [
                new UserSession(Phone, false, "Safari on iPhone", SignInMethod.Passkey, Now.AddMinutes(-1), Now.AddMinutes(-1)),
                new UserSession(Here, true, "Firefox on Linux", SignInMethod.Password, Now.AddMinutes(-5), Now.AddMinutes(-5)),
            ],
            account.Sessions);
    }

    [Fact]
    public async Task Each_signed_in_account_of_the_browser_gets_its_own_sessions()
    {
        var cookie = SessionList.Format([SignedIn(_alice, Here), SignedIn(_bob, Phone)]);

        var accounts = await _service.ListAsync(Context, cookie, CancellationToken.None);

        Assert.Equal([(Here, Here), (Phone, Phone)], accounts.Select(a => (a.Sid, Assert.Single(a.Sessions).Sid)));
        Assert.All(accounts, a => Assert.True(a.Sessions[0].Current));
    }

    [Fact]
    public async Task An_idle_session_is_not_in_the_list_but_its_apps_count()
    {
        var cookie = SignedIn(_alice, Here);
        SignedIn(_alice, Phone, TimeSpan.FromMinutes(30));
        _sessions.AppSignIns.AddRange([new(_alice.Id, Here), new(_alice.Id, Phone), new(_alice.Id, Old), new(_alice.Id, null)]);

        var account = Assert.Single(await _service.ListAsync(Context, cookie, CancellationToken.None));

        Assert.Equal(Here, Assert.Single(account.Sessions).Sid);
        // The idle session, the purged one, and the family with no sid. The apps of a listed session do not count.
        Assert.Equal(3, account.AppsFromEarlierSignIns);
    }

    [Fact]
    public async Task Without_a_live_account_the_list_is_empty()
    {
        Assert.Empty(await _service.ListAsync(Context, null, CancellationToken.None));
        Assert.Empty(await _service.ListAsync(Context, SignedIn(_alice, Here, TimeSpan.FromMinutes(30)), CancellationToken.None));
    }

    [Fact]
    public async Task Ending_one_session_ends_only_it_and_its_tokens_and_names_who_asked()
    {
        var cookie = SignedIn(_alice, Here);
        SignedIn(_alice, Phone);
        var here = AddFamily(_alice, Here);
        var phone = AddFamily(_alice, Phone);

        Assert.True(await _service.EndAsync(Context, cookie, Here, Phone, CancellationToken.None));

        Assert.Equal(Now, SessionOf(Phone).RevokedAt);
        Assert.Equal(Now, phone.RevokedAt);
        Assert.Null(SessionOf(Here).RevokedAt);
        Assert.Null(here.RevokedAt);
        Assert.Equal(Phone, Assert.Single(_logouts.Queued).Sid);
        var ended = _audit.Events.Single(e => e.Type == AuditEventTypes.SessionRevoked);
        Assert.Equal((Phone, "user_selected", Here), (ended.Data["sid"], ended.Data["reason"], ended.Data["asked_by_sid"]));
        Assert.Equal(_alice.Id, ended.SubjectUserId);
        Assert.Equal(phone.Id, _audit.Events.Single(e => e.Type == AuditEventTypes.FamilyRevoked).FamilyId);
    }

    [Theory]
    [InlineData(Here, Old)] // The session of another user.
    [InlineData(Here, "sid-that-nobody-has-04")]
    [InlineData(Here, null)]
    [InlineData(Phone, Here)] // A session of the user, but not one of this browser.
    [InlineData(null, Phone)]
    public async Task A_session_outside_the_proved_account_is_refused(string? sid, string? endSid)
    {
        var cookie = SignedIn(_alice, Here);
        SignedIn(_alice, Phone);
        SignedIn(_bob, Old);

        Assert.False(await _service.EndAsync(Context, cookie, sid, endSid, CancellationToken.None));

        Assert.Equal(0, _logouts.Calls);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task An_idle_session_cannot_be_ended_by_its_sid()
    {
        var cookie = SignedIn(_alice, Here);
        SignedIn(_alice, Phone, TimeSpan.FromMinutes(30));

        Assert.False(await _service.EndAsync(Context, cookie, Here, Phone, CancellationToken.None));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Ending_all_reaches_every_sign_in_of_the_user_and_can_keep_this_one(bool keepCurrent)
    {
        var cookie = SignedIn(_alice, Here);
        SignedIn(_alice, Phone);
        SignedIn(_bob, "sid-of-bob-000000000-4");
        var here = AddFamily(_alice, Here);
        var phone = AddFamily(_alice, Phone);
        // The session of this sign-in is purged. Its refresh token would still work.
        var old = AddFamily(_alice, Old);
        var none = AddFamily(_alice, null);
        var bob = AddFamily(_bob, "sid-of-bob-000000000-4");

        Assert.True(await _service.EndAllAsync(Context, cookie, Here, keepCurrent, CancellationToken.None));

        Assert.Equal(Now, SessionOf(Phone).RevokedAt);
        Assert.All([phone, old, none], f => Assert.Equal((Now, FamilyRevocationReason.UserLogout), (f.RevokedAt, f.RevocationReason)));
        Assert.Equal(keepCurrent, SessionOf(Here).RevokedAt is null);
        Assert.Equal(keepCurrent, here.RevokedAt is null);
        Assert.Null(SessionOf("sid-of-bob-000000000-4").RevokedAt);
        Assert.Null(bob.RevokedAt);

        string[] ended = keepCurrent ? [Phone] : [Here, Phone];
        var events = _audit.Events.Where(e => e.Type == AuditEventTypes.SessionRevoked).ToList();
        Assert.Equal(ended.Order(), events.Select(e => e.Data["sid"]).Order());
        Assert.All(events, e => Assert.Equal(
            ("user_everywhere", Here, "1", "1", _alice.Id),
            (e.Data["reason"], e.Data["asked_by_sid"], e.Data["families_revoked"], e.Data["backchannel_queued"], e.SubjectUserId!.Value)));
        Assert.Equal(
            Convert.ToHexStringLower(SessionOf(Phone).IdHash.AsSpan()),
            events.Single(e => e.Data["sid"] == Phone).Data["session_hash"]);
        var families = _audit.Events.Where(e => e.Type == AuditEventTypes.FamilyRevoked).ToList();
        Assert.Equal(keepCurrent ? 3 : 4, families.Count);
        Assert.False(families.Single(e => e.FamilyId == none.Id).Data.ContainsKey("sid"));
        Assert.Equal(Old, families.Single(e => e.FamilyId == old.Id).Data["sid"]);
    }

    [Theory]
    [InlineData(Phone)]
    [InlineData(null)]
    public async Task Ending_all_needs_an_account_of_this_browser(string? sid)
    {
        var cookie = SignedIn(_alice, Here);
        SignedIn(_alice, Phone);

        Assert.False(await _service.EndAllAsync(Context, cookie, sid, keepCurrent: false, CancellationToken.None));
        Assert.Equal(0, _logouts.Calls);
    }
}
