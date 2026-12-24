using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using Heimdall.Application.Common;
using Heimdall.Application.Credentials;
using Heimdall.Application.Email;
using Heimdall.Application.Logout;
using Heimdall.Application.Registration;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

/// <summary>The change of a password and of an email address (D105 to D108). The integration tests check the transactions.</summary>
public class CredentialManagementTests
{
    private const string Sid = "sid-of-this-browser-01";
    private const string Email = "alice@example.com";
    private const string NewEmail = "alice@new.example";
    private const string Password = "correct horse battery staple";
    private const string NewPassword = "a brand new staple of horses";
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now.AddDays(-2));
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserStore _users = new();
    private readonly InMemoryEmailChallengeStore _mail = new();
    private readonly InMemorySessionStore _sessions;
    private readonly FakePasswordResetStore _passwords;
    private readonly FakePasswordHasher _hasher = new();
    private readonly FakeBreachedPasswordCheck _breached = new();
    private readonly RegistrationOptions _options = new() { CodeKey = new byte[RegistrationOptions.MinimumKeyLength] };
    private readonly RecordingAuditLog _audit = new();
    private readonly User _alice;
    private readonly string _cookie;
    private CredentialManagement _service;

    public CredentialManagementTests()
    {
        _sessions = new InMemorySessionStore { Users = _users };
        _passwords = new FakePasswordResetStore(_users) { Outbox = _mail };
        _alice = User.Create(Guid.CreateVersion7(), _tenant.Id, Email, FakePasswordHasher.HashOf(Password), Now.AddDays(-1));
        _users.Add(_alice);
        _cookie = SignedIn(_alice, Sid);
        _service = Service(canSend: true);
        _time.Advance(TimeSpan.FromMinutes(1));
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"));

    private CredentialManagement Service(bool canSend)
    {
        var authenticator = new UserAuthenticator(_users, _hasher, new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        return new CredentialManagement(
            new SessionService(authenticator, _sessions, _audit, _time), authenticator, _users, _passwords,
            new InMemoryEmailChangeStore(_users, _mail), _mail, _mail, new EmailAvailability(canSend), _hasher, _breached, _options, _audit, _time);
    }

    private string SignedIn(User user, string sid)
    {
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        _sessions.Add(Session.Start(TokenHash.Compute(id), sid, _tenant.Id, user.Id, TimeSpan.FromHours(12), _time.GetUtcNow()));
        return id;
    }

    private Task<PasswordChangeResult> Change(string? current = Password, string? next = NewPassword, string? sid = Sid, string? cookie = null) =>
        _service.ChangePasswordAsync(Context, cookie ?? _cookie, sid, current, next, CancellationToken.None);

    private Task<EmailChangeStart> Start(string? email = NewEmail, string? password = Password, string? sid = Sid) =>
        _service.StartEmailChangeAsync(Context, _cookie, sid, password, email, CancellationToken.None);

    private Task<CredentialFailure> Confirm(string? secret, string? code, string? cookie = null, string sid = Sid) =>
        _service.ConfirmEmailChangeAsync(Context, cookie ?? _cookie, sid, secret, code, CancellationToken.None);

    private string MailedCode => _mail.Mails[^1].Values.Code!;

    private void AssertPasswordUnchanged()
    {
        Assert.Equal(FakePasswordHasher.HashOf(Password), _alice.PasswordHash);
        Assert.Empty(_mail.Mails);
        Assert.DoesNotContain(_audit.Events, e => e.Type == AuditEventTypes.PasswordChanged);
    }

    // The password.

    [Fact]
    public async Task A_password_change_gives_this_browser_a_new_session_and_tells_the_owner()
    {
        _passwords.Result = new PasswordReset(true, [new RevokedFamily(Guid.CreateVersion7(), Guid.CreateVersion7(), _alice.Id)], 0);

        var result = await Change();

        Assert.Equal(CredentialFailure.None, result.Failure);
        Assert.Equal(FakePasswordHasher.HashOf(NewPassword) + ":v2", _alice.PasswordHash);
        Assert.NotNull(result.Cookie);
        Assert.NotEqual(_cookie, result.Cookie);
        var session = _sessions.Sessions[^1];
        Assert.Equal(TokenHash.Compute(result.Cookie), session.IdHash);
        Assert.NotEqual(Sid, session.Sid);
        Assert.True(session.IsValid(_tenant.Id, _alice, TimeSpan.FromMinutes(30), _time.GetUtcNow()));
        Assert.False(_sessions.Sessions[0].IsValid(_tenant.Id, _alice, TimeSpan.FromMinutes(30), _time.GetUtcNow()));

        var mail = Assert.Single(_mail.Mails);
        Assert.Equal((Email, EmailTemplate.PasswordChangedByUser), (mail.To, mail.Template));
        var audit = Assert.Single(_audit.Events, e => e.Type == AuditEventTypes.PasswordChanged);
        Assert.Equal((_alice.Id, _alice.Id, "1"), (audit.ActorUserId, audit.SubjectUserId, audit.Data["families_revoked"]));
    }

    [Fact]
    public async Task The_other_accounts_of_the_browser_stay_signed_in()
    {
        var bob = User.Create(Guid.CreateVersion7(), _tenant.Id, "bob@example.com", "hash", Now.AddDays(-1));
        _users.Add(bob);
        var bobId = SignedIn(bob, "sid-of-bob-00000000002");

        var result = await Change(cookie: SessionList.Format([_cookie, bobId]));

        var ids = SessionList.Parse(result.Cookie);
        Assert.Equal(2, ids.Count);
        Assert.Contains(bobId, ids);
        Assert.DoesNotContain(_cookie, ids);
    }

    [Theory]
    [InlineData("wrong password 123")]
    [InlineData("")]
    [InlineData(null)]
    public async Task A_session_alone_cannot_change_the_password(string? current)
    {
        Assert.Equal(CredentialFailure.WrongPassword, (await Change(current)).Failure);
        AssertPasswordUnchanged();
        Assert.Empty(_breached.Checked);
    }

    [Fact]
    public async Task Guesses_of_the_current_password_meet_the_sign_in_throttle()
    {
        for (var i = 0; i < 20; i++)
        {
            await Change("wrong password " + i);
        }

        Assert.Equal(CredentialFailure.WrongPassword, (await Change()).Failure);
        AssertPasswordUnchanged();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("too short")]
    public async Task A_weak_new_password_is_refused_before_any_hash(string? next)
    {
        Assert.Equal(CredentialFailure.WeakPassword, (await Change(next: next)).Failure);
        Assert.Equal(CredentialFailure.WeakPassword, (await Change(next: new string('a', 100_000))).Failure);
        Assert.Empty(_hasher.Verified);
        AssertPasswordUnchanged();
    }

    [Fact]
    public async Task The_same_password_is_no_change()
    {
        Assert.Equal(CredentialFailure.SamePassword, (await Change(next: Password)).Failure);
        AssertPasswordUnchanged();
    }

    [Theory]
    [InlineData(BreachCheckResult.Breached, CredentialFailure.BreachedPassword)]
    [InlineData(BreachCheckResult.Unavailable, CredentialFailure.CheckUnavailable)]
    public async Task A_new_password_must_pass_the_breach_check(BreachCheckResult answer, CredentialFailure failure)
    {
        _breached.Result = answer;

        Assert.Equal(failure, (await Change()).Failure);
        Assert.Equal([NewPassword], _breached.Checked);
        AssertPasswordUnchanged();
    }

    [Fact]
    public async Task A_reset_that_comes_first_wins()
    {
        _passwords.LoseChange = true;

        var result = await Change();

        Assert.Equal((CredentialFailure.WrongPassword, null), (result.Failure, result.Cookie));
        AssertPasswordUnchanged();
        Assert.Single(_sessions.Sessions);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("sid-of-another-user-02")]
    public async Task The_account_must_be_signed_in_on_this_browser(string? sid)
    {
        Assert.Equal(CredentialFailure.Invalid, (await Change(sid: sid)).Failure);
        Assert.Equal(CredentialFailure.Invalid, (await Start(sid: sid)).Failure);
        Assert.Empty(_hasher.Verified);
        AssertPasswordUnchanged();
    }

    [Fact]
    public async Task An_expired_session_changes_nothing()
    {
        _time.Advance(TimeSpan.FromHours(13));

        Assert.Equal(CredentialFailure.Invalid, (await Change()).Failure);
        Assert.Equal(CredentialFailure.Invalid, (await Start()).Failure);
        AssertPasswordUnchanged();
    }

    [Fact]
    public async Task Without_an_email_service_the_password_change_works_and_queues_nothing()
    {
        _service = Service(canSend: false);

        Assert.Equal(CredentialFailure.None, (await Change()).Failure);
        await _mail.SaveChangesAsync(CancellationToken.None);
        Assert.Empty(_mail.Mails);
    }

    // The email address.

    [Fact]
    public async Task An_email_change_sends_a_code_to_the_new_address_and_then_a_notice_to_the_old_one()
    {
        var start = await Start(" Alice@New.example ");

        Assert.Equal(CredentialFailure.None, start.Failure);
        var challenge = Assert.Single(_mail.Challenges);
        Assert.Equal((EmailChallengePurpose.EmailChange, NewEmail), (challenge.Purpose, challenge.EmailNormalized));
        Assert.Equal(TokenHash.Compute(start.Secret!), challenge.CookieHash);
        Assert.Equal(TokenHash.Compute(_cookie), challenge.SessionHash);
        Assert.Equal(("Alice@New.example", EmailTemplate.EmailChangeCode), (_mail.Mails[0].To, _mail.Mails[0].Template));
        Assert.Equal(Email, _alice.Email);

        Assert.Equal(CredentialFailure.None, await Confirm(start.Secret, MailedCode));

        Assert.Equal((NewEmail, NewEmail), (_alice.Email, _alice.EmailNormalized));
        Assert.Equal(_time.GetUtcNow(), _alice.EmailVerifiedAt);
        Assert.Equal((Email, EmailTemplate.EmailChanged, null), (_mail.Mails[1].To, _mail.Mails[1].Template, _mail.Mails[1].Values.Code));
        Assert.Empty(_mail.Challenges);

        // D107: the session stays.
        Assert.True(Assert.Single(_sessions.Sessions).IsValid(_tenant.Id, _alice, TimeSpan.FromMinutes(30), _time.GetUtcNow()));

        var events = _audit.Events.Where(e => e.Type.StartsWith("email.", StringComparison.Ordinal)).ToList();
        Assert.Equal([AuditEventTypes.EmailChangeStarted, AuditEventTypes.EmailChanged], events.Select(e => e.Type));
        Assert.All(events, e => Assert.Equal((_alice.Id, 0), (e.SubjectUserId!.Value, e.Data.Count)));
    }

    [Fact]
    public async Task An_address_with_an_account_gets_the_same_answer_and_an_email_with_no_code()
    {
        _users.Add(User.Create(Guid.CreateVersion7(), _tenant.Id, NewEmail, "hash", Now));

        var start = await Start();

        Assert.Equal((CredentialFailure.None, 43), (start.Failure, start.Secret!.Length));
        Assert.Single(_mail.Challenges);
        var mail = Assert.Single(_mail.Mails);
        Assert.Equal((NewEmail, EmailTemplate.EmailChangeAddressInUse, null), (mail.To, mail.Template, mail.Values.Code));
    }

    [Fact]
    public async Task An_address_that_got_an_account_after_the_start_is_not_taken_over()
    {
        var start = await Start();
        var code = MailedCode;
        _users.Add(User.Create(Guid.CreateVersion7(), _tenant.Id, NewEmail, "hash", Now));

        Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, code));
        Assert.Equal(Email, _alice.Email);
        Assert.DoesNotContain(_audit.Events, e => e.Type == AuditEventTypes.EmailChanged);
    }

    [Theory]
    [InlineData("wrong password 123", CredentialFailure.WrongPassword)]
    [InlineData(null, CredentialFailure.WrongPassword)]
    public async Task An_email_change_needs_the_password(string? password, CredentialFailure failure)
    {
        Assert.Equal(failure, (await Start(password: password)).Failure);
        Assert.Empty(_mail.Challenges);
        Assert.Empty(_mail.Mails);
    }

    [Theory]
    [InlineData(null, CredentialFailure.Invalid)]
    [InlineData("not an address", CredentialFailure.Invalid)]
    [InlineData("Bob<a@evil.example>", CredentialFailure.Invalid)]
    [InlineData(" ALICE@example.com ", CredentialFailure.SameEmail)]
    public async Task A_bad_or_unchanged_address_is_refused_before_any_hash(string? email, CredentialFailure failure)
    {
        Assert.Equal(failure, (await Start(email)).Failure);
        Assert.Empty(_hasher.Verified);
        Assert.Empty(_mail.Mails);
    }

    [Fact]
    public async Task Over_the_mail_limit_the_answer_is_the_same_and_nothing_is_sent()
    {
        _mail.Counts = new MailCounts(0, 3, 3);

        var start = await Start();

        Assert.Equal((CredentialFailure.None, 43), (start.Failure, start.Secret!.Length));
        Assert.Empty(_mail.Challenges);
        Assert.Empty(_mail.Mails);
    }

    [Fact]
    public async Task Five_wrong_codes_end_the_challenge()
    {
        var start = await Start();
        var code = MailedCode;
        var wrong = code == "000000" ? "000001" : "000000";
        for (var i = 0; i < EmailChallenge.MaxAttempts; i++)
        {
            Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, wrong));
        }

        Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, code));
        Assert.Equal(Email, _alice.Email);
        Assert.Equal(EmailChallenge.MaxAttempts, _audit.Events.Count(e => e.Type == AuditEventTypes.EmailChangeCodeFailed));
    }

    [Fact]
    public async Task The_code_needs_the_challenge_cookie_and_the_session_that_asked()
    {
        var start = await Start();
        var code = MailedCode;
        const string otherSid = "sid-of-the-phone-00002";
        var other = SignedIn(_alice, otherSid);

        Assert.Equal(CredentialFailure.Invalid, await Confirm(null, code));
        Assert.Equal(CredentialFailure.Invalid, await Confirm("another secret", code));
        Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, code, other, otherSid));
        Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, "12345"));
        Assert.Equal(0, Assert.Single(_mail.Challenges).Attempts);
        Assert.Equal(CredentialFailure.None, await Confirm(start.Secret, code));
    }

    [Fact]
    public async Task A_password_change_stops_an_email_change_that_waits_for_its_code()
    {
        var start = await Start();
        var code = MailedCode;
        var changed = await Change();
        var newSid = _sessions.Sessions[^1].Sid;

        Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, code));
        Assert.Equal(CredentialFailure.Invalid, await Confirm(start.Secret, code, changed.Cookie, newSid));
        Assert.Equal(Email, _alice.Email);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task Without_an_email_service_or_a_code_key_no_email_change_starts(bool canSend, bool hasKey)
    {
        _service = Service(canSend);
        if (!hasKey)
        {
            _options.CodeKey = null;
        }

        Assert.False(_service.CanChangeEmail);
        Assert.Equal(CredentialFailure.EmailUnavailable, (await Start()).Failure);
        Assert.Equal(CredentialFailure.EmailUnavailable, await Confirm("secret", "123456"));
        Assert.Empty(_hasher.Verified);
    }
}
