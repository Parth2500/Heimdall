using System.Net;
using System.Security.Cryptography;
using System.Text;
using Heimdall.Application.Common;
using Heimdall.Application.Email;
using Heimdall.Application.Logout;
using Heimdall.Application.Registration;
using Heimdall.Application.Sessions;
using Heimdall.Application.Users;
using Heimdall.Domain.Audit;
using Heimdall.Domain.Common;
using Heimdall.Domain.Sessions;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Tokens;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Application;

/// <summary>Sign-up and password reset (D57 to D67). The integration tests check the SQL statements and the endpoints.</summary>
public class RegistrationServiceTests
{
    private const string Email = "alice@example.com";
    private const string Password = "correct horse battery staple";
    private static readonly DateTimeOffset Now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly Tenant _tenant = Tenant.Create(Guid.CreateVersion7(), "acme.example.com", "Acme", TenantSettings.Default, Now);
    private readonly FakeTimeProvider _time = new(Now);
    private readonly InMemoryUserStore _users = new();
    private readonly InMemoryEmailChallengeStore _store = new();
    private readonly InMemoryAuthorizationStore _requests = new();
    private readonly InMemorySessionStore _sessions;
    private readonly FakePasswordResetStore _resets;
    private readonly FakeBreachedPasswordCheck _breached = new();
    private readonly RegistrationOptions _options = new() { CodeKey = new byte[RegistrationOptions.MinimumKeyLength] };
    private readonly RecordingAuditLog _audit = new();
    private readonly RegistrationService _service;
    private readonly AuthorizationRequest _request;

    public RegistrationServiceTests()
    {
        _sessions = new InMemorySessionStore { Users = _users };
        _resets = new FakePasswordResetStore(_users);
        _service = Service(_users);
        _request = AuthorizationRequest.Create(
            Guid.CreateVersion7(), _tenant.Id, Guid.CreateVersion7(), "https://app.example.com/callback", "openid", "state", null,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", false, null, Now);
        _requests.Requests.Add(_request);
    }

    private RequestContext Context => new(_tenant, "https://acme.example.com", "corr-1", IPAddress.Parse("203.0.113.7"));

    private RegistrationService Service(IUserStore users)
    {
        var hasher = new FakePasswordHasher();
        var authenticator = new UserAuthenticator(users, hasher, new InMemoryLoginThrottleStore(), new LoginThrottleOptions(), _audit, _time);
        return new RegistrationService(
            users, _store, _resets, _store, _requests, new SessionService(authenticator, _sessions, _audit, _time), hasher, _breached, _options, _audit, _time);
    }

    private Task<StartResult> SignUp(string? name = "Alice", string? email = Email, string? requestId = null) =>
        _service.StartSignUpAsync(Context, name, email, requestId ?? _request.Id.ToString(), CancellationToken.None);

    private Task<StartResult> Reset(string? email = Email, string? requestId = null) =>
        _service.StartResetAsync(Context, email, requestId ?? _request.Id.ToString(), CancellationToken.None);

    private Task<StartResult> Start(EmailChallengePurpose purpose) => purpose == EmailChallengePurpose.SignUp ? SignUp() : Reset();

    private Task<bool> Verify(string? secret, string? code) => _service.VerifyCodeAsync(Context, secret, code, CancellationToken.None);

    private Task<CompleteResult> Complete(string? secret, string? password = Password, string? cookie = null) =>
        _service.CompleteAsync(Context, secret, password, cookie, CancellationToken.None);

    private string MailedCode => _store.Mails[^1].Values.Code!;

    private static string OtherThan(string code) => code == "000000" ? "000001" : "000000";

    private User AddUser(string email = Email)
    {
        var user = User.Create(Guid.CreateVersion7(), _tenant.Id, email, FakePasswordHasher.HashOf("old password 123"), Now);
        _users.Users.Add(user);
        return user;
    }

    /// <summary>The secret of a challenge whose code the user entered.</summary>
    private async Task<string> VerifiedAsync(EmailChallengePurpose purpose = EmailChallengePurpose.SignUp)
    {
        var secret = (await Start(purpose)).Secret!;
        Assert.True(await Verify(secret, MailedCode));
        _audit.Events.Clear();
        return secret;
    }

    private void AssertNothingStarted()
    {
        Assert.Empty(_store.Challenges);
        Assert.Empty(_store.Mails);
        Assert.Empty(_audit.Events);
    }

    // The start of a sign-up and of a reset.

    [Fact]
    public async Task Sign_up_stores_a_challenge_and_mails_the_code()
    {
        var result = await SignUp(name: " Alice ", email: " Alice@Example.com ");

        Assert.True(result.Succeeded);
        Assert.Equal(43, result.Secret!.Length);
        var challenge = Assert.Single(_store.Challenges);
        Assert.Equal(EmailChallengePurpose.SignUp, challenge.Purpose);
        Assert.Equal(Email, challenge.EmailNormalized);
        Assert.Equal("Alice", challenge.Name);
        Assert.Equal(_request.Id, challenge.RequestId);
        Assert.Equal(TokenHash.Compute(result.Secret), challenge.CookieHash);

        var mail = Assert.Single(_store.Mails);
        Assert.Equal((_tenant.Id, "Alice@Example.com", EmailTemplate.SignUpCode, "Acme"), (mail.Tenant, mail.To, mail.Template, mail.Values.TenantName));
        Assert.Matches("^[0-9]{6}$", mail.Values.Code!);

        // D62: no user before the last step.
        Assert.Empty(_users.Users);
    }

    [Fact]
    public async Task Reset_of_a_known_account_stores_a_challenge_and_mails_the_code()
    {
        AddUser();

        var result = await Reset(" Alice@Example.com ");

        Assert.True(result.Succeeded);
        var challenge = Assert.Single(_store.Challenges);
        Assert.Equal(EmailChallengePurpose.Reset, challenge.Purpose);
        Assert.Equal(Email, challenge.EmailNormalized);
        Assert.Null(challenge.Name);
        Assert.Equal(_request.Id, challenge.RequestId);
        Assert.Equal(TokenHash.Compute(result.Secret!), challenge.CookieHash);
        var mail = Assert.Single(_store.Mails);
        Assert.Equal((_tenant.Id, "Alice@Example.com", EmailTemplate.ResetCode, "Acme"), (mail.Tenant, mail.To, mail.Template, mail.Values.TenantName));
        Assert.Matches("^[0-9]{6}$", mail.Values.Code!);
    }

    [Fact]
    public async Task The_store_keeps_only_a_keyed_hash_of_the_code()
    {
        // D58: the HMAC covers the tenant, the challenge, and the code, so a hash from one row says nothing about another.
        _options.CodeKey = RandomNumberGenerator.GetBytes(RegistrationOptions.MinimumKeyLength);
        await SignUp();

        var challenge = Assert.Single(_store.Challenges);
        var expected = HMACSHA256.HashData(_options.CodeKey, Encoding.UTF8.GetBytes($"{_tenant.Id:N}:{challenge.Id:N}:{MailedCode}"));
        Assert.Equal(expected, challenge.CodeHmac);
    }

    [Theory]
    [InlineData(EmailChallengePurpose.SignUp, "sign_up")]
    [InlineData(EmailChallengePurpose.Reset, "reset")]
    public async Task A_start_is_audited_without_the_address_or_the_code(EmailChallengePurpose purpose, string detail)
    {
        AddUser("someone@example.com");
        await Start(purpose);

        var started = Assert.Single(_audit.Events);
        Assert.Equal(AuditEventTypes.RegistrationStarted, started.Type);
        Assert.Equal(_tenant.Id, started.TenantId);
        Assert.Equal("corr-1", started.CorrelationId);
        Assert.Equal(["detail"], started.Data.Keys);
        Assert.Equal(detail, started.Data["detail"]);
    }

    [Fact]
    public async Task Sign_up_for_a_known_address_looks_the_same_and_mails_no_code()
    {
        // D59: the answer and the writes are the same. Only the owner of the address learns that it has an account.
        AddUser();

        var result = await SignUp();

        Assert.True(result.Succeeded);
        Assert.Equal(43, result.Secret!.Length);
        Assert.Single(_store.Challenges);
        var mail = Assert.Single(_store.Mails);
        Assert.Equal(EmailTemplate.SignUpAccountExists, mail.Template);
        Assert.Null(mail.Values.Code);
        Assert.Equal("sign_up", Assert.Single(_audit.Events).Data["detail"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Reset_without_an_active_account_looks_the_same_and_mails_no_code(bool disabled)
    {
        if (disabled)
        {
            AddUser().Disable();
        }

        var result = await Reset();

        Assert.True(result.Succeeded);
        Assert.Equal(43, result.Secret!.Length);
        Assert.Single(_store.Challenges);
        var mail = Assert.Single(_store.Mails);
        Assert.Equal(EmailTemplate.ResetNoAccount, mail.Template);
        Assert.Null(mail.Values.Code);
        Assert.Equal("reset", Assert.Single(_audit.Events).Data["detail"]);
    }

    [Theory]
    [InlineData(EmailChallengePurpose.SignUp)]
    [InlineData(EmailChallengePurpose.Reset)]
    public async Task Without_a_code_key_nothing_starts(EmailChallengePurpose purpose)
    {
        _options.CodeKey = null;

        Assert.Equal(new StartResult(null, RegistrationFailure.Unavailable), await Start(purpose));
        AssertNothingStarted();
    }

    [Theory]
    [InlineData(EmailChallengePurpose.SignUp)]
    [InlineData(EmailChallengePurpose.Reset)]
    public async Task A_suspended_tenant_starts_nothing(EmailChallengePurpose purpose)
    {
        _tenant.Suspend();

        Assert.Equal(RegistrationFailure.Closed, (await Start(purpose)).Failure);
        AssertNothingStarted();
    }

    [Fact]
    public async Task A_closed_registration_stops_sign_up_and_not_reset()
    {
        AddUser();
        _tenant.SetRegistration(open: false);

        Assert.Equal(RegistrationFailure.Closed, (await SignUp()).Failure);
        AssertNothingStarted();
        Assert.True((await Reset()).Succeeded);
    }

    [Theory]
    [InlineData(null, Email)]
    [InlineData(" ", Email)]
    [InlineData("Ali\u0007ce", Email)]
    [InlineData("Alice", null)]
    [InlineData("Alice", "")]
    [InlineData("Alice", "not an address")]
    public async Task Sign_up_with_a_bad_name_or_address_is_invalid(string? name, string? email)
    {
        Assert.Equal(new StartResult(null, RegistrationFailure.Invalid), await SignUp(name, email));
        AssertNothingStarted();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not an address")]
    public async Task Reset_with_a_bad_address_is_invalid(string? email)
    {
        Assert.Equal(new StartResult(null, RegistrationFailure.Invalid), await Reset(email));
        AssertNothingStarted();
    }

    [Theory]
    [InlineData("not-a-guid")]
    [InlineData("0190f1e2-3a4b-7c5d-8e9f-a0b1c2d3e4f5")]
    public async Task A_start_needs_a_stored_authorization_request(string requestId)
    {
        // D64: an unknown request ID and a malformed one get the same answer.
        Assert.Equal(RegistrationFailure.Invalid, (await SignUp(requestId: requestId)).Failure);
        Assert.Equal(RegistrationFailure.Invalid, (await Reset(requestId: requestId)).Failure);
        AssertNothingStarted();
    }

    [Theory]
    [InlineData(EmailChallengePurpose.SignUp)]
    [InlineData(EmailChallengePurpose.Reset)]
    public async Task An_expired_authorization_request_starts_nothing(EmailChallengePurpose purpose)
    {
        _time.Advance(AuthorizationRequest.Lifetime);
        Assert.Equal(RegistrationFailure.Invalid, (await Start(purpose)).Failure);
        AssertNothingStarted();
    }

    // D61: at most 1 email each minute, 3 each hour, and 10 each day for one address.
    [Theory]
    [InlineData(1, 1, 1, false)]
    [InlineData(0, 3, 3, false)]
    [InlineData(0, 0, 10, false)]
    [InlineData(0, 2, 9, true)]
    public async Task Over_the_mail_limit_the_answer_stays_the_same_and_no_mail_goes_out(int minute, int hour, int day, bool sent)
    {
        _store.Counts = new MailCounts(minute, hour, day);

        foreach (var purpose in new[] { EmailChallengePurpose.SignUp, EmailChallengePurpose.Reset })
        {
            var result = await Start(purpose);

            Assert.True(result.Succeeded);
            Assert.Equal(43, result.Secret!.Length);
        }

        Assert.Equal(sent ? 2 : 0, _store.Mails.Count);
        Assert.Equal(sent ? 2 : 0, _store.Challenges.Count);
        Assert.Equal(sent ? 2 : 0, _audit.Events.Count);
    }

    [Fact]
    public async Task The_limit_counts_the_normalized_address_and_both_purposes()
    {
        await SignUp();
        await Reset("ALICE@example.com");
        Assert.Single(_store.Mails);

        await Reset("bob@example.com");
        Assert.Equal(2, _store.Mails.Count);
    }

    // The code step.

    [Fact]
    public async Task The_mailed_code_verifies_the_challenge_once()
    {
        var secret = (await SignUp()).Secret;

        Assert.True(await Verify(secret, MailedCode));
        Assert.False(await Verify(secret, MailedCode));
        Assert.Equal(1, Assert.Single(_store.Challenges).Attempts);
        Assert.DoesNotContain(_audit.Events, e => e.Type == AuditEventTypes.RegistrationCodeFailed);
    }

    [Fact]
    public async Task A_wrong_code_takes_an_attempt_and_is_audited_without_the_code()
    {
        var secret = (await SignUp()).Secret;
        _audit.Events.Clear();

        Assert.False(await Verify(secret, OtherThan(MailedCode)));

        Assert.Equal(1, Assert.Single(_store.Challenges).Attempts);
        Assert.Null(_store.Challenges[0].VerifiedAt);
        var failed = Assert.Single(_audit.Events);
        Assert.Equal(AuditEventTypes.RegistrationCodeFailed, failed.Type);
        Assert.Equal("wrong code", failed.Data["detail"]);
    }

    [Fact]
    public async Task The_right_code_fails_after_five_wrong_ones()
    {
        var secret = (await SignUp()).Secret;
        for (var i = 0; i < EmailChallenge.MaxAttempts; i++)
        {
            Assert.False(await Verify(secret, OtherThan(MailedCode)));
        }

        Assert.False(await Verify(secret, MailedCode));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12345a")]
    [InlineData("１２３４５６")]
    public async Task A_code_of_the_wrong_shape_takes_no_attempt(string? code)
    {
        var secret = (await SignUp()).Secret;

        Assert.False(await Verify(secret, code));
        Assert.Equal(0, Assert.Single(_store.Challenges).Attempts);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task The_code_works_only_with_the_cookie_of_its_challenge(string? secret)
    {
        await SignUp();

        Assert.False(await Verify(secret, MailedCode));
        Assert.Equal(0, Assert.Single(_store.Challenges).Attempts);
    }

    [Fact]
    public async Task A_code_does_not_work_for_another_challenge()
    {
        await SignUp();
        var code = MailedCode;
        var other = (await SignUp(email: "bob@example.com")).Secret;
        while (MailedCode == code)
        {
            _store.Counts = new MailCounts(0, 0, 0);
            other = (await SignUp(email: "bob@example.com")).Secret;
        }

        Assert.False(await Verify(other, code));
    }

    [Fact]
    public async Task A_code_stops_after_ten_minutes()
    {
        var secret = (await SignUp()).Secret;

        _time.Advance(EmailChallenge.Lifetime);

        Assert.False(await Verify(secret, MailedCode));
    }

    [Fact]
    public async Task A_code_fails_when_another_request_verified_the_challenge_first()
    {
        var secret = (await SignUp()).Secret;
        _store.LoseVerify = true;

        Assert.False(await Verify(secret, MailedCode));
    }

    [Fact]
    public async Task Without_a_code_key_no_code_works_and_nothing_completes()
    {
        var secret = (await SignUp()).Secret;
        _options.CodeKey = null;

        Assert.False(await Verify(secret, MailedCode));
        Assert.Equal(new CompleteResult(RegistrationFailure.Unavailable), await Complete(secret));
    }

    // The password step.

    [Fact]
    public async Task A_verified_sign_up_creates_the_user_and_signs_in()
    {
        var secret = await VerifiedAsync();
        _time.Advance(TimeSpan.FromMinutes(1));

        var result = await Complete(secret);

        Assert.True(result.Succeeded);
        var user = Assert.Single(_users.Users);
        Assert.Equal((Email, "Alice", _tenant.Id), (user.Email, user.Name, user.TenantId));
        Assert.Equal(_time.GetUtcNow(), user.EmailVerifiedAt);
        Assert.Equal(FakePasswordHasher.HashOf(Password) + ":v2", user.PasswordHash);
        Assert.Equal(1, _users.SaveCount);
        Assert.Equal(user.Id, Assert.Single(_sessions.Sessions).UserId);
        Assert.Same(user, result.SignIn!.User);
        Assert.Empty(_store.Challenges);
        Assert.Equal([AuditEventTypes.RegistrationCompleted, AuditEventTypes.SessionStarted], _audit.Events.Select(e => e.Type));
        Assert.Equal(user.Id, _audit.Events[0].SubjectUserId);
        Assert.Empty(_audit.Events[0].Data);
    }

    [Fact]
    public async Task One_challenge_creates_one_account()
    {
        var secret = await VerifiedAsync();
        Assert.True((await Complete(secret)).Succeeded);

        Assert.Equal(RegistrationFailure.Invalid, (await Complete(secret)).Failure);
        Assert.Single(_users.Users);
    }

    [Theory]
    [InlineData(EmailChallengePurpose.SignUp)]
    [InlineData(EmailChallengePurpose.Reset)]
    public async Task The_loser_of_two_parallel_completions_changes_nothing(EmailChallengePurpose purpose)
    {
        var user = purpose == EmailChallengePurpose.Reset ? AddUser() : null;
        var secret = await VerifiedAsync(purpose);
        _store.LoseDelete = true;

        Assert.Equal(RegistrationFailure.Invalid, (await Complete(secret)).Failure);
        Assert.Equal(user?.PasswordHash, _users.Users.SingleOrDefault()?.PasswordHash);
        Assert.Empty(_sessions.Sessions);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task A_challenge_that_is_not_verified_completes_nothing()
    {
        var secret = (await SignUp()).Secret;

        Assert.Equal(new CompleteResult(RegistrationFailure.Invalid), await Complete(secret));
        Assert.Empty(_breached.Checked);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task The_password_step_needs_the_cookie_of_the_challenge(string? secret)
    {
        await VerifiedAsync();

        Assert.Equal(RegistrationFailure.Invalid, (await Complete(secret)).Failure);
        Assert.Empty(_users.Users);
    }

    [Fact]
    public async Task The_password_step_has_ten_minutes_of_its_own()
    {
        var secret = (await SignUp()).Secret!;
        _time.Advance(EmailChallenge.Lifetime - TimeSpan.FromSeconds(1));
        Assert.True(await Verify(secret, MailedCode));
        _time.Advance(EmailChallenge.Lifetime - TimeSpan.FromSeconds(1));

        Assert.True((await Complete(secret)).Succeeded);
    }

    [Fact]
    public async Task An_expired_password_step_completes_nothing()
    {
        var secret = await VerifiedAsync();
        _time.Advance(EmailChallenge.Lifetime);

        Assert.Equal(RegistrationFailure.Invalid, (await Complete(secret)).Failure);
    }

    [Fact]
    public async Task A_registration_that_closed_meanwhile_stops_a_sign_up_and_not_a_reset()
    {
        AddUser("bob@example.com");
        var signUp = await VerifiedAsync();
        var reset = (await Reset("bob@example.com")).Secret;
        Assert.True(await Verify(reset, MailedCode));
        _tenant.SetRegistration(open: false);

        Assert.Equal(RegistrationFailure.Invalid, (await Complete(signUp)).Failure);
        Assert.True((await Complete(reset)).Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("too short")]
    public async Task A_weak_password_is_refused_before_the_breach_check_and_the_user_can_try_again(string? password)
    {
        var secret = await VerifiedAsync();

        Assert.Equal(new CompleteResult(RegistrationFailure.WeakPassword), await Complete(secret, password));
        Assert.Empty(_breached.Checked);
        Assert.True((await Complete(secret)).Succeeded);
    }

    [Fact]
    public async Task A_password_that_is_too_long_is_refused()
    {
        var secret = await VerifiedAsync();

        Assert.Equal(RegistrationFailure.WeakPassword, (await Complete(secret, new string('a', PasswordPolicy.MaxLength + 1))).Failure);
        Assert.Empty(_breached.Checked);
    }

    [Theory]
    [InlineData(BreachCheckResult.Breached, RegistrationFailure.BreachedPassword)]
    [InlineData(BreachCheckResult.Unavailable, RegistrationFailure.CheckUnavailable)]
    public async Task A_password_that_the_breach_check_does_not_clear_is_refused_and_the_user_can_try_again(BreachCheckResult check, RegistrationFailure failure)
    {
        // D67: no answer is not a clean answer.
        var secret = await VerifiedAsync();
        _breached.Result = check;

        Assert.Equal(new CompleteResult(failure), await Complete(secret));
        Assert.Equal([Password], _breached.Checked);
        Assert.Empty(_users.Users);

        _breached.Result = BreachCheckResult.Clean;
        Assert.True((await Complete(secret)).Succeeded);
    }

    [Fact]
    public async Task An_address_that_got_an_account_meanwhile_is_invalid()
    {
        var secret = await VerifiedAsync();

        var result = await Service(new ConflictingUserStore()).CompleteAsync(Context, secret, Password, null, CancellationToken.None);

        Assert.Equal(new CompleteResult(RegistrationFailure.Invalid), result);
        Assert.Empty(_sessions.Sessions);
        Assert.Empty(_audit.Events);
    }

    [Theory]
    [InlineData(EmailChallengePurpose.SignUp)]
    [InlineData(EmailChallengePurpose.Reset)]
    public async Task With_a_full_browser_the_account_changes_and_nobody_is_signed_in(EmailChallengePurpose purpose)
    {
        if (purpose == EmailChallengePurpose.Reset)
        {
            AddUser();
        }

        var cookies = new List<string>();
        for (var i = 0; i < SessionList.MaxSessions; i++)
        {
            var id = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            _sessions.Add(Session.Start(TokenHash.Compute(id), $"sid-for-tests-0000000{i}", _tenant.Id, AddUser($"user{i}@example.com").Id, TimeSpan.FromHours(12), Now));
            cookies.Add(id);
        }

        var secret = await VerifiedAsync(purpose);

        var result = await Complete(secret, cookie: SessionList.Format(cookies));

        Assert.Equal(RegistrationFailure.SessionLimit, result.Failure);
        Assert.False(result.SignIn!.Succeeded);
        Assert.Equal(FakePasswordHasher.HashOf(Password) + ":v2", _users.Users.Single(u => u.EmailNormalized == Email).PasswordHash);
        Assert.Equal(SessionList.MaxSessions, _sessions.Sessions.Count);
    }

    [Fact]
    public async Task A_verified_reset_changes_the_password_tells_the_owner_and_signs_in()
    {
        var user = AddUser("Alice@Example.com");
        var secret = await VerifiedAsync(EmailChallengePurpose.Reset);
        _resets.Result = new PasswordReset(true, [new RevokedFamily(Guid.CreateVersion7(), Guid.CreateVersion7(), user.Id)], 2);
        _store.Mails.Clear();

        var result = await Complete(secret);

        Assert.True(result.Succeeded);
        Assert.Same(user, Assert.Single(_users.Users));
        Assert.Equal(FakePasswordHasher.HashOf(Password) + ":v2", user.PasswordHash);

        // D66: the notice has no code.
        var mail = Assert.Single(_store.Mails);
        Assert.Equal((_tenant.Id, "Alice@Example.com", EmailTemplate.PasswordChanged, new EmailValues("Acme")), mail);

        Assert.Equal([AuditEventTypes.PasswordReset, AuditEventTypes.SessionStarted], _audit.Events.Select(e => e.Type));
        Assert.Equal(user.Id, _audit.Events[0].SubjectUserId);
        Assert.Equal("1 token families revoked, 2 passkeys removed", _audit.Events[0].Data["detail"]);
        Assert.Equal(user.Id, Assert.Single(_sessions.Sessions).UserId);
    }

    [Theory]
    [InlineData("deleted")]
    [InlineData("disabled")]
    [InlineData("disabled during the reset")]
    public async Task A_reset_of_an_account_that_ended_meanwhile_is_invalid(string change)
    {
        var user = AddUser();
        var before = user.PasswordHash;
        var secret = await VerifiedAsync(EmailChallengePurpose.Reset);
        _store.Mails.Clear();
        switch (change)
        {
            case "deleted":
                _users.Users.Clear();
                break;
            case "disabled":
                user.Disable();
                break;
            default:
                _resets.Result = PasswordReset.None;
                break;
        }

        Assert.Equal(new CompleteResult(RegistrationFailure.Invalid), await Complete(secret));
        Assert.Equal(before, user.PasswordHash);
        Assert.Empty(_store.Mails);
        Assert.Empty(_sessions.Sessions);
        Assert.Empty(_audit.Events);
    }

    /// <summary>The unique index on the address refuses the insert.</summary>
    private sealed class ConflictingUserStore : IUserStore
    {
        public Task<User?> FindByEmailAsync(Guid tenantId, string emailNormalized, CancellationToken cancellationToken) => Task.FromResult<User?>(null);

        public Task<User?> FindByIdAsync(Guid tenantId, Guid userId, CancellationToken cancellationToken) => Task.FromResult<User?>(null);

        public void Add(User user)
        {
        }

        public Task SaveChangesAsync(CancellationToken cancellationToken) => throw new ConcurrentUpdateException();
    }
}
