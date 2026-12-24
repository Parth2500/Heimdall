using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;
using Heimdall.Domain.Users;

namespace Heimdall.UnitTests.Domain;

public class RegistrationDomainTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);

    private static EmailChallenge SignUp(string? name = "Ada Lovelace", byte[]? hmac = null) => EmailChallenge.Start(
        Guid.CreateVersion7(),
        Guid.CreateVersion7(),
        EmailChallengePurpose.SignUp,
        "ada@example.com",
        name,
        hmac ?? new byte[EmailChallenge.CodeHmacLength],
        TokenHash.Compute("secret"),
        Guid.CreateVersion7(),
        Now);

    [Fact]
    public void A_registered_user_has_a_name_and_a_proven_address()
    {
        var user = User.Register(Guid.CreateVersion7(), Guid.CreateVersion7(), "Ada@Example.com", "$argon2id$hash", "  Ada Lovelace ", Now);

        Assert.Equal("Ada Lovelace", user.Name);
        Assert.Equal(Now, user.EmailVerifiedAt);
        Assert.Equal("ada@example.com", user.EmailNormalized);
    }

    [Fact]
    public void An_operator_made_user_has_no_name_and_no_proof()
    {
        var user = User.Create(Guid.CreateVersion7(), Guid.CreateVersion7(), "ada@example.com", "$argon2id$hash", Now);

        Assert.Null(user.Name);
        Assert.Null(user.EmailVerifiedAt);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("Ada\nLovelace")]
    [InlineData("Ada\u0000")]
    public void A_bad_name_is_refused(string? name)
    {
        Assert.Throws<DomainException>(() => User.CheckName(name));
    }

    [Fact]
    public void A_name_has_at_most_one_hundred_characters()
    {
        Assert.Equal(100, User.CheckName(new string('a', 100)).Length);
        Assert.Throws<DomainException>(() => User.CheckName(new string('a', 101)));
    }

    [Theory]
    [InlineData("ada@example.com", true)]
    [InlineData("a@b", true)]
    [InlineData("a@b@c", false)]
    [InlineData("@b", false)]
    [InlineData("a@", false)]
    [InlineData("a b@c", false)]
    [InlineData("Bob<a@evil.example>", false)]
    [InlineData("a@evil.example>", false)]
    [InlineData("a,b@c.com", false)]
    [InlineData("\"a\"@c.com", false)]
    [InlineData("a(comment)@c.com", false)]
    [InlineData("a@-c.com", false)]
    [InlineData("a@c..com", false)]
    [InlineData("a@c.com.", false)]
    [InlineData("ü@c.com", false)]
    [InlineData("first.last+tag@sub.example.co", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void The_email_shape_check_is_cheap_and_strict_about_the_at_sign(string? email, bool expected)
    {
        Assert.Equal(expected, User.IsValidEmail(email));
    }

    [Fact]
    public void An_address_has_at_most_254_characters_and_a_local_part_at_most_64()
    {
        static string Domain(int labels) => string.Join('.', Enumerable.Repeat(new string('b', 60), labels));

        Assert.True(User.IsValidEmail("a@" + Domain(4)));
        Assert.False(User.IsValidEmail("a@" + Domain(5)));
        Assert.True(User.IsValidEmail(new string('a', 64) + "@c.com"));
        Assert.False(User.IsValidEmail(new string('a', 65) + "@c.com"));
    }

    [Fact]
    public void A_challenge_lasts_ten_minutes_and_starts_with_no_attempt_and_no_proof()
    {
        var challenge = SignUp();

        Assert.Equal(Now + TimeSpan.FromMinutes(10), challenge.ExpiresAt);
        Assert.Equal(0, challenge.Attempts);
        Assert.Null(challenge.VerifiedAt);
        Assert.Equal("Ada Lovelace", challenge.Name);
    }

    [Fact]
    public void A_sign_up_challenge_needs_a_name_and_a_reset_challenge_has_none()
    {
        Assert.Throws<DomainException>(() => SignUp(name: null));

        var reset = EmailChallenge.Start(
            Guid.CreateVersion7(), Guid.CreateVersion7(), EmailChallengePurpose.Reset, "ada@example.com", null,
            new byte[EmailChallenge.CodeHmacLength], TokenHash.Compute("secret"), Guid.CreateVersion7(), Now);
        Assert.Null(reset.Name);
        Assert.Throws<DomainException>(() => EmailChallenge.Start(
            Guid.CreateVersion7(), Guid.CreateVersion7(), EmailChallengePurpose.Reset, "ada@example.com", "Ada",
            new byte[EmailChallenge.CodeHmacLength], TokenHash.Compute("secret"), Guid.CreateVersion7(), Now));
    }

    [Fact]
    public void A_challenge_needs_a_full_size_code_hmac_and_a_known_purpose()
    {
        Assert.Throws<DomainException>(() => SignUp(hmac: new byte[31]));
        Assert.Throws<DomainException>(() => EmailChallenge.Start(
            Guid.CreateVersion7(), Guid.CreateVersion7(), (EmailChallengePurpose)9, "ada@example.com", "Ada",
            new byte[EmailChallenge.CodeHmacLength], TokenHash.Compute("secret"), Guid.CreateVersion7(), Now));
    }

    [Fact]
    public void An_email_change_starts_from_a_session_and_not_from_a_request()
    {
        var session = TokenHash.Compute("session");
        var change = EmailChallenge.StartEmailChange(
            Guid.CreateVersion7(), Guid.CreateVersion7(), "ada@example.com", new byte[EmailChallenge.CodeHmacLength], TokenHash.Compute("secret"), session, Now);

        Assert.Equal((EmailChallengePurpose.EmailChange, session, null, null), (change.Purpose, change.SessionHash, change.RequestId, change.Name));
        Assert.Equal(Now + EmailChallenge.Lifetime, change.ExpiresAt);
        Assert.Null(SignUp().SessionHash);
        Assert.Throws<DomainException>(() => EmailChallenge.Start(
            Guid.CreateVersion7(), Guid.CreateVersion7(), EmailChallengePurpose.EmailChange, "ada@example.com", null,
            new byte[EmailChallenge.CodeHmacLength], TokenHash.Compute("secret"), Guid.CreateVersion7(), Now));
    }

    [Fact]
    public void A_new_email_address_is_verified_and_keeps_the_user_and_the_sessions()
    {
        var user = User.Create(Guid.CreateVersion7(), Guid.CreateVersion7(), "ada@example.com", "hash", Now);
        var id = user.Id;

        user.ChangeEmail(" Ada@New.example ", Now.AddDays(1));

        Assert.Equal(("Ada@New.example", "ada@new.example", Now.AddDays(1)), (user.Email, user.EmailNormalized, user.EmailVerifiedAt!.Value));
        Assert.Equal((id, Now), (user.Id, user.PasswordChangedAt));
        Assert.Throws<DomainException>(() => user.ChangeEmail("not an address", Now));
    }

    [Fact]
    public void A_tenant_is_open_for_sign_up_until_it_closes_sign_up()
    {
        var tenant = Tenant.Create(Guid.CreateVersion7(), "acme.localhost", "Acme", TenantSettings.Default, Now);
        Assert.True(tenant.RegistrationOpen);

        tenant.SetRegistration(false);

        Assert.False(tenant.RegistrationOpen);
    }
}
