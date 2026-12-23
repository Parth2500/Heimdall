using Heimdall.Domain.Common;
using Heimdall.Domain.Users;

namespace Heimdall.UnitTests.Domain;

public class PasskeyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    private static Passkey Register(string name = "Laptop", int idLength = 16, int keyLength = 77) =>
        Passkey.Register(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), new byte[idLength], new byte[keyLength], 0, Guid.Empty, name, true, true, Now);

    [Fact]
    public void A_passkey_keeps_its_trimmed_name() => Assert.Equal("Laptop", Register("  Laptop ").Name);

    [Theory]
    [InlineData(" ", 16, 77)]
    [InlineData("12345678901234567890123456789012345678901234567890123456789012345", 16, 77)]
    [InlineData("Laptop", 0, 77)]
    [InlineData("Laptop", 1024, 77)]
    [InlineData("Laptop", 16, 0)]
    public void A_passkey_refuses_a_bad_value(string name, int idLength, int keyLength) =>
        Assert.Throws<DomainException>(() => Register(name, idLength, keyLength));

    [Fact]
    public void A_registration_challenge_needs_a_session_and_a_sign_in_challenge_has_none()
    {
        var id = TokenHash.Compute("id");
        var session = TokenHash.Compute("session");

        Assert.Equal(Now.AddMinutes(5), WebAuthnChallenge.Start(id, Guid.NewGuid(), WebAuthnPurpose.SignIn, new byte[32], null, Now).ExpiresAt);
        Assert.Throws<DomainException>(() => WebAuthnChallenge.Start(id, Guid.NewGuid(), WebAuthnPurpose.Registration, new byte[32], null, Now));
        Assert.Throws<DomainException>(() => WebAuthnChallenge.Start(id, Guid.NewGuid(), WebAuthnPurpose.SignIn, new byte[32], session, Now));
        Assert.Throws<DomainException>(() => WebAuthnChallenge.Start(id, Guid.NewGuid(), WebAuthnPurpose.SignIn, new byte[16], null, Now));
    }
}
