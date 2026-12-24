using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Heimdall.Application.Common;
using Heimdall.Application.Dpop;
using Heimdall.Domain.Clients;
using Heimdall.Infrastructure.Clients;
using Heimdall.Infrastructure.Dpop;
using Heimdall.Infrastructure.Keys;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Infrastructure;

/// <summary>Inputs that the fuzz harnesses found (#75, tests/Heimdall.Fuzz). Each one made a parser throw.</summary>
public class ParserFindingsTests
{
    private const string EcJwk =
        """{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}""";

    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    /// <summary>JSON escapes that name half of a surrogate pair. The JSON grammar allows them, but they are no text.</summary>
    public static TheoryData<string> HalfPairs => new(@"\ud800", @"\udc00", @"a\ud800b", @"\ud800\ud800", @"\udc00\ud800");

    private static string Encode(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));

    [Theory]
    [MemberData(nameof(HalfPairs))]
    public void Half_a_surrogate_pair_makes_the_JSON_invalid(string escape)
    {
        Assert.Null(Jws.DecodeJson(Encode($$"""{"alg":"{{escape}}"}""")));
        Assert.Null(Jws.DecodeJson(Encode($$"""{"{{escape}}":"ES256"}""")));
        Assert.Null(Jws.DecodeJson(Encode($$"""{"a":[{"b":"{{escape}}"}]}""")));
    }

    [Fact]
    public void Other_escapes_still_decode()
    {
        using var document = Jws.DecodeJson(Encode("""{"a":"\ud83d\ude00 \u00e9 \" \\ud800"}"""));

        Assert.NotNull(document);
        Assert.True(Jws.IsString(document.RootElement, "a", out var value));
        Assert.Equal("\U0001F600 é \" \\ud800", value);
    }

    [Theory]
    [MemberData(nameof(HalfPairs))]
    public async Task Token_with_half_a_surrogate_pair_is_refused(string escape)
    {
        var token = Encode($$"""{"alg":"RS256","typ":"{{escape}}","kid":"k"}""") + "." + Encode("{}") + ".AAAA";

        Assert.Null(await new AccessTokenValidator(new FakeKeyCache()).ValidateAsync(Guid.CreateVersion7(), token, CancellationToken.None));
        Assert.Null(await new IdTokenHintValidator(new FakeKeyCache()).ValidateAsync(Guid.CreateVersion7(), token, CancellationToken.None));
    }

    [Theory]
    [MemberData(nameof(HalfPairs))]
    public void DPoP_proof_with_half_a_surrogate_pair_is_refused(string escape)
    {
        var validator = new DpopProofValidator(new FakeTimeProvider(Now));
        var request = new DpopRequest("POST", new Uri("https://acme.example.com/oauth/v1/token"));
        var header = $$"""{"typ":"dpop+jwt","alg":"ES256","jwk":{{EcJwk}}}""";

        var badHeader = validator.Validate(Encode($$"""{"typ":"{{escape}}"}""") + "." + Encode("{}") + ".AAAA", request);
        var badPayload = validator.Validate(Encode(header) + "." + Encode($$"""{"jti":"{{escape}}"}""") + ".AAAA", request);

        Assert.Equal(OAuthError.InvalidDpopProofCode, badHeader.Error!.Code);
        Assert.Equal(OAuthError.InvalidDpopProofCode, badPayload.Error!.Code);
    }

    [Theory]
    [MemberData(nameof(HalfPairs))]
    public void Client_assertion_with_half_a_surrogate_pair_is_refused(string escape)
    {
        var validator = new ClientAssertionValidator(new FakeTimeProvider(Now));
        var client = Client.Create(
            Guid.CreateVersion7(), Guid.CreateVersion7(), "billing", "Billing", ClientType.Confidential, [GrantType.ClientCredentials],
            ["invoices.read"], [], requireConsent: false, overrides: null, Now, ["https://api.example.com"]);
        client.UsePrivateKeyJwt("{\"keys\":[" + EcJwk.Replace("{", "{\"kid\":\"k1\",", StringComparison.Ordinal) + "]}");

        // ReadClientId runs before any authentication, so anyone can send this.
        Assert.Null(validator.ReadClientId(Encode("{}") + "." + Encode($$"""{"sub":"{{escape}}"}""") + ".AAAA"));

        var result = validator.Validate(Encode($$"""{"alg":"{{escape}}"}""") + "." + Encode("{}") + ".AAAA", client, "https://acme.example.com");
        Assert.Equal(OAuthError.InvalidClientCode, result.Error!.Code);
    }

    [Fact]
    public void Client_ID_with_a_NUL_character_is_not_read_from_an_assertion()
    {
        var validator = new ClientAssertionValidator(new FakeTimeProvider(Now));

        Assert.Null(validator.ReadClientId(Encode("{}") + "." + Encode("""{"sub":"a\u0000b"}""") + ".AAAA"));
        Assert.Equal("ab", validator.ReadClientId(Encode("{}") + "." + Encode("""{"sub":"ab"}""") + ".AAAA"));
    }
}
