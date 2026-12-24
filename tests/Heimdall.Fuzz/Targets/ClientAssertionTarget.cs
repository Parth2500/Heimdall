using System.Security.Cryptography;
using Heimdall.Domain.Clients;
using Heimdall.Infrastructure.Clients;

namespace Heimdall.Fuzz.Targets;

/// <summary>The <c>private_key_jwt</c> parser: the unverified <c>sub</c>, then the full check.</summary>
internal sealed class ClientAssertionTarget : IFuzzTarget
{
    private const string ClientId = "billing";

    private readonly ClientAssertionValidator _validator = new(new FixedClock());
    private readonly Client _client;

    public ClientAssertionTarget()
    {
        _client = Client.Create(
            Guid.CreateVersion7(), Guid.CreateVersion7(), ClientId, "Billing", ClientType.Confidential, [GrantType.ClientCredentials],
            ["invoices.read"], [], requireConsent: false, overrides: null, FixedClock.Now, ["https://api.example.com"]);
        var (n, e) = FuzzKeys.RsaPublic();
        _client.UsePrivateKeyJwt(
            $$"""{"keys":[{"kid":"ec",{{FuzzKeys.EcJwkMembers}}},{"kid":"rsa","kty":"RSA","n":"{{n}}","e":"{{e}}"},{"kid":"ps","alg":"PS256","kty":"RSA","n":"{{n}}","e":"{{e}}"}]}""");
    }

    public void Run(byte[] input)
    {
        // The header chooses the signature, so each algorithm can pass.
        var header = input.AsSpan(0, Math.Max(0, Array.IndexOf(input, (byte)'\n')));
        Func<byte[], byte[]> sign = header.IndexOf("RS256"u8) >= 0 ? data => FuzzKeys.SignRsa(data, RSASignaturePadding.Pkcs1)
            : header.IndexOf("PS256"u8) >= 0 ? data => FuzzKeys.SignRsa(data, RSASignaturePadding.Pss)
            : FuzzKeys.SignEc;
        var (assertion, _) = FuzzKeys.ToToken(input, sign);

        var clientId = _validator.ReadClientId(assertion);
        var result = _validator.Validate(assertion, _client, "https://acme.example.com");

        Rules.Require(!result.IsSuccess || clientId == ClientId, "an accepted assertion names its client");
        Rules.Require(!result.IsSuccess || result.Value.Jti.Length is > 0 and <= 256, "an accepted assertion has a jti inside the limit");
    }
}
