using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Heimdall.AspNetCore;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;

namespace Heimdall.UnitTests.Package;

/// <summary>
/// The RS256 path and the memory of used proofs in the package's <c>DpopCheck</c> (#182, R3). The ES256 path and the
/// other refusals are in <c>HeimdallJwtBearerTests</c>.
/// </summary>
public sealed class DpopCheckTests : IDisposable
{
    private const string Token = "the.access.token";
    private static readonly DateTimeOffset Now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    private readonly FakeTimeProvider _time = new(Now);
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly DpopCheck _check;
    private readonly InMemoryDpopReplayStore _store;

    public DpopCheckTests()
    {
        _check = new DpopCheck(_time);
        _store = new InMemoryDpopReplayStore(_time);
    }

    public void Dispose() => _rsa.Dispose();

    private static string Encode(object value) => Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(value));

    private static string Hash(string value) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private string Proof(RSA key, byte[]? modulus = null, string jti = "proof-1", DateTimeOffset? iat = null, string algorithm = "RS256", RSASignaturePadding? padding = null)
    {
        var jwk = Jwk(key, modulus);
        var input = Encode(new { typ = "dpop+jwt", alg = algorithm, jwk = new { kty = "RSA", jwk.n, jwk.e } })
            + "." + Encode(new { jti, htm = "GET", htu = "https://api.example.com/read", iat = (iat ?? _time.GetUtcNow()).ToUnixTimeSeconds(), ath = Hash(Token) });
        return input + "." + Base64Url.EncodeToString(key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, padding ?? RSASignaturePadding.Pkcs1));
    }

    private static (string n, string e) Jwk(RSA key, byte[]? modulus)
    {
        var p = key.ExportParameters(includePrivateParameters: false);
        return (Base64Url.EncodeToString(modulus ?? p.Modulus!), Base64Url.EncodeToString(p.Exponent!));
    }

    /// <summary>The refusal for a token that is bound to exactly the key in the proof, so only the proof decides.</summary>
    private async Task<string?> RefusalAsync(string proof, RSA key, byte[]? modulus = null)
    {
        var (n, e) = Jwk(key, modulus);
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("api.example.com");
        context.Request.Path = "/read";
        context.Request.Headers.Authorization = "DPoP " + Token;
        context.Request.Headers["DPoP"] = proof;

        // RFC 7638: the required members in lexical order.
        var thumbprint = Hash($$"""{"e":"{{e}}","kty":"RSA","n":"{{n}}"}""");
        return await _check.RefusalAsync(context.Request, Token, $$"""{"jkt":"{{thumbprint}}"}""", () => _store);
    }

    [Fact]
    public async Task An_RS256_proof_of_the_bound_key_is_accepted_once()
    {
        var proof = Proof(_rsa);

        Assert.Null(await RefusalAsync(proof, _rsa));
        Assert.NotNull(await RefusalAsync(proof, _rsa));
    }

    [Theory]
    [InlineData(1024, false)]
    [InlineData(2040, false)]
    [InlineData(2048, true)]
    [InlineData(4096, true)]
    [InlineData(4104, false)]
    public async Task An_RSA_key_has_2048_to_4096_bits(int bits, bool accepted)
    {
        using var key = RSA.Create(bits);

        Assert.Equal(accepted, await RefusalAsync(Proof(key), key) is null);
    }

    [Fact]
    public async Task A_modulus_with_a_leading_zero_is_refused()
    {
        // The same key with a zero in front has another thumbprint, and a short key could look long enough.
        byte[] padded = [0, .. _rsa.ExportParameters(includePrivateParameters: false).Modulus!];

        Assert.NotNull(await RefusalAsync(Proof(_rsa, padded), _rsa, padded));
    }

    [Fact]
    public async Task A_signature_of_another_key_is_refused()
    {
        using var thief = RSA.Create(2048);
        var victim = _rsa.ExportParameters(includePrivateParameters: false).Modulus;

        Assert.NotNull(await RefusalAsync(Proof(thief, victim), _rsa));
        Assert.Equal(0, _store.Count);
    }

    [Fact]
    public async Task A_changed_payload_is_refused()
    {
        var parts = Proof(_rsa, jti: "proof-1").Split('.');
        var other = Proof(_rsa, jti: "proof-2").Split('.');

        Assert.NotNull(await RefusalAsync(parts[0] + "." + other[1] + "." + parts[2], _rsa));
    }

    [Fact]
    public async Task A_PSS_signature_is_refused()
    {
        Assert.NotNull(await RefusalAsync(Proof(_rsa, padding: RSASignaturePadding.Pss), _rsa));
    }

    [Theory]
    [InlineData("PS256")]
    [InlineData("ES256")]
    [InlineData("none")]
    public async Task An_RSA_key_works_with_RS256_only(string algorithm)
    {
        Assert.NotNull(await RefusalAsync(Proof(_rsa, algorithm: algorithm), _rsa));
    }

    [Fact]
    public async Task A_purge_removes_only_the_proofs_that_are_too_old_to_work()
    {
        Assert.Null(await RefusalAsync(Proof(_rsa, jti: "old"), _rsa));
        _time.Advance(TimeSpan.FromSeconds(100));
        Assert.Null(await RefusalAsync(Proof(_rsa, jti: "newer"), _rsa));
        Assert.Equal(2, _store.Count);

        // 190 seconds after "old", and 90 seconds after "newer".
        _time.Advance(TimeSpan.FromSeconds(90));
        Assert.Null(await RefusalAsync(Proof(_rsa, jti: "newest"), _rsa));

        Assert.Equal(2, _store.Count);
    }

    [Fact]
    public async Task A_proof_from_a_fast_clock_stays_used_for_as_long_as_it_works()
    {
        // Its iat is 60 seconds ahead, so it works until 121 seconds pass. A purge runs before the second use.
        var proof = Proof(_rsa, iat: Now.AddSeconds(60));
        Assert.Null(await RefusalAsync(proof, _rsa));

        _time.Advance(TimeSpan.FromSeconds(120.9));

        Assert.NotNull(await RefusalAsync(proof, _rsa));
        Assert.Null(await RefusalAsync(Proof(_rsa, jti: "other", iat: Now.AddSeconds(60)), _rsa));
    }

    [Fact]
    public async Task A_refused_proof_takes_no_memory()
    {
        Assert.NotNull(await RefusalAsync(Proof(_rsa, iat: Now.AddSeconds(-61)), _rsa));

        Assert.Equal(0, _store.Count);
    }
}
