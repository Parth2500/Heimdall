using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Heimdall.Fuzz;

/// <summary>
/// The keys of the harnesses. A fuzzer cannot make a valid signature, so the harness signs. Without that, no input would
/// reach the code after the signature check.
/// </summary>
internal static class FuzzKeys
{
    // The P-256 key with the private value 1. Its public point is the generator of the curve (FIPS 186-5), which everyone
    // knows, so the corpus can hold the JWK and no secret is in the repository.
    private const string GeneratorX = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";
    private const string GeneratorY = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";

    public const string EcJwkMembers = $"\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{GeneratorX}\",\"y\":\"{GeneratorY}\"";

    public static readonly ECDsa Ec = ECDsa.Create(new ECParameters
    {
        Curve = ECCurve.NamedCurves.nistP256,
        D = [.. new byte[31], 1],
        Q = new ECPoint { X = Base64Url.DecodeFromChars(GeneratorX), Y = Base64Url.DecodeFromChars(GeneratorY) },
    });

    // A new key for each run. The corpus names it only by kid.
    public static readonly RSA Rsa = RSA.Create(2048);

    public static (string N, string E) RsaPublic()
    {
        var parameters = Rsa.ExportParameters(includePrivateParameters: false);
        return (Base64Url.EncodeToString(parameters.Modulus!), Base64Url.EncodeToString(parameters.Exponent!));
    }

    public static byte[] SignEc(byte[] data) =>
        Ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public static byte[] SignRsa(byte[] data, RSASignaturePadding padding) => Rsa.SignData(data, HashAlgorithmName.SHA256, padding);

    /// <summary>
    /// Makes a token from an input. An input with a line feed is the header JSON, then the payload JSON: the harness
    /// encodes and signs them. Any other input is the token itself.
    /// </summary>
    public static (string Token, bool Signed) ToToken(byte[] input, Func<byte[], byte[]> sign)
    {
        var split = Array.IndexOf(input, (byte)'\n');
        if (split < 0)
        {
            return (Encoding.UTF8.GetString(input), false);
        }

        var signingInput = Base64Url.EncodeToString(input.AsSpan(0, split)) + "." + Base64Url.EncodeToString(input.AsSpan(split + 1));
        return (signingInput + "." + Base64Url.EncodeToString(sign(Encoding.ASCII.GetBytes(signingInput))), true);
    }
}

/// <summary>A clock that stands still, so one input always gives one result.</summary>
internal sealed class FixedClock : TimeProvider
{
    public static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    public override DateTimeOffset GetUtcNow() => Now;
}
