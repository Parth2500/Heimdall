using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;

namespace Heimdall.AspNetCore;

/// <summary>
/// The DPoP check of a resource server (RFC 9449, sections 4.3 and 7.1). The rules are those of the server (D25, D28).
/// </summary>
internal sealed class DpopCheck(TimeProvider time)
{
    public const string Scheme = "DPoP ";

    private const int MaxProofLength = 4096;
    private const int MaxJtiLength = 256;
    private const int MinRsaBits = 2048;
    private const int MaxRsaBits = 4096;
    private const long WindowSeconds = 60;
    private static readonly string[] PrivateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

    // shortcut: the used proofs are in the memory of one server. An API on more servers needs a shared store.
    private readonly ConcurrentDictionary<string, long> _used = new();
    private long _nextPurge;

    /// <summary>The number of proofs in memory, for the tests.</summary>
    internal int UsedProofs => _used.Count;

    /// <summary>
    /// Returns why the request cannot use the token, or null when it can.
    /// </summary>
    /// <param name="request">The request that carries the token.</param>
    /// <param name="token">The access token, after its signature and claims passed.</param>
    /// <param name="confirmation">The <c>cnf</c> claim as JSON, or null for a token with no key.</param>
    public string? Refusal(HttpRequest request, string token, string? confirmation)
    {
        var authorization = request.Headers.Authorization.ToString();
        var dpop = authorization.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase);
        if (confirmation is null)
        {
            return dpop ? "The token has no key. Send it as a bearer token." : null;
        }

        if (!dpop || authorization[Scheme.Length..].Trim() != token)
        {
            return "The token is bound to a key. Send it with the DPoP scheme.";
        }

        var proofs = request.Headers["DPoP"];
        return proofs.Count == 1 && Accepts(request, proofs[0]!, token, confirmation) ? null : "The DPoP proof is not valid.";
    }

    private bool Accepts(HttpRequest request, string proof, string token, string confirmation)
    {
        try
        {
            var parts = proof.Split('.');
            if (proof.Length > MaxProofLength || parts.Length != 3)
            {
                return false;
            }

            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            var h = header.RootElement;
            var p = payload.RootElement;
            var type = Text(h, "typ");
            if (!("dpop+jwt".Equals(type, StringComparison.OrdinalIgnoreCase) || "application/dpop+jwt".Equals(type, StringComparison.OrdinalIgnoreCase))
                || h.TryGetProperty("crit", out _)
                || !h.TryGetProperty("jwk", out var jwk)
                || PrivateMembers.Any(member => jwk.TryGetProperty(member, out _)))
            {
                return false;
            }

            var data = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            var thumbprint = Verify(Text(h, "alg"), jwk, data, Base64Url.DecodeFromChars(parts[2]));
            using var cnf = JsonDocument.Parse(confirmation);
            if (thumbprint is null || thumbprint != Text(cnf.RootElement, "jkt"))
            {
                return false;
            }

            var now = time.GetUtcNow().ToUnixTimeSeconds();
            var jti = Text(p, "jti");
            if (jti is null or "" || jti.Length > MaxJtiLength
                || Text(p, "htm") != request.Method
                || !SameUrl(Text(p, "htu"), request)
                || !p.TryGetProperty("iat", out var iat) || !(Math.Abs(now - iat.GetDouble()) <= WindowSeconds)
                || Text(p, "ath") != Hash(token))
            {
                return false;
            }

            // Last, so that only a proof that passed everything takes a place.
            Purge(now);
            return _used.TryAdd(Hash(thumbprint + " " + jti), now + (2 * WindowSeconds));
        }
        catch (Exception e) when (e is FormatException or JsonException or CryptographicException or InvalidOperationException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>The RFC 7638 thumbprint of the key when the signature verifies, or null.</summary>
    private static string? Verify(string? algorithm, JsonElement jwk, byte[] data, byte[] signature)
    {
        // The algorithm comes from this list. A key never chooses it.
        if (algorithm == "ES256" && Text(jwk, "kty") == "EC" && Text(jwk, "crv") == "P-256"
            && Text(jwk, "x") is { Length: 43 } x && Text(jwk, "y") is { Length: 43 } y)
        {
            var point = new ECPoint { X = Base64Url.DecodeFromChars(x), Y = Base64Url.DecodeFromChars(y) };
            using var ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = point });
            return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
                ? Hash($$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{y}}"}""")
                : null;
        }

        if (algorithm == "RS256" && Text(jwk, "kty") == "RSA" && Text(jwk, "n") is { } n && Text(jwk, "e") is { } e)
        {
            var modulus = Base64Url.DecodeFromChars(n);
            if (modulus.Length * 8 is < MinRsaBits or > MaxRsaBits || modulus[0] == 0)
            {
                return null;
            }

            using var rsa = RSA.Create(new RSAParameters { Modulus = modulus, Exponent = Base64Url.DecodeFromChars(e) });
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                ? Hash($$"""{"e":"{{JsonEncodedText.Encode(e)}}","kty":"RSA","n":"{{JsonEncodedText.Encode(n)}}"}""")
                : null;
        }

        return null;
    }

    private static bool SameUrl(string? htu, HttpRequest request)
    {
        if (!Uri.TryCreate(htu, UriKind.Absolute, out var proof) || proof.UserInfo.Length > 0)
        {
            return false;
        }

        var actual = new Uri(UriHelper.BuildAbsolute(request.Scheme, request.Host, request.PathBase, request.Path));
        const UriComponents Parts = UriComponents.SchemeAndServer | UriComponents.Path;
        return proof.GetComponents(Parts, UriFormat.UriEscaped) == actual.GetComponents(Parts, UriFormat.UriEscaped);
    }

    private void Purge(long now)
    {
        if (now < Interlocked.Read(ref _nextPurge))
        {
            return;
        }

        Interlocked.Exchange(ref _nextPurge, now + WindowSeconds);
        foreach (var entry in _used.Where(entry => entry.Value < now))
        {
            _used.TryRemove(entry);
        }
    }

    private static string Hash(string value) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static string? Text(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
