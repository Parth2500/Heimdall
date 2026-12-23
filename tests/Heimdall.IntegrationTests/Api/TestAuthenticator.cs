using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Heimdall.IntegrationTests.Api;

/// <summary>
/// A software authenticator with one ES256 key. It builds the answers of WebAuthn, so the server verifies real
/// signatures and real flags. The properties let a test build a bad answer.
/// </summary>
internal sealed class TestAuthenticator : IDisposable
{
    private const byte UserPresent = 0x01;
    private const byte UserVerified = 0x04;
    private const byte AttestedCredential = 0x40;

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] CredentialId { get; } = RandomNumberGenerator.GetBytes(32);

    public bool VerifiesUser { get; init; } = true;

    private byte[] _userHandle = [];

    public void Dispose() => _key.Dispose();

    /// <summary>The JSON that the page sends after <c>navigator.credentials.create</c>.</summary>
    public JsonElement Create(JsonElement options, string origin)
    {
        var clientData = ClientData("webauthn.create", options.GetProperty("challenge").GetString()!, origin);
        var rpId = options.GetProperty("rp").GetProperty("id").GetString()!;
        _userHandle = Base64Url.DecodeFromChars(options.GetProperty("user").GetProperty("id").GetString()!);

        var attestation = new CborWriter();
        attestation.WriteStartMap(3);
        attestation.WriteTextString("fmt");
        attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt");
        attestation.WriteStartMap(0);
        attestation.WriteEndMap();
        attestation.WriteTextString("authData");
        attestation.WriteByteString(AuthenticatorData(rpId, AttestedCredential, 0, AttestedData()));
        attestation.WriteEndMap();

        var id = Base64Url.EncodeToString(CredentialId);
        return JsonSerializer.SerializeToElement(new
        {
            id,
            rawId = id,
            type = "public-key",
            response = new
            {
                attestationObject = Base64Url.EncodeToString(attestation.Encode()),
                clientDataJSON = Base64Url.EncodeToString(clientData),
            },
            clientExtensionResults = new { },
        });
    }

    /// <summary>The JSON that the page sends after <c>navigator.credentials.get</c>.</summary>
    public JsonElement Get(JsonElement options, string origin, uint counter = 0, byte[]? userHandle = null)
    {
        var clientData = ClientData("webauthn.get", options.GetProperty("challenge").GetString()!, origin);
        var data = AuthenticatorData(options.GetProperty("rpId").GetString()!, 0, counter, []);
        byte[] signed = [.. data, .. SHA256.HashData(clientData)];

        var id = Base64Url.EncodeToString(CredentialId);
        return JsonSerializer.SerializeToElement(new
        {
            id,
            rawId = id,
            type = "public-key",
            response = new
            {
                authenticatorData = Base64Url.EncodeToString(data),
                clientDataJSON = Base64Url.EncodeToString(clientData),
                signature = Base64Url.EncodeToString(_key.SignData(signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)),
                userHandle = Base64Url.EncodeToString(userHandle ?? _userHandle),
            },
            clientExtensionResults = new { },
        });
    }

    private static byte[] ClientData(string type, string challenge, string origin) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { type, challenge, origin, crossOrigin = false }));

    private byte[] AuthenticatorData(string rpId, byte extraFlags, uint counter, byte[] tail)
    {
        var flags = (byte)(UserPresent | extraFlags | (VerifiesUser ? UserVerified : 0));
        var data = new byte[37 + tail.Length];
        SHA256.HashData(Encoding.UTF8.GetBytes(rpId), data);
        data[32] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(33), counter);
        tail.CopyTo(data.AsSpan(37));
        return data;
    }

    /// <summary>A zero AAGUID, the credential ID, and the public key as a COSE_Key (RFC 9053).</summary>
    private byte[] AttestedData()
    {
        var point = _key.ExportParameters(false).Q;
        var key = new CborWriter(CborConformanceMode.Ctap2Canonical);
        key.WriteStartMap(5);
        key.WriteInt32(1);
        key.WriteInt32(2); // kty: EC2
        key.WriteInt32(3);
        key.WriteInt32(-7); // alg: ES256
        key.WriteInt32(-1);
        key.WriteInt32(1); // crv: P-256
        key.WriteInt32(-2);
        key.WriteByteString(point.X!);
        key.WriteInt32(-3);
        key.WriteByteString(point.Y!);
        key.WriteEndMap();

        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)CredentialId.Length);
        return [.. new byte[16], .. length, .. CredentialId, .. key.Encode()];
    }
}
