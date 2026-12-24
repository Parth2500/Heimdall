using System.Text;
using System.Text.Json;
using Heimdall.Domain.Common;
using Heimdall.Infrastructure.Keys;

namespace Heimdall.Fuzz.Targets;

/// <summary><c>PublicJwk</c>. The input is the algorithm, a line feed, and the JWK.</summary>
internal sealed class PublicJwkTarget : IFuzzTarget
{
    private static readonly byte[] Data = "data"u8.ToArray();
    private static readonly byte[][] Signatures = [[], new byte[64], new byte[256], new byte[512]];

    public void Run(byte[] input)
    {
        var split = Array.IndexOf(input, (byte)'\n');
        if (split < 0)
        {
            return;
        }

        // The callers read the JWK from a token part, so the same decoder makes the element here.
        using var document = Jws.DecodeJson(System.Buffers.Text.Base64Url.EncodeToString(input.AsSpan(split + 1)));
        if (document is not { RootElement.ValueKind: JsonValueKind.Object })
        {
            return;
        }

        if (PublicJwk.Read(document.RootElement, Encoding.UTF8.GetString(input.AsSpan(0, split))) is not { } key)
        {
            return;
        }

        Rules.Require(KeyThumbprint.IsValid(key.Thumbprint), "a key has a thumbprint");
        foreach (var signature in Signatures)
        {
            _ = key.Verify(Data, signature);
        }
    }
}
