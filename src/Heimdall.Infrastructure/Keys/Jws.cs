using System.Buffers.Text;
using System.Text.Json;
using System.Text.Unicode;

namespace Heimdall.Infrastructure.Keys;

/// <summary>
/// Strict decoding of JWS parts (RFC 7515) for the validators of access tokens and DPoP proofs. Each method returns
/// null or false for bad input. None of them throws.
/// </summary>
internal static class Jws
{
    private const int MaxDepth = 8;

    public static bool IsString(JsonElement element, string name, out string value)
    {
        // Stryker disable once String : the caller reads value only when this method returns true.
        value = string.Empty;
        if (!element.TryGetProperty(name, out var property) || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        value = property.GetString()!;
        return value.Length > 0;
    }

    public static JsonDocument? DecodeJson(string segment)
    {
        // JSON text is UTF-8 (RFC 8259, section 8.1). The parser checks the bytes of a string only when the string is
        // read, and then it throws. This check refuses the token instead, before any value is read.
        var bytes = Decode(segment);
        if (bytes is null || !Utf8.IsValid(bytes))
        {
            return null;
        }

        try
        {
            // This read also enforces the depth limit.
            if (!HasOnlyWholeCharacters(bytes))
            {
                return null;
            }

            return JsonDocument.Parse(bytes);
        }
        // Stryker disable once Block : an empty catch also ends the method with null.
        catch (JsonException)
        {
            return null;
        }
    }

    // An escape can name half of a surrogate pair, such as "\ud800". The JSON grammar allows it (RFC 8259, section 8.2),
    // and the parser accepts it, but a read of that string throws. So every string with an escape is read once here.
    // Bad JSON throws JsonException, which the caller handles.
    private static bool HasOnlyWholeCharacters(byte[] json)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = MaxDepth });
        try
        {
            while (reader.Read())
            {
                if (reader.ValueIsEscaped)
                {
                    _ = reader.GetString();
                }
            }

            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    // Base64url with no padding (RFC 7515, section 2), or null. Any other character fails.
    public static byte[]? Decode(string segment)
    {
        // The decoder skips white space, so each character is checked here instead.
        if (segment.Length == 0 || !segment.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            return null;
        }

        try
        {
            return Base64Url.DecodeFromChars(segment);
        }
        // Stryker disable once Block : an empty catch also ends the method with null.
        catch (FormatException)
        {
            return null;
        }
    }
}
