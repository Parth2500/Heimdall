using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Heimdall.Application.Registration;

/// <summary>The six-digit codes of every email challenge (D57, D58).</summary>
internal static class EmailCodes
{
    public static string New() => RandomNumberGenerator.GetInt32(1_000_000).ToString("D6", CultureInfo.InvariantCulture);

    public static bool IsSixDigits(string? code) => code is { Length: 6 } && code.All(char.IsAsciiDigit);

    /// <summary>D58: an HMAC with a key outside the database, over the tenant, the challenge, and the code.</summary>
    public static byte[] Hmac(byte[] key, Guid tenantId, Guid challengeId, string code) =>
        HMACSHA256.HashData(key, Encoding.UTF8.GetBytes($"{tenantId:N}:{challengeId:N}:{code}"));
}
