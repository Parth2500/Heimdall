using System.Globalization;
using Heimdall.Domain.Common;

namespace Heimdall.Domain.Clients;

internal static class RedirectUriRules
{
    private static readonly string[] LoopbackOrigins = ["http://127.0.0.1", "http://[::1]"];

    /// <summary>
    /// D78 (RFC 8252, section 7.3): the requested URI is the registered loopback URI with a port added. This compares
    /// strings on purpose: <see cref="Uri"/> turns forms such as <c>127.1</c> into <c>127.0.0.1</c>.
    /// </summary>
    public static bool MatchesAnyLoopbackPort(string registered, string requested)
    {
        foreach (var origin in LoopbackOrigins)
        {
            if (!registered.StartsWith(origin, StringComparison.Ordinal) || !requested.StartsWith(origin + ":", StringComparison.Ordinal))
            {
                continue;
            }

            // A registered port, or a longer host such as 127.0.0.10, leaves something else here.
            var rest = registered.AsSpan(origin.Length);
            if (rest.Length > 0 && rest[0] is not ('/' or '?'))
            {
                return false;
            }

            var after = requested.AsSpan(origin.Length + 1);
            var digits = after.IndexOfAnyExceptInRange('0', '9');
            digits = digits < 0 ? after.Length : digits;

            return digits is >= 1 and <= 5
                && int.Parse(after[..digits], CultureInfo.InvariantCulture) is >= 1 and <= 65535
                && after[digits..].SequenceEqual(rest);
        }

        return false;
    }

    /// <summary>
    /// Checks a redirect URI at registration time (RFC 9700, OAuth 2.1). Returns the URI unchanged,
    /// because later matching is by exact string.
    /// </summary>
    public static string Validate(string redirectUri)
    {
        var value = Guard.NotBlank(redirectUri, "redirect URI");

        if (value.Contains('*', StringComparison.Ordinal))
        {
            throw new DomainException("A redirect URI must not contain a wildcard.");
        }

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            throw new DomainException("A redirect URI must be an absolute URI.");
        }

        if (uri.Fragment.Length > 0)
        {
            throw new DomainException("A redirect URI must not contain a fragment.");
        }

        if (uri.UserInfo.Length > 0)
        {
            throw new DomainException("A redirect URI must not contain user information.");
        }

        var isHttps = uri.Scheme == Uri.UriSchemeHttps;
        var isLoopbackHttp = uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback;
        if (!isHttps && !isLoopbackHttp)
        {
            throw new DomainException("A redirect URI must use https. Plain http is allowed only for a loopback address.");
        }

        return value;
    }
}
