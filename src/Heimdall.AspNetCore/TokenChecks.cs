using Microsoft.IdentityModel.Tokens;

namespace Heimdall.AspNetCore;

/// <summary>The checks that the access token and the ID token share.</summary>
internal static class TokenChecks
{
    /// <summary>The <c>max-age</c> that Heimdall sends with its JWKS. The default of the handlers is 12 hours.</summary>
    public static readonly TimeSpan KeyRefresh = TimeSpan.FromMinutes(10);

    /// <summary>
    /// New parameters with the package's checks. <see cref="TokenValidationParameters"/> has a delegate or a key property
    /// for almost every check, and each one replaces the check. So the package copies the few members that are not a
    /// check, and drops the rest. A member that a later version of the library adds is dropped too.
    /// </summary>
    public static TokenValidationParameters For(TokenValidationParameters caller, string issuer, string audience)
    {
        var checks = new TokenValidationParameters
        {
            NameClaimType = caller.NameClaimType,
            NameClaimTypeRetriever = caller.NameClaimTypeRetriever,
            RoleClaimType = caller.RoleClaimType,
            RoleClaimTypeRetriever = caller.RoleClaimTypeRetriever,
            SaveSigninToken = caller.SaveSigninToken,

            ValidateIssuer = true,
            ValidIssuer = issuer,

            // Without this, the library also accepts the issuer that the metadata names.
            IssuerValidator = (found, _, _) => string.Equals(found, issuer, StringComparison.Ordinal)
                ? found
                : throw new SecurityTokenInvalidIssuerException("The issuer is not the Heimdall tenant.") { InvalidIssuer = found },
            ValidateAudience = true,
            ValidAudience = audience,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromMinutes(5),
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        };

        // The setter refuses null, which is the default.
        if (caller.AuthenticationType is { } type)
        {
            checks.AuthenticationType = type;
        }

        return checks;
    }
}
