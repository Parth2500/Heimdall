using System.Security.Cryptography;
using Heimdall.Application.Keys;
using Heimdall.Infrastructure.Keys;

namespace Heimdall.Fuzz.Targets;

/// <summary>
/// The JWT parse path: the <c>Jws</c> helpers, <c>TenantJwsVerifier</c>, and the validators of access tokens and of
/// <c>id_token_hint</c>.
/// </summary>
internal sealed class JwtTarget : IFuzzTarget
{
    private static readonly Guid Tenant = Guid.Parse("0197a3a0-0000-7000-8000-000000000001");

    private readonly AccessTokenValidator _accessTokens;
    private readonly IdTokenHintValidator _hints;

    public JwtTarget()
    {
        var (n, e) = FuzzKeys.RsaPublic();
        var keys = new OneKey(new RsaPublicJwk("k1", n, e));
        _accessTokens = new AccessTokenValidator(keys);
        _hints = new IdTokenHintValidator(keys);
    }

    public void Run(byte[] input)
    {
        var (token, signed) = FuzzKeys.ToToken(input, data => FuzzKeys.SignRsa(data, RSASignaturePadding.Pkcs1));

        var accessToken = _accessTokens.ValidateAsync(Tenant, token, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        var hint = _hints.ValidateAsync(Tenant, token, CancellationToken.None).AsTask().GetAwaiter().GetResult();

        Rules.Require(signed || (accessToken is null && hint is null), "a token that the tenant did not sign is refused");
        Rules.Require(accessToken is null || hint is null, "one token is not an access token and an ID token");
    }

    private sealed class OneKey(RsaPublicJwk key) : ISigningKeyCache
    {
        public ValueTask<ActiveSigningKey?> GetActiveKeyAsync(Guid tenantId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask<IReadOnlyList<RsaPublicJwk>> GetPublishedKeysAsync(Guid tenantId, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<RsaPublicJwk>>([key]);

        public ValueTask<IReadOnlyList<RsaPublicJwk>> GetPublishedKeysOrLastGoodAsync(Guid tenantId, CancellationToken cancellationToken) =>
            GetPublishedKeysAsync(tenantId, cancellationToken);

        public void Invalidate(Guid tenantId)
        {
        }
    }
}
