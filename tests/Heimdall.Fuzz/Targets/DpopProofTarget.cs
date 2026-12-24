using Heimdall.Application.Dpop;
using Heimdall.Domain.Common;
using Heimdall.Infrastructure.Dpop;

namespace Heimdall.Fuzz.Targets;

/// <summary><c>DpopProofValidator</c>, at <c>/token</c> and at <c>/userinfo</c> (with an access token).</summary>
internal sealed class DpopProofTarget : IFuzzTarget
{
    private static readonly DpopRequest TokenRequest = new("POST", new Uri("https://acme.example.com/oauth/v1/token"));
    private static readonly DpopRequest UserInfoRequest = new("GET", new Uri("https://acme.example.com/oauth/v1/userinfo"), "access-token");

    private readonly DpopProofValidator _validator = new(new FixedClock());

    public void Run(byte[] input)
    {
        var (proof, _) = FuzzKeys.ToToken(input, FuzzKeys.SignEc);

        foreach (var request in (DpopRequest[])[TokenRequest, UserInfoRequest])
        {
            var result = _validator.Validate(proof, request);
            if (result.IsSuccess)
            {
                Rules.Require(KeyThumbprint.IsValid(result.Value.KeyThumbprint), "an accepted proof names its key");
                Rules.Require(result.Value.Jti.Length is > 0 and <= 256, "an accepted proof has a jti inside the limit");
                Rules.Require((result.Value.IssuedAt - FixedClock.Now).Duration() <= TimeSpan.FromSeconds(61), "an accepted proof is recent");
            }
        }
    }
}
