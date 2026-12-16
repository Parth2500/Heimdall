using Heimdall.Api.Hosting;
using Heimdall.Application.Common;
using Heimdall.Application.Tokens;
using Heimdall.Infrastructure.Telemetry;

namespace Heimdall.Api.Endpoints;

/// <summary>
/// <c>POST /oauth/v1/token</c>: the <c>client_credentials</c>, <c>authorization_code</c>, and <c>refresh_token</c> grants.
/// Every check before the grant runs needs no database, so a malformed request is cheap to reject.
/// </summary>
/// <remarks>
/// These protocol checks are logged, not audited: an audit row is a database write. The grant audits every
/// rejection after it (threat model, /token, Repudiation). No log line here contains a parameter value (D7).
/// </remarks>
internal static partial class TokenEndpoint
{
    public const string Path = TokenEndpointAddress.Path;

    /// <summary>The request header that carries a DPoP proof (RFC 9449, section 4.1).</summary>
    public const string DpopHeader = "DPoP";

    public static async Task HandleAsync(
        HttpContext context,
        ClientCredentialsGrant clientCredentials,
        AuthorizationCodeGrant authorizationCode,
        RefreshTokenGrant refreshToken,
        HeimdallMetrics metrics,
        ClientRateLimiter limiter,
        ILoggerFactory loggers)
    {
        var logger = loggers.CreateLogger(typeof(TokenEndpoint));

        // First, before the body is read: an IP that used its failure budget costs nothing more.
        if (limiter.IsIpBlocked(context))
        {
            metrics.TokenRequest(null, "rate_limited");
            await RateLimits.WriteRejectedAsync(context, limiter.FailureWindow).ConfigureAwait(false);
            return;
        }

        var parsed = await OAuthFormReader.ReadAsync(context).ConfigureAwait(false);
        if (parsed.Error is null && string.IsNullOrEmpty(parsed.Form!["grant_type"]))
        {
            parsed = OAuthForm.Fail(OAuthError.InvalidRequest("grant_type missing"));
        }

        // RFC 9449, section 4.3: at most one DPoP header. Two would make the request ambiguous.
        var dpopHeaders = context.Request.Headers[DpopHeader];
        if (parsed.Error is null && dpopHeaders.Count > 1)
        {
            parsed = OAuthForm.Fail(OAuthError.InvalidDpopProof("repeated DPoP header"));
        }

        var dpopProof = dpopHeaders.Count == 1 ? dpopHeaders[0] ?? string.Empty : null;

        if (parsed.Error is { } error)
        {
            metrics.TokenRequest(parsed.Form?["grant_type"].ToString(), error.Code);
            limiter.RecordFailure(context);
            LogRejected(logger, error.Code, error.AuditDetail);
            await OAuthResponses.WriteErrorAsync(context, error).ConfigureAwait(false);
            return;
        }

        var form = parsed.Form!;
        var requestContext = TenantResolutionMiddleware.GetRequestContext(context);
        // The budget for a client is for authenticated clients only. A public client's budget is for each of its users,
        // and the grant asks for it when it knows the user (#153).
        bool AdmitUser(Guid userId) => limiter.TryAcquireUserIssuance(requestContext.Tenant.Id, parsed.ClientId!, userId);
        if (parsed.HasCredential && limiter.IsClientBlocked(requestContext.Tenant.Id, parsed.ClientId))
        {
            metrics.TokenRequest(form["grant_type"].ToString(), "rate_limited");
            await RateLimits.WriteRejectedAsync(context, limiter.IssuanceWindow).ConfigureAwait(false);
            return;
        }

        Result<TokenResponse> result;
        switch (form["grant_type"].ToString())
        {
            case "client_credentials":
                result = await clientCredentials.HandleAsync(
                    requestContext,
                    new ClientCredentialsRequest(
                        parsed.ClientId,
                        parsed.ClientSecret,
                        OAuthFormReader.NullIfEmpty(form["scope"]),
                        OAuthFormReader.NullIfEmpty(form["resource"]),
                        dpopProof,
                        parsed.ClientAssertion),
                    context.RequestAborted).ConfigureAwait(false);
                break;

            case "authorization_code":
                result = await authorizationCode.HandleAsync(
                    requestContext,
                    new AuthorizationCodeRequest(
                        parsed.ClientId,
                        parsed.ClientSecret,
                        OAuthFormReader.NullIfEmpty(form["code"]),
                        OAuthFormReader.NullIfEmpty(form["code_verifier"]),
                        OAuthFormReader.NullIfEmpty(form["redirect_uri"]),
                        OAuthFormReader.NullIfEmpty(form["resource"]),
                        dpopProof,
                        parsed.ClientAssertion,
                        AdmitUser),
                    context.RequestAborted).ConfigureAwait(false);
                break;

            case "refresh_token":
                result = await refreshToken.HandleAsync(
                    requestContext,
                    new RefreshTokenRequest(
                        parsed.ClientId,
                        parsed.ClientSecret,
                        OAuthFormReader.NullIfEmpty(form["refresh_token"]),
                        OAuthFormReader.NullIfEmpty(form["scope"]),
                        OAuthFormReader.NullIfEmpty(form["resource"]),
                        dpopProof,
                        parsed.ClientAssertion,
                        AdmitUser),
                    context.RequestAborted).ConfigureAwait(false);
                break;

            default:
                var unsupported = OAuthError.UnsupportedGrantType("grant type not supported");
                metrics.TokenRequest(null, unsupported.Code);
                limiter.RecordFailure(context);
                LogRejected(logger, unsupported.Code, unsupported.AuditDetail);
                await OAuthResponses.WriteErrorAsync(context, unsupported).ConfigureAwait(false);
                return;
        }

        metrics.TokenRequest(
            form["grant_type"].ToString(),
            result.IsSuccess ? "success" : result.Error.Code == OAuthError.RateLimitedCode ? "rate_limited" : result.Error.Code);
        if (!result.IsSuccess)
        {
            // A refusal for the user's budget counts too, so a loop of refused requests ends at the address.
            limiter.RecordFailure(context);
        }
        else if (parsed.HasCredential)
        {
            // The grant authenticated the client, so ClientId is its real ID.
            limiter.RecordIssued(requestContext.Tenant.Id, parsed.ClientId!);
        }

        if (result.IsSuccess)
        {
            await OAuthResponses.WriteTokenAsync(context, result.Value).ConfigureAwait(false);
        }
        else if (result.Error.Code == OAuthError.RateLimitedCode)
        {
            await RateLimits.WriteRejectedAsync(context, limiter.UserIssuanceWindow).ConfigureAwait(false);
        }
        else
        {
            await OAuthResponses.WriteErrorAsync(context, result.Error).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Token request refused: {Error} ({Reason}).")]
    private static partial void LogRejected(ILogger logger, string error, string reason);
}
