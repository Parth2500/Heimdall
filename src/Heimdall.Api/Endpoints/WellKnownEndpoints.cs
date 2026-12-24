using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Heimdall.Api.Hosting;
using Heimdall.Application.Clients;
using Heimdall.Application.Dpop;
using Heimdall.Application.Keys;
using Heimdall.Application.UserInfo;
using Heimdall.Domain.Keys;
using Microsoft.Net.Http.Headers;

namespace Heimdall.Api.Endpoints;

/// <summary>
/// Discovery and JWKS. Resource servers read these often, so both come from memory, never from one database read
/// for each request. A CDN or proxy in front can cache them for <c>max-age</c>.
/// </summary>
internal static class WellKnownEndpoints
{
    public const string DiscoveryPath = "/.well-known/openid-configuration";
    public const string JwksPath = "/.well-known/jwks.json";

    private static readonly JsonSerializerOptions Json = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    /// <summary>
    /// Lists only what Heimdall supports today, so a client never relies on a capability that does not exist.
    /// </summary>
    public static Task DiscoveryAsync(HttpContext context, SigningKeyOptions keyOptions)
    {
        var issuer = TenantResolutionMiddleware.GetRequestContext(context).Issuer;
        var document = new DiscoveryDocument(
            issuer,
            issuer + AuthorizeEndpoint.Path,
            issuer + TokenEndpoint.Path,
            issuer + JwksPath,
            issuer + UserInfoEndpoint.Path,
            issuer + RevokeEndpoint.Path,
            ["code"],
            ["query"],
            ["authorization_code", "refresh_token", "client_credentials"],
            // D45: a confidential client has one of the two methods. A public client has none.
            ["client_secret_basic", "private_key_jwt", "none"],
            ["client_secret_basic", "private_key_jwt", "none"],
            ["S256"],
            ["public"],
            // D8 and D56: the algorithm of every signing key. One constant, so a new algorithm changes one place.
            [SigningKey.Algorithm],
            AuthorizationResponseIssParameterSupported: true,
            // RFC 9449, section 5.1: the proof algorithms that /token and /userinfo accept (D25).
            DpopSigningAlgValuesSupported: [.. DpopAlgorithms.Supported],
            // RP-Initiated Logout 1.0, section 3 (D30).
            EndSessionEndpoint: issuer + LogoutEndpoint.Path,
            // Front-Channel Logout is out of scope: browsers block third-party cookies in iframes.
            FrontchannelLogoutSupported: false,
            // Back-Channel Logout 1.0, section 2.1: every logout token carries sid (D34).
            BackchannelLogoutSupported: true,
            BackchannelLogoutSessionSupported: true,
            // RFC 8414, section 2: the introspection endpoint and its one client method (D36).
            IntrospectionEndpoint: issuer + Endpoints.IntrospectionEndpoint.Path,
            IntrospectionEndpointAuthMethodsSupported: ["client_secret_basic", "private_key_jwt"],
            // RFC 8414, section 2: required with private_key_jwt. The same algorithms at each endpoint (D48).
            TokenEndpointAuthSigningAlgValuesSupported: [.. ClientAssertionTypes.SupportedAlgorithms],
            RevocationEndpointAuthSigningAlgValuesSupported: [.. ClientAssertionTypes.SupportedAlgorithms],
            IntrospectionEndpointAuthSigningAlgValuesSupported: [.. ClientAssertionTypes.SupportedAlgorithms],
            // RFC 9126, section 5. A client can require PAR for itself (D43). The server does not require it of all.
            PushedAuthorizationRequestEndpoint: issuer + PushedAuthorizationEndpoint.Path,
            RequirePushedAuthorizationRequests: false,
            // OpenID Connect Discovery 1.0, section 3 (RECOMMENDED): the scopes and claims that Heimdall itself knows. A
            // client's own API scopes are in its registration, not here, because they differ for each client.
            ScopesSupported: ["openid", "profile", "email", "offline_access"],
            ClaimsSupported: ["sub", "iss", "aud", "exp", "iat", "auth_time", "amr", "nonce", "sid", "name", "email", "email_verified"]);

        return WriteCacheableAsync(context, JsonSerializer.SerializeToUtf8Bytes(document, Json), keyOptions.JwksCacheLifetime);
    }

    /// <summary>
    /// The tenant's published keys: pending, active, and retired before removal. Each entry has only public members
    /// (<see cref="RsaPublicJwk"/>). During a database outage it keeps the last good keys (D95), so resource servers can
    /// still check the tokens that they receive.
    /// </summary>
    public static async Task JwksAsync(HttpContext context, ISigningKeyCache keys, SigningKeyOptions keyOptions)
    {
        var tenantId = TenantResolutionMiddleware.GetRequestContext(context).Tenant.Id;
        var published = await keys.GetPublishedKeysOrLastGoodAsync(tenantId, context.RequestAborted).ConfigureAwait(false);
        var body = JsonSerializer.SerializeToUtf8Bytes(new JwkSet(published), Json);
        await WriteCacheableAsync(context, body, keyOptions.JwksCacheLifetime).ConfigureAwait(false);
    }

    private static async Task WriteCacheableAsync(HttpContext context, byte[] body, TimeSpan maxAge)
    {
        // A strong ETag from the body. A resource server that sends it back gets 304 and no body.
        var etag = "\"" + Base64Url.EncodeToString(SHA256.HashData(body).AsSpan(0, 16)) + "\"";
        var headers = context.Response.Headers;
        headers.CacheControl = "public, max-age=" + ((long)maxAge.TotalSeconds).ToString(CultureInfo.InvariantCulture);
        headers.ETag = etag;

        if (context.Request.Headers.IfNoneMatch.Any(value => value is not null && value.Split(',').Any(tag => tag.Trim() == etag)))
        {
            context.Response.StatusCode = StatusCodes.Status304NotModified;
            return;
        }

        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/json";
        context.Response.ContentLength = body.Length;
        await context.Response.Body.WriteAsync(body, context.RequestAborted).ConfigureAwait(false);
    }

    private sealed record DiscoveryDocument(
        [property: JsonPropertyName("issuer")] string Issuer,
        [property: JsonPropertyName("authorization_endpoint")] string AuthorizationEndpoint,
        [property: JsonPropertyName("token_endpoint")] string TokenEndpoint,
        [property: JsonPropertyName("jwks_uri")] string JwksUri,
        [property: JsonPropertyName("userinfo_endpoint")] string UserInfoEndpoint,
        [property: JsonPropertyName("revocation_endpoint")] string RevocationEndpoint,
        [property: JsonPropertyName("response_types_supported")] string[] ResponseTypesSupported,
        [property: JsonPropertyName("response_modes_supported")] string[] ResponseModesSupported,
        [property: JsonPropertyName("grant_types_supported")] string[] GrantTypesSupported,
        [property: JsonPropertyName("token_endpoint_auth_methods_supported")] string[] TokenEndpointAuthMethodsSupported,
        [property: JsonPropertyName("revocation_endpoint_auth_methods_supported")] string[] RevocationEndpointAuthMethodsSupported,
        [property: JsonPropertyName("code_challenge_methods_supported")] string[] CodeChallengeMethodsSupported,
        [property: JsonPropertyName("subject_types_supported")] string[] SubjectTypesSupported,
        [property: JsonPropertyName("id_token_signing_alg_values_supported")] string[] IdTokenSigningAlgValuesSupported,
        [property: JsonPropertyName("authorization_response_iss_parameter_supported")] bool AuthorizationResponseIssParameterSupported,
        [property: JsonPropertyName("dpop_signing_alg_values_supported")] string[] DpopSigningAlgValuesSupported,
        [property: JsonPropertyName("end_session_endpoint")] string EndSessionEndpoint,
        [property: JsonPropertyName("frontchannel_logout_supported")] bool FrontchannelLogoutSupported,
        [property: JsonPropertyName("backchannel_logout_supported")] bool BackchannelLogoutSupported,
        [property: JsonPropertyName("backchannel_logout_session_supported")] bool BackchannelLogoutSessionSupported,
        [property: JsonPropertyName("introspection_endpoint")] string IntrospectionEndpoint,
        [property: JsonPropertyName("introspection_endpoint_auth_methods_supported")] string[] IntrospectionEndpointAuthMethodsSupported,
        [property: JsonPropertyName("token_endpoint_auth_signing_alg_values_supported")] string[] TokenEndpointAuthSigningAlgValuesSupported,
        [property: JsonPropertyName("revocation_endpoint_auth_signing_alg_values_supported")] string[] RevocationEndpointAuthSigningAlgValuesSupported,
        [property: JsonPropertyName("introspection_endpoint_auth_signing_alg_values_supported")] string[] IntrospectionEndpointAuthSigningAlgValuesSupported,
        [property: JsonPropertyName("pushed_authorization_request_endpoint")] string PushedAuthorizationRequestEndpoint,
        [property: JsonPropertyName("require_pushed_authorization_requests")] bool RequirePushedAuthorizationRequests,
        [property: JsonPropertyName("scopes_supported")] string[] ScopesSupported,
        [property: JsonPropertyName("claims_supported")] string[] ClaimsSupported);

    private sealed record JwkSet([property: JsonPropertyName("keys")] IReadOnlyList<RsaPublicJwk> Keys);
}
