using System.Globalization;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;

namespace Heimdall.Domain.Clients;

public enum ClientType
{
    Public,
    Confidential,
}

public enum TokenEndpointAuthMethod
{
    None,
    ClientSecretBasic,

    /// <summary>RFC 7523, section 2.2: a JWT that the client signs with its private key (D45).</summary>
    PrivateKeyJwt,
}

public enum GrantType
{
    AuthorizationCode,
    ClientCredentials,
    RefreshToken,
}

public enum ClientStatus
{
    /// <summary>Registered but not yet approved by an admin. A pending client cannot get tokens.</summary>
    Pending,
    Active,
    Disabled,
}

/// <summary>
/// A client application. The rules in this class protect every client from a weak configuration (D17).
/// </summary>
public sealed class Client
{
    // Not readonly: EF Core writes these fields when it loads a client.
    private List<GrantType> _allowedGrantTypes = [];
    private List<string> _allowedScopes = [];
    private List<string> _redirectUris = [];
    private List<string> _allowedAudiences = [];
    private List<string> _postLogoutRedirectUris = [];
    private List<string> _resourceAudiences = [];

#pragma warning disable CS8618 // EF Core sets the properties after it calls this constructor.
    private Client()
    {
    }
#pragma warning restore CS8618

    private Client(
        Guid id,
        Guid tenantId,
        string clientId,
        string name,
        ClientType type,
        List<GrantType> allowedGrantTypes,
        List<string> allowedScopes,
        List<string> redirectUris,
        List<string> allowedAudiences,
        bool requireConsent,
        ClientTokenOverrides overrides,
        DateTimeOffset createdAt,
        bool requireDpop)
    {
        _allowedAudiences = allowedAudiences;
        RequireDpop = requireDpop;
        Id = id;
        TenantId = tenantId;
        ClientId = clientId;
        Name = name;
        Type = type;
        TokenEndpointAuthMethod = type == ClientType.Public
            ? TokenEndpointAuthMethod.None
            : TokenEndpointAuthMethod.ClientSecretBasic;
        _allowedGrantTypes = allowedGrantTypes;
        _allowedScopes = allowedScopes;
        _redirectUris = redirectUris;
        RequireConsent = requireConsent;
        TokenOverrides = overrides;
        Status = ClientStatus.Pending;
        CreatedAt = createdAt;
    }

    public Guid Id { get; }

    public Guid TenantId { get; }

    /// <summary>The public identifier. It is unique within a tenant.</summary>
    public string ClientId { get; }

    public string Name { get; private set; }

    public ClientType Type { get; }

    /// <summary>
    /// Derived from <see cref="Type"/>: <c>none</c> for a public client, <c>client_secret_basic</c> for a confidential
    /// one. <see cref="UsePrivateKeyJwt"/> changes a confidential client to <c>private_key_jwt</c>. A client has exactly
    /// one method (D47).
    /// </summary>
    public TokenEndpointAuthMethod TokenEndpointAuthMethod { get; private set; }

    /// <summary>
    /// The public keys of a <c>private_key_jwt</c> client, as a JWK Set (RFC 7517, section 5), or null. Registered inline,
    /// so Heimdall never fetches keys from the client (D46).
    /// </summary>
    public string? Jwks { get; private set; }

    public IReadOnlyList<GrantType> AllowedGrantTypes => _allowedGrantTypes;

    public IReadOnlyList<string> AllowedScopes => _allowedScopes;

    public IReadOnlyList<string> RedirectUris => _redirectUris;

    /// <summary>The resource servers this client may get tokens for. Each one is a value for the <c>aud</c> claim (D22).</summary>
    public IReadOnlyList<string> AllowedAudiences => _allowedAudiences;

    /// <summary>
    /// Where Heimdall may send the browser after a sign-out (RP-Initiated Logout 1.0). Compared by exact match, with the
    /// same registration rules as redirect URIs (D32, RFC 9700).
    /// </summary>
    public IReadOnlyList<string> PostLogoutRedirectUris => _postLogoutRedirectUris;

    /// <summary>
    /// The client's server endpoint for a <c>logout_token</c> (Back-Channel Logout 1.0, D34), or null. Registered with the
    /// rules of a redirect URI (D35).
    /// </summary>
    public string? BackchannelLogoutUri { get; private set; }

    /// <summary>
    /// The audiences that this client serves as a resource server (D37). It may introspect access tokens for them. This is
    /// not <see cref="AllowedAudiences"/>, which names the audiences that the client may ask tokens for.
    /// </summary>
    public IReadOnlyList<string> ResourceAudiences => _resourceAudiences;

    public bool RequireConsent { get; private set; }

    /// <summary>
    /// RFC 9449, section 5.2 (<c>dpop_bound_access_tokens</c>): every token request of this client must carry a DPoP
    /// proof, so its tokens are always bound (D24).
    /// </summary>
    public bool RequireDpop { get; private set; }

    /// <summary>
    /// RFC 9126, section 6 (<c>require_pushed_authorization_requests</c>, D43): <c>/authorize</c> takes this client's
    /// requests only through PAR, so no authorization parameter travels in the browser's address.
    /// </summary>
    public bool RequirePushedAuthorizationRequests { get; private set; }

    public ClientTokenOverrides TokenOverrides { get; private set; }

    public ClientStatus Status { get; private set; }

    public DateTimeOffset CreatedAt { get; }

    /// <summary>A client can refresh only if it has the refresh_token grant.</summary>
    public bool RefreshEnabled => _allowedGrantTypes.Contains(GrantType.RefreshToken);

    public static Client Create(
        Guid id,
        Guid tenantId,
        string clientId,
        string name,
        ClientType type,
        IEnumerable<GrantType> allowedGrantTypes,
        IEnumerable<string> allowedScopes,
        IEnumerable<string> redirectUris,
        bool requireConsent,
        ClientTokenOverrides? overrides,
        DateTimeOffset now,
        IEnumerable<string>? allowedAudiences = null,
        bool requireDpop = false)
    {
        Guard.NotEmpty(id, nameof(id));
        Guard.NotEmpty(tenantId, nameof(tenantId));
        ArgumentNullException.ThrowIfNull(allowedGrantTypes);
        ArgumentNullException.ThrowIfNull(allowedScopes);
        ArgumentNullException.ThrowIfNull(redirectUris);

        var normalizedClientId = Guard.NotBlank(clientId, nameof(clientId));
        if (normalizedClientId.Any(char.IsWhiteSpace))
        {
            throw new DomainException("The client_id must not contain white space.");
        }

        var grants = allowedGrantTypes.Distinct().ToList();
        if (grants.Count == 0)
        {
            throw new DomainException("A client needs at least one grant type.");
        }

        // client_credentials has no user and no PKCE. The secret is the only defense (see /token, Spoofing).
        if (grants.Contains(GrantType.ClientCredentials) && type != ClientType.Confidential)
        {
            throw new DomainException("Only a confidential client can use the client_credentials grant.");
        }

        // A refresh token is only issued from a code redemption.
        if (grants.Contains(GrantType.RefreshToken) && !grants.Contains(GrantType.AuthorizationCode))
        {
            throw new DomainException("The refresh_token grant needs the authorization_code grant.");
        }

        var scopes = ScopeRules.Normalize(allowedScopes);

        var uris = redirectUris.Select(RedirectUriRules.Validate).Distinct(StringComparer.Ordinal).ToList();
        if (grants.Contains(GrantType.AuthorizationCode) && uris.Count == 0)
        {
            throw new DomainException("A client with the authorization_code grant needs a redirect URI.");
        }

        var audiences = (allowedAudiences ?? []).Select(AudienceRules.Validate).Distinct(StringComparer.Ordinal).ToList();
        if (grants.Contains(GrantType.ClientCredentials) && audiences.Count == 0)
        {
            // A client_credentials token is only useful at a resource server, so it must name one.
            throw new DomainException("A client with the client_credentials grant needs at least one audience.");
        }

        return new Client(
            id,
            tenantId,
            normalizedClientId,
            Guard.NotBlank(name, nameof(name)),
            type,
            grants,
            scopes,
            uris,
            audiences,
            requireConsent,
            overrides ?? ClientTokenOverrides.None,
            now,
            requireDpop);
    }

    /// <summary>
    /// Compares by exact string match. No normalization, no wildcards, no prefix match (RFC 9700). One exception (D78):
    /// a public client's loopback URI that is registered without a port matches any port.
    /// </summary>
    public bool IsRedirectUriAllowed(string? redirectUri) =>
        redirectUri is not null
        && (_redirectUris.Contains(redirectUri, StringComparer.Ordinal)
            || (Type == ClientType.Public && _redirectUris.Any(registered => RedirectUriRules.MatchesAnyLoopbackPort(registered, redirectUri))));

    /// <summary>
    /// D37: the client may see an access token at introspection when the token's audience is one that it serves, or the
    /// token was issued to it. Both compare by exact string.
    /// </summary>
    public bool MayIntrospect(string tokenAudience, string tokenClientId) =>
        _resourceAudiences.Contains(tokenAudience, StringComparer.Ordinal) || string.Equals(ClientId, tokenClientId, StringComparison.Ordinal);

    /// <summary>
    /// Sets the scopes that the client may ask for and the audiences of its tokens (D22). The development seed uses it
    /// for a client that an older seed registered.
    /// </summary>
    public void UpdateAccess(IEnumerable<string> scopes, IEnumerable<string> audiences)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(audiences);

        var values = audiences.Select(AudienceRules.Validate).Distinct(StringComparer.Ordinal).ToList();
        if (_allowedGrantTypes.Contains(GrantType.ClientCredentials) && values.Count == 0)
        {
            throw new DomainException("A client with the client_credentials grant needs at least one audience.");
        }

        _allowedScopes = ScopeRules.Normalize(scopes);
        _allowedAudiences = values;
    }

    /// <summary>
    /// Sets the audiences that the client serves (D37). Only a confidential client can have them, because only it can
    /// call introspection (D36). Each one meets the audience rules of D22.
    /// </summary>
    public void UpdateResourceAudiences(IEnumerable<string> audiences)
    {
        ArgumentNullException.ThrowIfNull(audiences);

        var values = audiences.Select(AudienceRules.Validate).Distinct(StringComparer.Ordinal).ToList();
        if (values.Count > 0 && Type != ClientType.Confidential)
        {
            throw new DomainException("Only a confidential client can serve audiences: introspection needs a client secret.");
        }

        _resourceAudiences = values;
    }

    /// <summary>
    /// Makes this client authenticate with <c>private_key_jwt</c> and its registered public keys (D45 to D47). A new
    /// call replaces the keys, for a rotation. Secrets of the client no longer work.
    /// </summary>
    public void UsePrivateKeyJwt(string jwks)
    {
        if (Type != ClientType.Confidential)
        {
            throw new DomainException("Only a confidential client can use private_key_jwt.");
        }

        Jwks = ClientJwksRules.Validate(jwks);
        TokenEndpointAuthMethod = TokenEndpointAuthMethod.PrivateKeyJwt;
    }

    /// <summary>Exact string match against the registered list, as for redirect URIs (D32).</summary>
    public bool IsPostLogoutRedirectUriAllowed(string? uri) =>
        uri is not null && _postLogoutRedirectUris.Contains(uri, StringComparer.Ordinal);

    /// <summary>
    /// Sets the sign-out URIs (D32, D35). Each one must meet the redirect URI rules: absolute, https (http only for a
    /// loopback address), no fragment, no user information, no wildcard.
    /// </summary>
    public void UpdateLogoutUris(IEnumerable<string> postLogoutRedirectUris, string? backchannelLogoutUri)
    {
        ArgumentNullException.ThrowIfNull(postLogoutRedirectUris);

        var uris = postLogoutRedirectUris.Select(RedirectUriRules.Validate).Distinct(StringComparer.Ordinal).ToList();
        var backchannel = backchannelLogoutUri is null ? null : RedirectUriRules.Validate(backchannelLogoutUri);

        _postLogoutRedirectUris = uris;
        BackchannelLogoutUri = backchannel;
    }

    public bool IsGrantAllowed(GrantType grantType) => _allowedGrantTypes.Contains(grantType);

    /// <summary>
    /// The origins from which a browser may read this client's responses at <c>/token</c>, <c>/revoke</c>, and
    /// <c>/userinfo</c> (D23). Only an active public client has them. A confidential client keeps its secret on a
    /// server, so its pages never call these endpoints. Each origin comes from an <c>https</c> redirect URI. A loopback
    /// <c>http</c> URI belongs to a native app, which needs no CORS.
    /// </summary>
    /// <remarks>The format is the browser's serialization (RFC 6454): lowercase scheme and host, no default port.</remarks>
    public IReadOnlyList<string> BrowserOrigins()
    {
        if (Type != ClientType.Public || Status != ClientStatus.Active)
        {
            return [];
        }

        return _redirectUris
            .Select(value => new Uri(value))
            .Where(uri => uri.Scheme == Uri.UriSchemeHttps)
            .Select(uri => uri.IsDefaultPort
                ? $"{uri.Scheme}://{uri.IdnHost}"
                : string.Create(CultureInfo.InvariantCulture, $"{uri.Scheme}://{uri.IdnHost}:{uri.Port}"))
            .Distinct(StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>
    /// Chooses the <c>aud</c> value for a token (RFC 8707, D22). A requested resource must match an allowed
    /// audience exactly. With no request, the only allowed audience is the default. Returns null when no
    /// audience fits; the caller then returns <c>invalid_target</c>.
    /// </summary>
    public string? ResolveAudience(string? requestedResource)
    {
        if (requestedResource is null)
        {
            return _allowedAudiences.Count == 1 ? _allowedAudiences[0] : null;
        }

        return _allowedAudiences.Contains(requestedResource, StringComparer.Ordinal) ? requestedResource : null;
    }

    /// <summary>
    /// Chooses the <c>aud</c> value for a token that a user's grant issues (D22). Every such token may name the tenant's
    /// userinfo endpoint, because the user's sign-in allows the client to read the user's claims there. A client with
    /// no registered audience gets the userinfo endpoint as its default. Other rules are those of
    /// <see cref="ResolveAudience"/>.
    /// </summary>
    /// <param name="userInfoAudience">The tenant's userinfo endpoint URL.</param>
    public string? ResolveUserAudience(string? requestedResource, string userInfoAudience)
    {
        Guard.NotBlank(userInfoAudience, nameof(userInfoAudience));

        if (requestedResource is null)
        {
            return _allowedAudiences.Count == 0 ? userInfoAudience : ResolveAudience(null);
        }

        return string.Equals(requestedResource, userInfoAudience, StringComparison.Ordinal)
            ? userInfoAudience
            : ResolveAudience(requestedResource);
    }

    /// <summary>Returns the scopes that the client may receive from the requested ones.</summary>
    public IReadOnlyList<string> FilterAllowedScopes(IEnumerable<string> requested) =>
        requested.Where(s => _allowedScopes.Contains(s, StringComparer.Ordinal)).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>Uses the client value when it exists, and the tenant value if not (D15).</summary>
    public TokenLifetimes ResolveLifetimes(TenantSettings tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);

        var lifetimes = new TokenLifetimes(
            TokenOverrides.AccessToken ?? tenant.AccessToken,
            TokenOverrides.RefreshIdle ?? tenant.RefreshIdle,
            TokenOverrides.RefreshAbsolute ?? tenant.RefreshAbsolute);

        if (lifetimes.RefreshIdle > lifetimes.RefreshAbsolute)
        {
            throw new DomainException("The refresh idle timeout must not be longer than the absolute lifetime.");
        }

        return lifetimes;
    }

    public void UpdateTokenOverrides(ClientTokenOverrides overrides)
    {
        ArgumentNullException.ThrowIfNull(overrides);
        TokenOverrides = overrides;
    }

    /// <summary>Turns the PAR requirement on or off (D43).</summary>
    public void RequirePushedRequests(bool required) => RequirePushedAuthorizationRequests = required;

    public void Approve()
    {
        if (Status == ClientStatus.Pending)
        {
            Status = ClientStatus.Active;
        }
    }

    public void Disable() => Status = ClientStatus.Disabled;
}
