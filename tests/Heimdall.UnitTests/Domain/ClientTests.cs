using Heimdall.Domain.Clients;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tenants;

namespace Heimdall.UnitTests.Domain;

public class ClientTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 18, 12, 0, 0, TimeSpan.Zero);

    private static Client CreateClient(
        ClientType type = ClientType.Confidential,
        GrantType[]? grants = null,
        string[]? redirectUris = null,
        ClientTokenOverrides? overrides = null,
        string[]? audiences = null) =>
        Client.Create(
            Guid.CreateVersion7(),
            Guid.CreateVersion7(),
            "web-app",
            "Web app",
            type,
            grants ?? [GrantType.AuthorizationCode, GrantType.RefreshToken],
            ["openid", "profile"],
            redirectUris ?? ["https://app.example.com/callback"],
            requireConsent: true,
            overrides,
            Now,
            audiences);

    [Fact]
    public void Public_client_does_not_authenticate()
    {
        var client = CreateClient(ClientType.Public);

        Assert.Equal(TokenEndpointAuthMethod.None, client.TokenEndpointAuthMethod);
    }

    [Fact]
    public void Confidential_client_uses_client_secret_basic()
    {
        var client = CreateClient(ClientType.Confidential);

        Assert.Equal(TokenEndpointAuthMethod.ClientSecretBasic, client.TokenEndpointAuthMethod);
    }

    [Fact]
    public void New_client_is_pending_until_approved()
    {
        var client = CreateClient();
        Assert.Equal(ClientStatus.Pending, client.Status);

        client.Approve();

        Assert.Equal(ClientStatus.Active, client.Status);
    }

    [Fact]
    public void Approve_does_not_enable_a_disabled_client()
    {
        var client = CreateClient();
        client.Disable();

        client.Approve();

        Assert.Equal(ClientStatus.Disabled, client.Status);
    }

    [Fact]
    public void Public_client_cannot_use_client_credentials()
    {
        Assert.Throws<DomainException>(() =>
            CreateClient(ClientType.Public, grants: [GrantType.ClientCredentials], redirectUris: []));
    }

    [Fact]
    public void Refresh_grant_needs_authorization_code_grant()
    {
        Assert.Throws<DomainException>(() =>
            CreateClient(grants: [GrantType.ClientCredentials, GrantType.RefreshToken], redirectUris: []));
    }

    [Fact]
    public void Authorization_code_grant_needs_a_redirect_uri()
    {
        Assert.Throws<DomainException>(() => CreateClient(redirectUris: []));
    }

    [Fact]
    public void Client_credentials_client_needs_no_redirect_uri()
    {
        var client = CreateClient(grants: [GrantType.ClientCredentials], redirectUris: [], audiences: ["https://api.example.com"]);

        Assert.False(client.RefreshEnabled);
    }

    [Fact]
    public void Client_credentials_client_needs_an_audience()
    {
        Assert.Throws<DomainException>(() => CreateClient(grants: [GrantType.ClientCredentials], redirectUris: []));
    }

    [Theory]
    [InlineData("api.example.com")]
    [InlineData("http://api.example.com")]
    [InlineData("https://api.example.com/#x")]
    [InlineData("https://api.example.com/?tenant=1")]
    [InlineData("https://user@api.example.com")]
    public void Invalid_audience_is_rejected(string audience)
    {
        Assert.Throws<DomainException>(() => CreateClient(audiences: [audience]));
    }

    [Fact]
    public void Single_audience_is_the_default()
    {
        var client = CreateClient(audiences: ["https://api.example.com"]);

        Assert.Equal("https://api.example.com", client.ResolveAudience(null));
    }

    [Fact]
    public void Several_audiences_need_an_explicit_resource()
    {
        var client = CreateClient(audiences: ["https://billing.example.com", "https://orders.example.com"]);

        Assert.Null(client.ResolveAudience(null));
        Assert.Equal("https://orders.example.com", client.ResolveAudience("https://orders.example.com"));
    }

    private const string UserInfo = "https://acme.example.com/oauth/v1/userinfo";

    [Fact]
    public void User_grant_of_a_client_with_no_audience_defaults_to_userinfo()
    {
        var client = CreateClient();

        Assert.Equal(UserInfo, client.ResolveUserAudience(null, UserInfo));
        Assert.Null(client.ResolveAudience(null));
    }

    [Fact]
    public void User_grant_may_name_userinfo_but_keeps_the_registered_default()
    {
        var client = CreateClient(audiences: ["https://api.example.com"]);

        Assert.Equal("https://api.example.com", client.ResolveUserAudience(null, UserInfo));
        Assert.Equal(UserInfo, client.ResolveUserAudience(UserInfo, UserInfo));
        Assert.Equal("https://api.example.com", client.ResolveUserAudience("https://api.example.com", UserInfo));
        Assert.Null(client.ResolveUserAudience("https://evil.example.com", UserInfo));
        Assert.Null(client.ResolveUserAudience(UserInfo + "/", UserInfo));
    }

    [Theory]
    [InlineData("https://api.example.com/")]
    [InlineData("https://API.example.com")]
    [InlineData("https://evil.example.com")]
    public void Resource_must_match_an_audience_exactly(string resource)
    {
        var client = CreateClient(audiences: ["https://api.example.com"]);

        Assert.Null(client.ResolveAudience(resource));
    }

    [Theory]
    [InlineData("https://*.example.com/callback")]
    [InlineData("https://app.example.com/callback#fragment")]
    [InlineData("http://app.example.com/callback")]
    [InlineData("https://user:pass@app.example.com/callback")]
    [InlineData("/relative/callback")]
    [InlineData("not a uri")]
    public void Unsafe_redirect_uri_is_rejected(string uri)
    {
        Assert.Throws<DomainException>(() => CreateClient(redirectUris: [uri]));
    }

    [Theory]
    [InlineData("http://localhost:5173/callback")]
    [InlineData("http://127.0.0.1:8080/callback")]
    [InlineData("https://app.example.com/callback?tab=1")]
    public void Safe_redirect_uri_is_accepted(string uri)
    {
        var client = CreateClient(redirectUris: [uri]);

        Assert.True(client.IsRedirectUriAllowed(uri));
    }

    [Theory]
    [InlineData("https://app.example.com/callback/")]
    [InlineData("https://app.example.com/callback?x=1")]
    [InlineData("https://APP.example.com/callback")]
    [InlineData("https://app.example.com/callback/extra")]
    [InlineData("https://app.example.com.evil.test/callback")]
    [InlineData("")]
    [InlineData(null)]
    public void Redirect_uri_must_match_exactly(string? candidate)
    {
        var client = CreateClient();

        Assert.False(client.IsRedirectUriAllowed(candidate));
    }

    [Theory]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:51004/callback")]
    [InlineData("http://[::1]/callback?tab=1", "http://[::1]:1/callback?tab=1")]
    [InlineData("http://127.0.0.1", "http://127.0.0.1:65535")]
    [InlineData("http://127.0.0.1?x=1", "http://127.0.0.1:5000?x=1")]
    public void Public_client_loopback_redirect_uri_matches_any_port(string registered, string requested)
    {
        var client = CreateClient(ClientType.Public, redirectUris: [registered]);

        Assert.True(client.IsRedirectUriAllowed(requested));
    }

    [Theory]
    [InlineData("http://localhost/callback", "http://localhost:51004/callback")]
    [InlineData("http://127.0.0.1:8080/callback", "http://127.0.0.1:51004/callback")]
    [InlineData("http://127.0.0.10/callback", "http://127.0.0.10:51004/callback")]
    [InlineData("https://127.0.0.1/callback", "https://127.0.0.1:51004/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.1:51004/callback")]
    [InlineData("http://[::1]/callback", "http://[0:0:0:0:0:0:0:1]:51004/callback")]
    [InlineData("http://127.0.0.1/callback", "HTTP://127.0.0.1:51004/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:51004/other")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:51004/callback/")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:51004/callback?x=1")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:8080@evil.example/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:0/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:65536/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:000080/callback")]
    public void Loopback_port_rule_refuses_near_misses(string registered, string requested)
    {
        var client = CreateClient(ClientType.Public, redirectUris: [registered]);

        Assert.False(client.IsRedirectUriAllowed(requested));
    }

    [Fact]
    public void Confidential_client_keeps_the_exact_port()
    {
        var client = CreateClient(redirectUris: ["http://127.0.0.1/callback"]);

        Assert.False(client.IsRedirectUriAllowed("http://127.0.0.1:51004/callback"));
    }

    [Fact]
    public void Scope_with_white_space_is_rejected()
    {
        Assert.Throws<DomainException>(() =>
            Client.Create(
                Guid.CreateVersion7(),
                Guid.CreateVersion7(),
                "web-app",
                "Web app",
                ClientType.Confidential,
                [GrantType.ClientCredentials],
                ["read write"],
                [],
                requireConsent: false,
                overrides: null,
                Now));
    }

    [Fact]
    public void Requested_scopes_are_limited_to_allowed_scopes()
    {
        var client = CreateClient();

        var granted = client.FilterAllowedScopes(["openid", "admin", "profile", "openid"]);

        Assert.Equal(["openid", "profile"], granted);
    }

    [Fact]
    public void Lifetimes_fall_back_to_the_tenant_values()
    {
        var client = CreateClient();

        var lifetimes = client.ResolveLifetimes(TenantSettings.Default);

        Assert.Equal(TenantSettings.Default.AccessToken, lifetimes.AccessToken);
        Assert.Equal(TenantSettings.Default.RefreshIdle, lifetimes.RefreshIdle);
        Assert.Equal(TenantSettings.Default.RefreshAbsolute, lifetimes.RefreshAbsolute);
    }

    [Fact]
    public void Client_override_wins_over_the_tenant_value()
    {
        var client = CreateClient(overrides: new ClientTokenOverrides(TimeSpan.FromMinutes(10), null, null));

        var lifetimes = client.ResolveLifetimes(TenantSettings.Default);

        Assert.Equal(TimeSpan.FromMinutes(10), lifetimes.AccessToken);
        Assert.Equal(TenantSettings.Default.RefreshIdle, lifetimes.RefreshIdle);
    }

    [Fact]
    public void Override_that_makes_idle_longer_than_absolute_is_rejected()
    {
        var client = CreateClient(overrides: new ClientTokenOverrides(null, TimeSpan.FromDays(60), null));

        Assert.Throws<DomainException>(() => client.ResolveLifetimes(TenantSettings.Default));
    }

    [Fact]
    public void Override_must_be_positive()
    {
        Assert.Throws<DomainException>(() => new ClientTokenOverrides(TimeSpan.Zero, null, null));
    }

    [Fact]
    public void Browser_origins_of_an_active_public_client_use_the_browser_serialization()
    {
        var client = CreateClient(
            ClientType.Public,
            redirectUris: ["https://App.Example.com/callback", "https://app.example.com/other", "https://app.example.com:443/x", "https://spa.example.com:4300/cb"]);
        client.Approve();

        Assert.Equal(["https://app.example.com", "https://spa.example.com:4300"], client.BrowserOrigins());
    }

    [Fact]
    public void Loopback_http_redirect_gives_no_browser_origin()
    {
        var client = CreateClient(ClientType.Public, redirectUris: ["http://127.0.0.1:8400/callback"]);
        client.Approve();

        Assert.Empty(client.BrowserOrigins());
    }

    [Fact]
    public void Confidential_pending_and_disabled_clients_have_no_browser_origin()
    {
        var confidential = CreateClient(ClientType.Confidential);
        confidential.Approve();
        var pending = CreateClient(ClientType.Public);
        var disabled = CreateClient(ClientType.Public);
        disabled.Approve();
        disabled.Disable();

        Assert.Empty(confidential.BrowserOrigins());
        Assert.Empty(pending.BrowserOrigins());
        Assert.Empty(disabled.BrowserOrigins());
    }

    // ---- Sign-out URIs (D32, D35)

    [Fact]
    public void New_client_has_no_sign_out_uris()
    {
        var client = CreateClient();

        Assert.Empty(client.PostLogoutRedirectUris);
        Assert.Null(client.BackchannelLogoutUri);
        Assert.False(client.IsPostLogoutRedirectUriAllowed("https://app.example.com/"));
    }

    [Fact]
    public void Sign_out_uris_are_kept_once_and_unchanged()
    {
        var client = CreateClient();

        client.UpdateLogoutUris(["https://app.example.com/bye", "https://app.example.com/bye", "http://127.0.0.1:8080/"], "https://app.example.com/backchannel");

        Assert.Equal(["https://app.example.com/bye", "http://127.0.0.1:8080/"], client.PostLogoutRedirectUris);
        Assert.Equal("https://app.example.com/backchannel", client.BackchannelLogoutUri);
    }

    [Theory]
    [InlineData("https://app.example.com/bye", true)]
    [InlineData("https://app.example.com/bye/", false)]
    [InlineData("https://APP.example.com/bye", false)]
    [InlineData("https://app.example.com/bye?x=1", false)]
    [InlineData("https://app.example.com/by", false)]
    [InlineData(null, false)]
    public void Post_logout_redirect_uri_matches_by_exact_string(string? uri, bool allowed)
    {
        var client = CreateClient();
        client.UpdateLogoutUris(["https://app.example.com/bye"], null);

        Assert.Equal(allowed, client.IsPostLogoutRedirectUriAllowed(uri));
    }

    [Theory]
    [InlineData("http://app.example.com/bye")]
    [InlineData("https://*.example.com/bye")]
    [InlineData("https://app.example.com/bye#top")]
    [InlineData("https://user@app.example.com/bye")]
    [InlineData("/bye")]
    [InlineData(" ")]
    public void Post_logout_redirect_uri_meets_the_redirect_uri_rules(string uri)
    {
        var client = CreateClient();

        Assert.Throws<DomainException>(() => client.UpdateLogoutUris([uri], null));
        Assert.Empty(client.PostLogoutRedirectUris);
    }

    [Theory]
    [InlineData("http://internal.example.com/logout")]
    [InlineData("https://app.example.com/logout#x")]
    [InlineData("https://*.example.com/logout")]
    [InlineData("logout")]
    public void Backchannel_logout_uri_meets_the_redirect_uri_rules(string uri)
    {
        var client = CreateClient();
        client.UpdateLogoutUris(["https://app.example.com/bye"], "https://app.example.com/backchannel");

        Assert.Throws<DomainException>(() => client.UpdateLogoutUris(["https://app.example.com/other"], uri));

        // A refused update changes nothing.
        Assert.Equal(["https://app.example.com/bye"], client.PostLogoutRedirectUris);
        Assert.Equal("https://app.example.com/backchannel", client.BackchannelLogoutUri);
    }

    [Fact]
    public void Sign_out_uris_can_be_cleared()
    {
        var client = CreateClient();
        client.UpdateLogoutUris(["https://app.example.com/bye"], "https://app.example.com/backchannel");

        client.UpdateLogoutUris([], null);

        Assert.Empty(client.PostLogoutRedirectUris);
        Assert.Null(client.BackchannelLogoutUri);
    }

    // ---- Resource audiences (D37)

    [Fact]
    public void Confidential_client_serves_its_resource_audiences()
    {
        var client = CreateClient();

        client.UpdateResourceAudiences(["https://api.example.com", "https://api.example.com"]);

        Assert.Equal(["https://api.example.com"], client.ResourceAudiences);
        Assert.True(client.MayIntrospect("https://api.example.com", "someone-else"));
        Assert.False(client.MayIntrospect("https://api.example.com/", "someone-else"));
        Assert.False(client.MayIntrospect("https://other.example.com", "someone-else"));
    }

    [Fact]
    public void Access_update_replaces_the_scopes_and_the_audiences()
    {
        var client = CreateClient();

        client.UpdateAccess(["openid", "orders.read"], ["https://api.example.com"]);

        Assert.Equal(["https://api.example.com"], client.AllowedAudiences);
        Assert.Equal(["openid", "orders.read"], client.AllowedScopes);
        Assert.Throws<DomainException>(() => client.UpdateAccess(["openid"], ["http://api.example.com"]));
    }

    [Fact]
    public void Client_may_introspect_its_own_tokens()
    {
        var client = CreateClient();

        Assert.True(client.MayIntrospect("https://other.example.com", "web-app"));
        Assert.False(client.MayIntrospect("https://other.example.com", "WEB-APP"));
    }

    [Fact]
    public void Public_client_cannot_serve_audiences()
    {
        var client = CreateClient(ClientType.Public);

        Assert.Throws<DomainException>(() => client.UpdateResourceAudiences(["https://api.example.com"]));
        Assert.Empty(client.ResourceAudiences);
        client.UpdateResourceAudiences([]);
    }

    [Theory]
    [InlineData("http://api.example.com")]
    [InlineData("https://api.example.com/#x")]
    [InlineData("api")]
    public void Resource_audience_meets_the_audience_rules(string audience) =>
        Assert.Throws<DomainException>(() => CreateClient().UpdateResourceAudiences([audience]));

    private const string OneKey = """{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"x","y":"y"}]}""";

    [Fact]
    public void Confidential_client_can_switch_to_private_key_jwt()
    {
        var client = CreateClient();

        client.UsePrivateKeyJwt(OneKey);

        Assert.Equal(TokenEndpointAuthMethod.PrivateKeyJwt, client.TokenEndpointAuthMethod);
        Assert.Equal(OneKey, client.Jwks);
    }

    [Fact]
    public void Public_client_cannot_use_private_key_jwt()
    {
        var client = CreateClient(ClientType.Public);

        Assert.Throws<DomainException>(() => client.UsePrivateKeyJwt(OneKey));
        Assert.Equal(TokenEndpointAuthMethod.None, client.TokenEndpointAuthMethod);
        Assert.Null(client.Jwks);
    }

    [Fact]
    public void A_new_key_set_replaces_the_old_one()
    {
        var client = CreateClient();
        client.UsePrivateKeyJwt(OneKey);
        const string Rotated = """{"keys":[{"kty":"RSA","kid":"k2","n":"n","e":"AQAB","use":"sig"}]}""";

        client.UsePrivateKeyJwt(Rotated);

        Assert.Equal(Rotated, client.Jwks);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"keys":[]}""")]
    [InlineData("""{"keys":{}}""")]
    [InlineData("""{"keys":["text"]}""")]
    [InlineData("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y"}]}""")]
    [InlineData("""{"keys":[{"kty":"EC","kid":"","x":"x","y":"y"}]}""")]
    [InlineData("""{"keys":[{"kty":"EC","kid":7}]}""")]
    [InlineData("""{"keys":[{"kty":"oct","kid":"k1","k":"c2VjcmV0"}]}""")]
    [InlineData("""{"keys":[{"kty":"OKP","kid":"k1","crv":"Ed25519","x":"x"}]}""")]
    [InlineData("""{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"x","y":"y","d":"private"}]}""")]
    [InlineData("""{"keys":[{"kty":"RSA","kid":"k1","n":"n","e":"AQAB","p":"private"}]}""")]
    [InlineData("""{"keys":[{"kty":"EC","kid":"k1","use":"enc"}]}""")]
    [InlineData("""{"keys":[{"kty":"EC","kid":"k1"},{"kty":"EC","kid":"k1"}]}""")]
    public void Key_set_with_a_bad_shape_or_a_private_key_is_refused(string jwks)
    {
        Assert.Throws<DomainException>(() => CreateClient().UsePrivateKeyJwt(jwks));
    }

    [Fact]
    public void Key_set_is_limited_in_size_and_count()
    {
        static string Keys(int count, int kidLength = 2) =>
            "{\"keys\":[" + string.Join(",", Enumerable.Range(0, count).Select(i => $"{{\"kty\":\"EC\",\"kid\":\"{i.ToString(System.Globalization.CultureInfo.InvariantCulture).PadLeft(kidLength, 'k')}\"}}")) + "]}";

        CreateClient().UsePrivateKeyJwt(Keys(5));
        Assert.Throws<DomainException>(() => CreateClient().UsePrivateKeyJwt(Keys(6)));
        CreateClient().UsePrivateKeyJwt(Keys(1, kidLength: 128));
        Assert.Throws<DomainException>(() => CreateClient().UsePrivateKeyJwt(Keys(1, kidLength: 129)));
        Assert.Throws<DomainException>(() => CreateClient().UsePrivateKeyJwt(OneKey + new string(' ', 16 * 1024)));
    }
}
