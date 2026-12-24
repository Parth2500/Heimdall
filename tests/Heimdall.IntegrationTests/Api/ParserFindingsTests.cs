using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace Heimdall.IntegrationTests.Api;

/// <summary>
/// Requests that the fuzz harnesses found (#75, tests/Heimdall.Fuzz). Each one ended in a 500. PostgreSQL refuses U+0000
/// in text, JSON can name half of a surrogate pair, and a value can be only white space.
/// </summary>
[Collection(PostgresGroup.Name)]
public sealed class ParserFindingsTests
{
    private const string Push =
        "response_type=code&client_id=web-app&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid"
        + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";

    private readonly PostgresFixture _postgres;

    public ParserFindingsTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    public static TheoryData<string, string, string?, HttpStatusCode> Requests => new()
    {
        { "oauth/v1/par", Push + "&state=a\0b", null, HttpStatusCode.BadRequest },
        { "oauth/v1/par", Push + "&nonce=\0", null, HttpStatusCode.BadRequest },
        { "oauth/v1/token", "grant_type=client_credentials", "a%00b:secret", HttpStatusCode.Unauthorized },
        { "oauth/v1/token", "grant_type=client_credentials", "a\0b:secret", HttpStatusCode.Unauthorized },
        { "oauth/v1/revoke", "token=abc", "a%00b:secret", HttpStatusCode.Unauthorized },
        { "oauth/v1/introspect", "token=abc", "a%00b:secret", HttpStatusCode.Unauthorized },
        { "oauth/v1/token", "grant_type=client_credentials&" + Assertion("""{"sub":"a\u0000b"}"""), null, HttpStatusCode.Unauthorized },
        { "oauth/v1/token", "grant_type=client_credentials&" + Assertion("""{"sub":"\ud800"}"""), null, HttpStatusCode.Unauthorized },
        { "oauth/v1/token", "grant_type=client_credentials", "web:+", HttpStatusCode.Unauthorized },
        { "oauth/v1/token", "grant_type=refresh_token&client_id=web-app&refresh_token=+", null, HttpStatusCode.BadRequest },
        { "oauth/v1/token", "grant_type=authorization_code&client_id=web-app&redirect_uri=a&code=+&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", null, HttpStatusCode.BadRequest },
        { "oauth/v1/revoke", "client_id=web-app&token=+", null, HttpStatusCode.OK },
    };

    private static string Assertion(string payload) =>
        "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion="
        + Encode("{}") + "." + Encode(payload) + ".AAAA";

    private static string Encode(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));

    [DockerTheory]
    [MemberData(nameof(Requests))]
    public async Task Request_from_a_finding_gets_a_defined_answer(string path, string body, string? basic, HttpStatusCode expected)
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        using var http = api.ClientFor(tenant.Host);
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body)) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-www-form-urlencoded");
        if (basic is not null)
        {
            request.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(basic)));
        }

        using var response = await http.SendAsync(request);

        Assert.Equal(expected, response.StatusCode);
    }

    [DockerTheory]
    [InlineData("state")]
    [InlineData("nonce")]
    public async Task NUL_in_an_authorization_request_goes_back_to_the_client_as_an_error(string parameter)
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        await api.AddWebClientAsync(tenant);
        using var http = api.ClientFor(tenant.Host);

        using var response = await http.GetAsync("oauth/v1/authorize?" + Push + "&" + parameter + "=a%00b");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Contains("error=invalid_request", response.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task NUL_in_the_email_of_a_sign_in_fails_like_an_unknown_user()
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        using var browser = new BrowserSession(api, tenant.Host);

        using var response = await browser.LoginAsync("a\0b@example.com", "correct horse battery staple");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [DockerTheory]
    [InlineData("userinfo")]
    [InlineData("token")]
    public async Task DPoP_proof_with_half_a_surrogate_pair_is_refused(string endpoint)
    {
        await using var api = new HeimdallApiFactory(_postgres);
        var tenant = await api.AddTenantAsync();
        using var http = api.ClientFor(tenant.Host);
        using var request = endpoint == "token"
            ? new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
            {
                Content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]),
                Headers = { Authorization = HeimdallApiFactory.Basic(tenant.ClientId, tenant.ClientSecret) },
            }
            : new HttpRequestMessage(HttpMethod.Get, "oauth/v1/userinfo")
            {
                Headers = { Authorization = new("DPoP", Encode("""{"alg":"\ud800"}""") + "." + Encode("{}") + ".AAAA") },
            };
        request.Headers.Add("DPoP", Encode("""{"typ":"\ud800"}""") + "." + Encode("{}") + ".AAAA");

        using var response = await http.SendAsync(request);

        Assert.Equal(endpoint == "token" ? HttpStatusCode.BadRequest : HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
