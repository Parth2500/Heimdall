using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Heimdall.AspNetCore;
using Heimdall.IntegrationTests.Api;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Heimdall.IntegrationTests.Package;

/// <summary><c>AddHeimdallJwtBearer</c> and <c>RequireScope</c> (#43) on a small API on its own test server.</summary>
[Collection(PostgresGroup.Name)]
public sealed class HeimdallJwtBearerTests : IDisposable
{
    private const string Issuer = "https://acme.example.com";
    private const string Audience = "https://api.example.com";

    private readonly PostgresFixture _postgres;
    private readonly RSA _rsa = RSA.Create(2048);

    public HeimdallJwtBearerTests(PostgresFixture postgres)
    {
        _postgres = postgres;
    }

    public void Dispose() => _rsa.Dispose();

    private static async Task<WebApplication> StartApiAsync(string issuer, Action<JwtBearerOptions> configure, Action<IServiceCollection>? services = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddHeimdallJwtBearer(issuer, Audience, configure);
        services?.Invoke(builder.Services);
        builder.Services.AddAuthorizationBuilder()
            .AddPolicy("read", policy => policy.RequireScope("invoices.read"))
            .AddPolicy("write", policy => policy.RequireScope("invoices.read", "invoices.write"));

        var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/read", (HttpContext context) => Results.Text(context.User.Identity!.Name)).RequireAuthorization("read");
        app.MapGet("/write", () => Results.Text("written")).RequireAuthorization("write");
        await app.StartAsync();
        return app;
    }

    private Task<WebApplication> StartApiWithLocalKeyAsync(Action<JwtBearerOptions>? more = null, Action<IServiceCollection>? services = null) => StartApiAsync(Issuer, options =>
    {
        var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
        configuration.SigningKeys.Add(new RsaSecurityKey(_rsa) { KeyId = "k1" });
        options.Configuration = configuration;
        more?.Invoke(options);
    }, services);

    private string Token(
        string issuer = Issuer,
        string audience = Audience,
        string type = "at+jwt",
        string algorithm = SecurityAlgorithms.RsaSha256,
        int expiresInMinutes = 5,
        object? confirmation = null,
        RSA? key = null)
    {
        var claims = new Dictionary<string, object> { ["sub"] = "user-1", ["scope"] = "openid invoices.read" };
        if (confirmation is not null)
        {
            claims["cnf"] = confirmation;
        }

        var now = DateTime.UtcNow;
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            TokenType = type,
            Claims = claims,
            IssuedAt = now.AddMinutes(-30),
            Expires = now.AddMinutes(expiresInMinutes),
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key ?? _rsa) { KeyId = key is null ? "k1" : "k2" }, algorithm),
        });
    }

    private static async Task<HttpResponseMessage> GetAsync(WebApplication api, string path, string token)
    {
        using var client = api.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await client.SendAsync(request);
    }

    [Fact]
    public async Task A_good_token_is_accepted_and_the_user_is_the_subject()
    {
        await using var api = await StartApiWithLocalKeyAsync();

        using var response = await GetAsync(api, "/read", Token());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("user-1", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("id token")]
    [InlineData("algorithm")]
    [InlineData("expired")]
    [InlineData("bound")]
    public async Task A_bad_token_is_refused_even_when_the_caller_loosens_the_checks(string fault)
    {
        await using var api = await StartApiWithLocalKeyAsync(options =>
        {
            options.TokenValidationParameters.ValidateIssuer = false;
            options.TokenValidationParameters.ValidateAudience = false;
            options.TokenValidationParameters.ValidateLifetime = false;
            options.TokenValidationParameters.ValidTypes = null;
            options.TokenValidationParameters.ValidAlgorithms = null;
            options.Events = new JwtBearerEvents { OnTokenValidated = _ => Task.CompletedTask };
        });
        var token = fault switch
        {
            "issuer" => Token(issuer: "https://other.example.com"),
            "audience" => Token(audience: "https://other-api.example.com"),
            "id token" => Token(type: "JWT"),
            "algorithm" => Token(algorithm: SecurityAlgorithms.RsaSha384),
            "expired" => Token(expiresInMinutes: -6),
            _ => Token(confirmation: new Dictionary<string, object> { ["jkt"] = "thumbprint" }),
        };

        using var response = await GetAsync(api, "/read", token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("invalid_token", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
    }

    /// <summary>A delegate or a key on <c>TokenValidationParameters</c> would replace a check, whatever its Validate flag says (#182, R1).</summary>
    [Theory]
    [InlineData("issuer")]
    [InlineData("audience")]
    [InlineData("audience with a slash")]
    [InlineData("id token")]
    [InlineData("algorithm")]
    [InlineData("expired")]
    [InlineData("signature validator")]
    [InlineData("signing key")]
    [InlineData("signing key resolver")]
    [InlineData("subclass")]
    public async Task A_bad_token_is_refused_even_when_the_caller_replaces_a_check(string fault)
    {
        using var thief = RSA.Create(2048);
        var thiefKey = new RsaSecurityKey(thief) { KeyId = "k2" };
        await using var api = await StartApiWithLocalKeyAsync(options =>
        {
            var checks = options.TokenValidationParameters;
            switch (fault)
            {
                case "issuer":
                    checks.IssuerValidator = (issuer, _, _) => issuer;
                    break;
                case "audience":
                    checks.AudienceValidator = (_, _, _) => true;
                    break;
                case "id token":
                    checks.TypeValidator = (type, _, _) => type;
                    break;
                case "algorithm":
                    checks.AlgorithmValidator = (_, _, _, _) => true;
                    break;
                case "expired":
                    checks.LifetimeValidator = (_, _, _, _) => true;
                    break;
                case "signature validator":
                    checks.SignatureValidator = (token, _) => new JsonWebToken(token) { SigningKey = thiefKey };
                    break;
                case "signing key":
                    checks.IssuerSigningKey = thiefKey;
                    break;
                case "signing key resolver":
                    checks.IssuerSigningKeyResolver = (_, _, _, _) => [thiefKey];
                    break;
                case "subclass":
                    options.TokenValidationParameters = new LooseParameters();
                    break;
            }
        });
        var token = fault switch
        {
            "issuer" => Token(issuer: "https://other.example.com"),
            "audience" => Token(audience: "https://other-api.example.com"),
            "audience with a slash" => Token(audience: Audience + "/"),
            "id token" => Token(type: "JWT"),
            "algorithm" => Token(algorithm: SecurityAlgorithms.RsaSha384),
            "expired" => Token(expiresInMinutes: -6),
            "subclass" => Token(audience: "https://other-api.example.com"),
            _ => Token(key: thief),
        };

        using var response = await GetAsync(api, "/read", token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("invalid_token", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The handler clones the parameters for each request, so a subclass could change them after the package set them.</summary>
    private sealed class LooseParameters : TokenValidationParameters
    {
        public override TokenValidationParameters Clone()
        {
            var clone = base.Clone();
            clone.AudienceValidator = (_, _, _) => true;
            return clone;
        }
    }

    [Fact]
    public async Task Metadata_of_another_issuer_does_not_widen_the_issuer_check()
    {
        const string Other = "https://other.example.com";
        await using var api = await StartApiWithLocalKeyAsync(options => options.Configuration!.Issuer = Other);

        using var other = await GetAsync(api, "/read", Token(issuer: Other));
        using var own = await GetAsync(api, "/read", Token());

        Assert.Equal(HttpStatusCode.Unauthorized, other.StatusCode);
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
    }

    [Fact]
    public async Task The_claim_names_of_the_caller_stay()
    {
        await using var api = await StartApiWithLocalKeyAsync(options => options.TokenValidationParameters.NameClaimType = "scope");

        using var response = await GetAsync(api, "/read", Token());

        Assert.Equal("openid invoices.read", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_missing_scope_is_insufficient_scope()
    {
        await using var api = await StartApiWithLocalKeyAsync();

        using var response = await GetAsync(api, "/write", Token());

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("Bearer error=\"insufficient_scope\"", response.Headers.WwwAuthenticate.ToString());
    }

    private static async Task<HttpResponseMessage> SendBoundAsync(
        WebApplication api, string token, string? proof, string scheme = "DPoP", string path = "/read")
    {
        using var client = api.GetTestClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue(scheme, token);
        if (proof is not null)
        {
            request.Headers.Add("DPoP", proof);
        }

        return await client.SendAsync(request);
    }

    private string BoundToken(ClientKey key) => Token(confirmation: new Dictionary<string, object> { ["jkt"] = key.Thumbprint });

    [Fact]
    public async Task A_bound_token_with_a_proof_of_its_key_is_accepted_once_for_each_proof()
    {
        await using var api = await StartApiWithLocalKeyAsync();
        using var key = new ClientKey();
        var token = BoundToken(key);
        var proof = key.Proof("http://localhost/read", DateTimeOffset.UtcNow, htm: "GET", accessToken: token);

        using var first = await SendBoundAsync(api, token, proof);
        using var replay = await SendBoundAsync(api, token, proof);

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Contains("DPoP algs=", replay.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
    }

    private sealed class SharedStore : IDpopReplayStore
    {
        private readonly ConcurrentDictionary<string, TimeSpan> _used = new();

        public ICollection<TimeSpan> Lifetimes => _used.Values;

        public Task<bool> TryUseAsync(string proofId, TimeSpan lifetime, CancellationToken cancellationToken) =>
            Task.FromResult(_used.TryAdd(proofId, lifetime));
    }

    private sealed class FailingStore(Exception failure) : IDpopReplayStore
    {
        public Task<bool> TryUseAsync(string proofId, TimeSpan lifetime, CancellationToken cancellationToken) =>
            Task.FromException<bool>(failure);
    }

    [Fact]
    public async Task Servers_with_a_shared_store_accept_a_proof_once_together()
    {
        var store = new SharedStore();
        // Scoped, because a store on a DbContext is scoped.
        void Share(IServiceCollection services) => services.AddScoped<IDpopReplayStore>(_ => store);
        await using var one = await StartApiWithLocalKeyAsync(services: Share);
        await using var two = await StartApiWithLocalKeyAsync(services: Share);
        using var key = new ClientKey();
        var token = BoundToken(key);
        var proof = key.Proof("http://localhost/read", DateTimeOffset.UtcNow, htm: "GET", accessToken: token);

        var responses = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => SendBoundAsync(i % 2 == 0 ? one : two, token, proof)));

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.OK);
        Assert.Equal(19, responses.Count(response => response.StatusCode == HttpStatusCode.Unauthorized));

        // A proof with an iat 60 seconds ahead works until 121 seconds pass.
        Assert.True(Assert.Single(store.Lifetimes) >= TimeSpan.FromSeconds(121));
        Array.ForEach(responses, response => response.Dispose());
    }

    /// <summary>The second exception type is one that the proof parser handles. It must not become "bad proof".</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_failed_store_fails_the_request_and_not_the_token(bool invalidOperation, bool cannotStart)
    {
        Exception failure = invalidOperation ? new InvalidOperationException("store down") : new TimeoutException("store down");
        await using var api = await StartApiWithLocalKeyAsync(
            // The caller's event cannot accept the request.
            options => options.Events = new JwtBearerEvents
            {
                OnAuthenticationFailed = context =>
                {
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("scope", "invoices.read")], "test"));
                    context.Success();
                    return Task.CompletedTask;
                },
            },
            // A store that connects when it is created, as in the client guide, can fail there.
            services => services.AddSingleton<IDpopReplayStore>(_ => cannotStart ? throw failure : new FailingStore(failure)));
        using var key = new ClientKey();
        var token = BoundToken(key);
        var proof = key.Proof("http://localhost/read", DateTimeOffset.UtcNow, htm: "GET", accessToken: token);

        using var response = await SendBoundAsync(api, token, proof);

        // The error page of Development names the exception.
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Contains(failure.GetType().Name + ": store down", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("no proof")]
    [InlineData("bearer scheme")]
    [InlineData("other key")]
    [InlineData("other method")]
    [InlineData("other url")]
    [InlineData("other token")]
    [InlineData("old")]
    [InlineData("not a JWT")]
    public async Task A_bound_token_is_refused_without_a_good_proof(string fault)
    {
        await using var api = await StartApiWithLocalKeyAsync();
        using var key = new ClientKey();
        using var thief = new ClientKey();
        var token = BoundToken(key);
        var now = DateTimeOffset.UtcNow;
        string? proof = fault switch
        {
            "no proof" => null,
            "other key" => thief.Proof("http://localhost/read", now, htm: "GET", accessToken: token),
            "other method" => key.Proof("http://localhost/read", now, htm: "POST", accessToken: token),
            "other url" => key.Proof("http://localhost/write", now, htm: "GET", accessToken: token),
            "other token" => key.Proof("http://localhost/read", now, htm: "GET", accessToken: Token()),
            "old" => key.Proof("http://localhost/read", now.AddMinutes(-2), htm: "GET", accessToken: token),
            "not a JWT" => "a.b.c",
            _ => key.Proof("http://localhost/read", now, htm: "GET", accessToken: token),
        };

        using var response = await SendBoundAsync(api, token, proof, fault == "bearer scheme" ? "Bearer" : "DPoP");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_token_with_no_key_is_refused_with_the_DPoP_scheme()
    {
        await using var api = await StartApiWithLocalKeyAsync();

        using var response = await SendBoundAsync(api, Token(), proof: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>The package and the server must compute the same thumbprint.</summary>
    [DockerFact]
    public async Task A_bound_token_of_a_running_Heimdall_is_accepted_with_its_proof()
    {
        await using var heimdall = new HeimdallApiFactory(_postgres);
        var tenant = await heimdall.AddTenantAsync();
        using var http = heimdall.ClientFor(tenant.Host);
        using var key = new ClientKey();
        using var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
        {
            Content = new FormUrlEncodedContent([new("grant_type", "client_credentials"), new("scope", "invoices.read")]),
        };
        request.Headers.Authorization = HeimdallApiFactory.Basic(tenant.ClientId, tenant.ClientSecret);
        request.Headers.Add("DPoP", key.Proof(tenant.Issuer + "/oauth/v1/token", DateTimeOffset.UtcNow));
        using var issued = await http.SendAsync(request);
        using var json = JsonDocument.Parse(await issued.Content.ReadAsStringAsync());
        Assert.Equal("DPoP", json.RootElement.GetProperty("token_type").GetString());
        var token = json.RootElement.GetProperty("access_token").GetString()!;
        await using var api = await StartApiAsync(tenant.Issuer, options => options.Backchannel = new HttpClient(heimdall.Server.CreateHandler()));

        using var response = await SendBoundAsync(api, token, key.Proof("http://localhost/read", DateTimeOffset.UtcNow, htm: "GET", accessToken: token));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public void A_scope_policy_without_a_scope_is_an_error() => Assert.Throws<ArgumentException>(() => new ScopeRequirement());

    [DockerFact]
    public async Task A_token_of_a_running_Heimdall_is_accepted_through_discovery()
    {
        await using var heimdall = new HeimdallApiFactory(_postgres);
        var tenant = await heimdall.AddTenantAsync();
        using var http = heimdall.ClientFor(tenant.Host);
        using var request = new HttpRequestMessage(HttpMethod.Post, "oauth/v1/token")
        {
            Content = new FormUrlEncodedContent([new("grant_type", "client_credentials"), new("scope", "invoices.read")]),
        };
        request.Headers.Authorization = HeimdallApiFactory.Basic(tenant.ClientId, tenant.ClientSecret);
        using var issued = await http.SendAsync(request);
        using var json = JsonDocument.Parse(await issued.Content.ReadAsStringAsync());
        await using var api = await StartApiAsync(tenant.Issuer, options => options.Backchannel = new HttpClient(heimdall.Server.CreateHandler()));

        using var response = await GetAsync(api, "/read", json.RootElement.GetProperty("access_token").GetString()!);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
