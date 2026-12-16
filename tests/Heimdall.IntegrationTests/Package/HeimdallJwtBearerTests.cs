using System.Net;
using System.Net.Http.Headers;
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

    private static async Task<WebApplication> StartApiAsync(string issuer, Action<JwtBearerOptions> configure)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddHeimdallJwtBearer(issuer, Audience, configure);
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

    private Task<WebApplication> StartApiWithLocalKeyAsync(Action<JwtBearerOptions>? more = null) => StartApiAsync(Issuer, options =>
    {
        var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
        configuration.SigningKeys.Add(new RsaSecurityKey(_rsa) { KeyId = "k1" });
        options.Configuration = configuration;
        more?.Invoke(options);
    });

    private string Token(
        string issuer = Issuer,
        string audience = Audience,
        string type = "at+jwt",
        string algorithm = SecurityAlgorithms.RsaSha256,
        int expiresInMinutes = 5,
        object? confirmation = null)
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
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(_rsa) { KeyId = "k1" }, algorithm),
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

    [Fact]
    public async Task A_missing_scope_is_insufficient_scope()
    {
        await using var api = await StartApiWithLocalKeyAsync();

        using var response = await GetAsync(api, "/write", Token());

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("Bearer error=\"insufficient_scope\"", response.Headers.WwwAuthenticate.ToString());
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
