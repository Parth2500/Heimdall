using System.Net.Security;
using Heimdall.AspNetCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace Heimdall.SampleApi;

/// <summary>An API with one protected list. It shows what an API needs to trust Heimdall (#43).</summary>
public static class SampleApi
{
    public static Task Main(string[] args) => Build(WebApplication.CreateBuilder(args)).RunAsync();

    public static WebApplication Build(WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var settings = builder.Configuration.GetSection("Sample");
        var issuer = settings["Issuer"] ?? "https://acme.localhost:7200";
        var audience = settings["Audience"] ?? "https://localhost:4301";
        var origin = settings["AllowedOrigin"] ?? "https://demo.localhost:4300";
        var development = builder.Environment.IsDevelopment();

        builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddHeimdallJwtBearer(issuer, audience, options =>
            {
                if (development)
                {
                    // The development certificate of Heimdall does not name acme.localhost. Never do this in production.
                    options.BackchannelHttpHandler = new HttpClientHandler
                    {
                        ServerCertificateCustomValidationCallback = (request, _, _, errors) =>
                            errors == SslPolicyErrors.None || request.RequestUri!.Host.EndsWith(".localhost", StringComparison.Ordinal),
                    };
                }
            });
        builder.Services.AddAuthorizationBuilder().AddPolicy("orders.read", policy => policy.RequireScope("orders.read"));
        // One origin only. No cookie: the token is in a header.
        builder.Services.AddCors(cors => cors.AddDefaultPolicy(policy => policy
            .WithOrigins(origin)
            .WithMethods("GET")
            .WithHeaders("Authorization", "DPoP")
            .WithExposedHeaders("WWW-Authenticate")));

        var app = builder.Build();
        app.UseCors();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/orders", (HttpContext context) => new
        {
            owner = context.User.Identity!.Name,
            orders = new[] { new { id = 1, item = "Gjallarhorn" }, new { id = 2, item = "Bifröst toll pass" } },
        }).RequireAuthorization("orders.read");
        return app;
    }
}
