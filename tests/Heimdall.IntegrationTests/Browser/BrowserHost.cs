using Heimdall.Application.Keys;
using Heimdall.Infrastructure.Development;
using Heimdall.Infrastructure.Persistence;
using Heimdall.IntegrationTests.Api;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Playwright;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Heimdall.IntegrationTests.Browser;

/// <summary>
/// What a user runs: Heimdall on https://acme.localhost:7200 with the built account pages, the built demo SPA on
/// https://demo.localhost:4300, and one browser engine (HEIMDALL_BROWSER, Chromium by default). The data is the development seed. Build the apps first (README).
/// </summary>
public sealed class BrowserHost : IAsyncLifetime, IAsyncDisposable
{
    public const string Issuer = "https://acme.localhost:7200";
    public const string Demo = "https://demo.localhost:4300";

    private readonly PostgresFixture _postgres = new();
    private HeimdallApiFactory? _heimdall;
    private WebApplication? _demo;
    private WebApplication? _api;
    private IPlaywright? _playwright;
    private IBrowser? _browser;
    private X509Certificate2? _certificate;

    public string Email { get; private set; } = "";

    public string Password { get; private set; } = "";

    public string SecondEmail { get; private set; } = "";

    public string SecondPassword { get; private set; } = "";

    public async Task InitializeAsync()
    {
        if (Environment.GetEnvironmentVariable("HEIMDALL_BROWSER_TESTS") != "1")
        {
            return;
        }

        var root = FindRoot();
        var accountPages = Built(root, "src/Heimdall.Api/wwwroot/account");
        var demoPages = Built(root, "ui/dist/demo/browser");

        await _postgres.InitializeAsync();
        await SeedAsync();

        // A certificate for this run only. The browser does not check it.
        var certificate = _certificate = SelfSigned();

        _heimdall = new HeimdallApiFactory(_postgres) { IssuerPort = 7200, Clock = TimeProvider.System };
        _heimdall.Settings["Heimdall:Ui:AccountDirectory"] = accountPages;
        _heimdall.UseKestrel(kestrel => kestrel.ListenLocalhost(7200, listen => listen.UseHttps(certificate)));
        _heimdall.StartServer();

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.ListenLocalhost(4300, listen => listen.UseHttps(certificate)));
        _demo = builder.Build();
        var files = new PhysicalFileProvider(demoPages);
        _demo.UseStaticFiles(new StaticFileOptions { FileProvider = files });
        _demo.MapFallbackToFile("index.html", new StaticFileOptions { FileProvider = files });
        await _demo.StartAsync();

        var api = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Development });
        api.WebHost.ConfigureKestrel(kestrel => kestrel.ListenLocalhost(4301, listen => listen.UseHttps(certificate)));
        _api = Heimdall.SampleApi.SampleApi.Build(api);
        await _api.StartAsync();

        var engine = Environment.GetEnvironmentVariable("HEIMDALL_BROWSER") is { Length: > 0 } named ? named : "chromium";

        // Does nothing when this browser is already there. A CI runner also gets the system libraries.
        string[] install = DockerAvailability.IsCi ? ["install", "--with-deps", engine] : ["install", engine];
        if (Microsoft.Playwright.Program.Main(install) != 0)
        {
            throw new InvalidOperationException($"Playwright could not install {engine}.");
        }

        _playwright = await Playwright.CreateAsync();
        _browser = await _playwright[engine].LaunchAsync();
    }

    /// <summary>A new browser profile: no cookies and no storage.</summary>
    public Task<IBrowserContext> NewContextAsync(ColorScheme theme = ColorScheme.Light) =>
        _browser!.NewContextAsync(new BrowserNewContextOptions { IgnoreHTTPSErrors = true, ColorScheme = theme });

    ValueTask IAsyncDisposable.DisposeAsync() => new(DisposeAsync());

    public async Task DisposeAsync()
    {
        if (_browser is not null)
        {
            await _browser.DisposeAsync();
        }

        _playwright?.Dispose();
        if (_api is not null)
        {
            await _api.DisposeAsync();
        }

        if (_demo is not null)
        {
            await _demo.DisposeAsync();
        }

        if (_heimdall is not null)
        {
            await _heimdall.DisposeAsync();
        }

        _certificate?.Dispose();
        await _postgres.DisposeAsync();
    }

    private async Task SeedAsync()
    {
        // Short waits, so that the first key is active after a few seconds and not after eleven minutes.
        var keyOptions = new SigningKeyOptions
        {
            JwksCacheLifetime = TimeSpan.FromSeconds(1),
            ServerCacheLifetime = TimeSpan.FromSeconds(1),
        };
        await using var services = _postgres.CreateServices(keyOptions: keyOptions, connectionString: _postgres.AdminConnectionString);

        await using (var scope = services.CreateAsyncScope())
        {
            var seeded = await scope.ServiceProvider.GetRequiredService<DevelopmentSeeder>().SeedAsync(CancellationToken.None);
            (Email, Password) = (seeded.UserEmail, seeded.UserPassword!);
            (SecondEmail, SecondPassword) = (seeded.SecondUserEmail, seeded.SecondUserPassword!);
        }

        await Task.Delay(keyOptions.PublishWait + TimeSpan.FromSeconds(1));
        await using (var scope = services.CreateAsyncScope())
        {
            // The second run activates the key.
            await scope.ServiceProvider.GetRequiredService<DevelopmentSeeder>().SeedAsync(CancellationToken.None);
        }
    }

    private static X509Certificate2 SelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("acme.localhost");
        names.AddDnsName("demo.localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null);
    }

    private static string Built(string root, string directory)
    {
        var path = Path.Combine(root, directory);
        return File.Exists(Path.Combine(path, "index.html"))
            ? path
            : throw new InvalidOperationException($"{directory} is not built. Run `pnpm run build` in ui/ (README).");
    }

    private static string FindRoot()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (folder is not null && !File.Exists(Path.Combine(folder.FullName, "Heimdall.slnx")))
        {
            folder = folder.Parent;
        }

        return folder?.FullName ?? throw new InvalidOperationException("Heimdall.slnx is above no test folder.");
    }
}
