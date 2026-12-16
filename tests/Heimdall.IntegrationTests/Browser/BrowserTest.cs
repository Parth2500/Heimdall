using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace Heimdall.IntegrationTests.Browser;

/// <summary>One host for all browser tests. Each test has its own browser profile.</summary>
[CollectionDefinition(Name)]
public sealed class BrowserGroup : ICollectionFixture<BrowserHost>
{
    public const string Name = "Browser";
}

/// <summary>The steps that a user takes, shared by the browser tests.</summary>
public abstract class BrowserTest(BrowserHost host) : IDisposable
{
    private readonly List<string> _violations = [];

    protected BrowserHost Host { get; } = host;

    /// <summary>A new browser profile. A CSP violation on any of its pages fails the test (frontend-design.md, 6).</summary>
    protected async Task<IBrowserContext> NewContextAsync(ColorScheme theme = ColorScheme.Light)
    {
        var context = await Host.NewContextAsync(theme);
        await context.ExposeFunctionAsync<string, bool>("reportCspViolation", violation =>
        {
            _violations.Add(violation);
            return true;
        });
        // Pages only. A browser shows raw JSON with its own viewer, which asks for things that the policy blocks.
        await context.AddInitScriptAsync(
            """
            addEventListener('securitypolicyviolation', e => {
              if (document.contentType === 'text/html') {
                reportCspViolation(`${location.pathname}: ${e.violatedDirective} ${e.blockedURI}`);
              }
            });
            """);
        return context;
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        Assert.Empty(_violations);
    }

    /// <summary>A request to /authorize that an app could send. The S256 challenge is the RFC 7636 example.</summary>
    protected static string Authorize(string extra = "") =>
        $"{BrowserHost.Issuer}/oauth/v1/authorize?response_type=code&client_id=demo-spa&scope=openid%20email"
        + $"&redirect_uri={Uri.EscapeDataString(BrowserHost.Demo + "/callback")}&state=browser-test"
        + "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256" + extra;

    protected static ILocator Button(IPage page, string name) => page.GetByRole(AriaRole.Button, new() { Name = name, Exact = true });

    protected static ILocator Link(IPage page, string name) => page.GetByRole(AriaRole.Link, new() { Name = name });

    protected static ILocator Heading(IPage page, string name) => page.GetByRole(AriaRole.Heading, new() { Name = name });

    /// <summary>The two steps of the sign-in page: the email address, then the password.</summary>
    protected static async Task EnterAccountAsync(IPage page, string email, string password)
    {
        await page.GetByLabel("Email address").FillAsync(email);
        await Button(page, "Continue").ClickAsync();
        await page.GetByLabel("Password", new() { Exact = true }).FillAsync(password);
        await Button(page, "Sign in").ClickAsync();
    }

    /// <summary>Signs in through the demo SPA and waits for the tokens.</summary>
    protected async Task SignInAsync(IPage page)
    {
        await page.GotoAsync(BrowserHost.Demo);
        await Button(page, "Sign in with Heimdall").ClickAsync();
        await EnterAccountAsync(page, Host.Email, Host.Password);
        await Expect(Heading(page, "Signed in")).ToBeVisibleAsync();
    }
}
