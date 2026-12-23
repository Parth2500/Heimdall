namespace Heimdall.IntegrationTests.Browser;

/// <summary>
/// A test that drives a real browser. It needs the built Angular apps and Chromium, so it runs only when
/// HEIMDALL_BROWSER_TESTS=1. When the variable is set, a missing part fails the test: it never skips.
/// </summary>
public sealed class BrowserFactAttribute : FactAttribute
{
    public BrowserFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("HEIMDALL_BROWSER_TESTS") != "1")
        {
            Skip = "Set HEIMDALL_BROWSER_TESTS=1 to run the browser tests (README).";
        }
    }
}

/// <summary>The <see cref="TheoryAttribute"/> form of <see cref="BrowserFactAttribute"/>.</summary>
public sealed class BrowserTheoryAttribute : TheoryAttribute
{
    public BrowserTheoryAttribute() => Skip = new BrowserFactAttribute().Skip;
}

/// <summary>A browser test that needs Chromium, for example for its virtual authenticator. It skips in the other engines.</summary>
public sealed class ChromiumFactAttribute : FactAttribute
{
    public ChromiumFactAttribute() => Skip = (Environment.GetEnvironmentVariable("HEIMDALL_BROWSER") ?? "chromium") == "chromium"
        ? new BrowserFactAttribute().Skip
        : "Only Chromium has a virtual authenticator.";
}
