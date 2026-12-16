using System.Text.RegularExpressions;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace Heimdall.IntegrationTests.Browser;

[Collection(BrowserGroup.Name)]
public sealed class SignInTests(BrowserHost host) : BrowserTest(host)
{
    [BrowserFact]
    public async Task A_user_signs_in_to_the_demo_app_and_reads_userinfo()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();

        await SignInAsync(page);
        await Link(page, "User info").ClickAsync();

        await Expect(page.GetByRole(AriaRole.Main)).ToContainTextAsync(Host.Email);
    }

    /// <summary>The popup returns to the same redirect URI, and the app stays on its page (#42).</summary>
    [BrowserFact]
    public async Task A_user_signs_in_through_a_popup()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await page.GotoAsync(BrowserHost.Demo);

        var popup = await page.RunAndWaitForPopupAsync(() => Button(page, "Sign in with a popup").ClickAsync());
        var closed = new TaskCompletionSource();
        popup.Close += (_, _) => closed.TrySetResult();
        await EnterAccountAsync(popup, Host.Email, Host.Password);
        await closed.Task.WaitAsync(TimeSpan.FromSeconds(30));

        await Expect(Heading(page, "Signed in")).ToBeVisibleAsync();
        await Link(page, "User info").ClickAsync();
        await Expect(page.GetByRole(AriaRole.Main)).ToContainTextAsync(Host.Email);
        // No token in web storage, in either window.
        Assert.DoesNotContain("eyJ", await page.EvaluateAsync<string>("() => JSON.stringify({ ...sessionStorage, ...localStorage })"), StringComparison.Ordinal);
    }

    /// <summary>One sign-in, two audiences: the API gets its own token with a DPoP proof (#43).</summary>
    [BrowserFact]
    public async Task The_demo_calls_the_sample_API_and_userinfo()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);

        await Link(page, "Orders").ClickAsync();
        await Expect(page.GetByRole(AriaRole.Main)).ToContainTextAsync("Gjallarhorn");
        await Link(page, "User info").ClickAsync();
        await Expect(page.GetByRole(AriaRole.Main)).ToContainTextAsync(Host.Email);
        await Link(page, "Orders").ClickAsync();
        await Expect(page.GetByRole(AriaRole.Main)).ToContainTextAsync("Gjallarhorn");
    }

    /// <summary>The flags of D11, as the browser stored them.</summary>
    [BrowserFact]
    public async Task The_session_cookie_has_the_D11_flags()
    {
        await using var context = await NewContextAsync();
        await SignInAsync(await context.NewPageAsync());

        var cookie = Assert.Single(await context.CookiesAsync(), c => c.Name == "__Host-Heimdall.Session");

        Assert.True(cookie.Secure);
        Assert.True(cookie.HttpOnly);
        Assert.Equal(SameSiteAttribute.Lax, cookie.SameSite);
        Assert.Equal("/", cookie.Path);
        Assert.Equal("acme.localhost", cookie.Domain);
    }

    [BrowserFact]
    public async Task Pages_and_endpoints_send_the_security_headers()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        var account = await page.GotoAsync(Authorize());
        await Expect(page.GetByLabel("Email address")).ToBeVisibleAsync();
        var discovery = await page.GotoAsync(BrowserHost.Issuer + "/.well-known/openid-configuration");

        foreach (var response in new[] { account!, discovery! })
        {
            var headers = await response.AllHeadersAsync();
            Assert.Contains("frame-ancestors 'none'", headers["content-security-policy"], StringComparison.Ordinal);
            Assert.Equal("DENY", headers["x-frame-options"]);
            Assert.Equal("nosniff", headers["x-content-type-options"]);
            Assert.Equal("no-referrer", headers["referrer-policy"]);
            // It would cut the link between a sign-in popup and the app that opened it (#42).
            Assert.False(headers.ContainsKey("cross-origin-opener-policy"));
        }
    }

    [BrowserFact]
    public async Task A_request_from_an_unknown_client_stays_at_Heimdall()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();

        await page.GotoAsync(Authorize().Replace("client_id=demo-spa", "client_id=nobody", StringComparison.Ordinal));

        await Expect(page).ToHaveURLAsync(new Regex("^https://acme\\.localhost:7200/account/error"));
        await Expect(page.GetByText("Request refused")).ToBeVisibleAsync();
    }

    [BrowserFact]
    public async Task Consent_can_be_denied_allowed_and_removed()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();

        await page.GotoAsync(Authorize("&prompt=consent"));
        await EnterAccountAsync(page, Host.Email, Host.Password);
        await Button(page, "Deny").ClickAsync();
        await page.WaitForURLAsync(new Regex("error=access_denied"));

        await page.GotoAsync(Authorize("&prompt=consent"));
        await Button(page, "Allow").ClickAsync();
        await page.WaitForURLAsync(new Regex("^https://demo\\.localhost:4300/"));

        await page.GotoAsync(BrowserHost.Issuer + "/account/apps");
        await Button(page, "Remove access for Heimdall demo SPA").ClickAsync();
        await Expect(Button(page, "Remove access for Heimdall demo SPA")).ToHaveCountAsync(0);
    }
}
