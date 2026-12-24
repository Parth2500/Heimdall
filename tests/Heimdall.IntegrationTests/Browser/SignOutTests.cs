using System.Text.RegularExpressions;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace Heimdall.IntegrationTests.Browser;

[Collection(BrowserGroup.Name)]
public sealed class SignOutTests(BrowserHost host) : BrowserTest(host)
{
    [BrowserFact]
    public async Task Sign_out_from_the_app_ends_the_session_at_once()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);

        await Button(page, "Sign out").ClickAsync();

        await Expect(page.GetByText("You signed out of Heimdall.")).ToBeVisibleAsync();
        await Button(page, "Sign in with Heimdall").ClickAsync();
        // The account stays in the picker as signed out, and it needs the password again (D50).
        await Expect(Heading(page, "Choose an account")).ToBeVisibleAsync();
        await page.GetByRole(AriaRole.Button, new() { NameRegex = new Regex("Signed out") }).ClickAsync();
        await Expect(page.GetByLabel("Password", new() { Exact = true })).ToBeVisibleAsync();
    }

    /// <summary>Without proof that the request comes from this session, another site could sign the user out (D31).</summary>
    [BrowserTheory]
    [InlineData("")]
    [InlineData("?id_token_hint=not-a-token")]
    public async Task Sign_out_without_a_valid_hint_asks_the_user(string query)
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);

        await page.GotoAsync(BrowserHost.Issuer + "/oauth/v1/logout" + query);
        await Expect(Heading(page, "Sign out of Heimdall?")).ToBeVisibleAsync();
        Assert.Single(await context.CookiesAsync(), c => c.Name == "__Host-Heimdall.Session");

        await page.GetByRole(AriaRole.Button, new() { NameRegex = new Regex("^Sign out") }).ClickAsync();
        await Expect(Heading(page, "Account signed out")).ToBeVisibleAsync();

        await page.GotoAsync(Authorize("&prompt=none"));
        await page.WaitForURLAsync(new Regex("error=(login_required|account_selection_required)"));
    }

    [BrowserFact]
    public async Task The_picker_holds_several_accounts()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);

        await Button(page, "Switch account").ClickAsync();
        await Expect(Heading(page, "Choose an account")).ToBeVisibleAsync();
        await Button(page, "Use another account").ClickAsync();
        await EnterAccountAsync(page, Host.SecondEmail, Host.SecondPassword);
        await Expect(Heading(page, "Signed in")).ToBeVisibleAsync();

        await page.GotoAsync(BrowserHost.Issuer + "/account/logout");
        await Button(page, "Sign out " + Host.SecondEmail).ClickAsync();
        await Expect(page.GetByText(Host.SecondEmail + " is signed out.")).ToBeVisibleAsync();

        await page.GotoAsync(Authorize("&prompt=select_account"));
        await Button(page, "Forget " + Host.SecondEmail).ClickAsync();
        await Expect(page.GetByText(Host.SecondEmail)).ToHaveCountAsync(0);
        await page.GetByRole(AriaRole.Button, new() { NameRegex = new Regex(Regex.Escape(Host.Email)) }).ClickAsync();
        await page.WaitForURLAsync(new Regex("^https://demo\\.localhost:4300/"));

        // With two live accounts again, one button ends both.
        await page.GotoAsync(Authorize("&prompt=select_account"));
        await Button(page, "Use another account").ClickAsync();
        await EnterAccountAsync(page, Host.SecondEmail, Host.SecondPassword);
        await page.WaitForURLAsync(new Regex("^https://demo\\.localhost:4300/"));
        await page.GotoAsync(BrowserHost.Issuer + "/account/logout");
        await Expect(Button(page, "Sign out " + Host.Email)).ToBeVisibleAsync();
        await page.Locator(".hd-actions button").ClickAsync();
        await Expect(Heading(page, "Account signed out")).ToBeVisibleAsync();
        await page.GotoAsync(Authorize("&prompt=none"));
        await page.WaitForURLAsync(new Regex("error=(login_required|account_selection_required)"));
    }

    [BrowserFact]
    public async Task A_user_ends_another_device_and_then_every_session()
    {
        await using var laptop = await NewContextAsync();
        await using var phone = await NewContextAsync();
        var page = await laptop.NewPageAsync();
        var other = await phone.NewPageAsync();
        await SignInAsync(page);
        await SignInAsync(other);

        await page.GotoAsync(BrowserHost.Issuer + "/account/sessions");
        await Expect(page.GetByText("This device.")).ToHaveCountAsync(1);
        // The other tests of this host leave live sessions of the same user, so there can be more than one.
        await Button(page, "Sign out of all other sessions").ClickAsync();
        await Expect(page.GetByText(Host.Email + " is signed out of all other sessions.")).ToBeFocusedAsync();
        await Expect(page.GetByRole(AriaRole.Listitem)).ToHaveCountAsync(1);

        await other.GotoAsync(Authorize("&prompt=none"));
        await other.WaitForURLAsync(new Regex("error=login_required"));

        await Button(page, "Sign out everywhere").ClickAsync();
        await Expect(page.GetByText("No account is signed in on this browser.")).ToBeVisibleAsync();
        await page.GotoAsync(Authorize("&prompt=none"));
        await page.WaitForURLAsync(new Regex("error=login_required"));
    }

    [BrowserTheory]
    [InlineData("&prompt=login")]
    [InlineData("&max_age=0")]
    public async Task A_new_sign_in_can_be_required(string parameter)
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);

        await page.GotoAsync(Authorize(parameter));

        await Expect(Heading(page, "Confirm it is you")).ToBeVisibleAsync();
    }
}
