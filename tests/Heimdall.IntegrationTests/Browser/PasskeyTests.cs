using System.Text.RegularExpressions;
using Deque.AxeCore.Playwright;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace Heimdall.IntegrationTests.Browser;

/// <summary>
/// Passkeys in a real browser, with the virtual authenticator of Chromium (docs/passkey-design.md, section 10). The other
/// engines have none, so these tests skip there.
/// </summary>
[Collection(BrowserGroup.Name)]
public sealed partial class PasskeyTests(BrowserHost host) : BrowserTest(host)
{
    [ChromiumFact]
    public async Task A_passkey_is_added_signs_in_confirms_and_is_removed()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await AddAuthenticatorAsync(context, page);
        await SignInAsync(page);

        await page.GotoAsync(BrowserHost.Issuer + "/account/passkeys");
        await page.GetByLabel("Name of the new passkey").FillAsync("Virtual key");
        await Button(page, "Add a passkey").ClickAsync();
        await Expect(page.GetByText("Passkey added.")).ToBeVisibleAsync();

        // The accessibility tests see the empty page only. Here the list has a row, in both themes.
        foreach (var theme in new[] { ColorScheme.Dark, ColorScheme.Light })
        {
            await page.EmulateMediaAsync(new() { ColorScheme = theme });
            await page.EvaluateAsync(
                "() => Promise.allSettled(document.getAnimations().filter(a => a instanceof CSSTransition).map(a => a.finished))");
            Assert.Empty((await page.RunAxe()).Violations.Select(v => $"{theme}: {v.Id}"));
        }


        // "Confirm it is you" with the passkey (D90).
        await page.GotoAsync(Authorize("&prompt=login"));
        await Expect(Heading(page, "Confirm it is you")).ToBeVisibleAsync();
        await Button(page, "Use a passkey").ClickAsync();
        await page.WaitForURLAsync(Demo());

        // A sign-in with no session and no email address (D83).
        await context.ClearCookiesAsync();
        await page.GotoAsync(Authorize());
        await Expect(Button(page, "Use a passkey")).ToBeVisibleAsync();
        await Button(page, "Use a passkey").ClickAsync();
        await page.WaitForURLAsync(Demo());

        await page.GotoAsync(BrowserHost.Issuer + "/account/passkeys");
        await Expect(page.GetByText("Last used")).ToBeVisibleAsync();
        await Button(page, "Remove Virtual key").ClickAsync();
        await Expect(page.GetByText("Passkey removed.")).ToBeVisibleAsync();
    }

    /// <summary>A discoverable credential with user verification, without a person.</summary>
    private static async Task AddAuthenticatorAsync(IBrowserContext context, IPage page)
    {
        var devTools = await context.NewCDPSessionAsync(page);
        await devTools.SendAsync("WebAuthn.enable");
        await devTools.SendAsync("WebAuthn.addVirtualAuthenticator", new Dictionary<string, object>
        {
            ["options"] = new Dictionary<string, object>
            {
                ["protocol"] = "ctap2",
                ["transport"] = "internal",
                ["hasResidentKey"] = true,
                ["hasUserVerification"] = true,
                ["isUserVerified"] = true,
                ["automaticPresenceSimulation"] = true,
            },
        });
    }

    private static Regex Demo() => DemoAddress();

    [GeneratedRegex("^https://demo\\.localhost:4300/")]
    private static partial Regex DemoAddress();
}
