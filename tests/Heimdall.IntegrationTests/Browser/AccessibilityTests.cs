using System.Text.RegularExpressions;
using Deque.AxeCore.Commons;
using Deque.AxeCore.Playwright;
using Microsoft.Playwright;
using static Microsoft.Playwright.Assertions;

namespace Heimdall.IntegrationTests.Browser;

/// <summary>WCAG 2.2 level AA (U12): axe-core on each state of the account pages, and the keyboard.</summary>
[Collection(BrowserGroup.Name)]
public sealed class AccessibilityTests(BrowserHost host) : BrowserTest(host)
{
    private static readonly AxeRunOptions Wcag = new()
    {
        RunOnly = new RunOnlyOptions { Type = "tag", Values = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
    };

    private readonly List<string> _found = [];

    [BrowserTheory]
    [InlineData(ColorScheme.Light)]
    [InlineData(ColorScheme.Dark)]
    public async Task Sign_in_has_no_violation_in_any_step_or_state(ColorScheme theme)
    {
        await using var context = await NewContextAsync(theme);
        var page = await context.NewPageAsync();
        await page.GotoAsync(Authorize());
        await CheckAsync(page, page.GetByLabel("Email address"), "sign-in, email");

        await page.GetByLabel("Email address").FillAsync(Host.Email);
        await Button(page, "Continue").ClickAsync();
        await CheckAsync(page, page.GetByLabel("Password", new() { Exact = true }), "sign-in, password");

        // The answer waits until the busy state is checked.
        var release = new TaskCompletionSource();
        await page.RouteAsync("**/session/v1/login", async route =>
        {
            await release.Task;
            await route.ContinueAsync();
        });
        await page.GetByLabel("Password", new() { Exact = true }).FillAsync("not the password");
        await Button(page, "Sign in").ClickAsync();
        await CheckAsync(page, page.Locator("button[aria-disabled=true]"), "sign-in, busy");
        release.SetResult();
        await CheckAsync(page, page.GetByRole(AriaRole.Alert), "sign-in, refused");

        AssertNoViolation();
    }

    [BrowserTheory]
    [InlineData(ColorScheme.Light)]
    [InlineData(ColorScheme.Dark)]
    public async Task Sign_up_reset_and_error_pages_have_no_violation(ColorScheme theme)
    {
        await using var context = await NewContextAsync(theme);
        var page = await context.NewPageAsync();

        await page.GotoAsync(Authorize());
        await Link(page, "Create an account").ClickAsync();
        await CheckAsync(page, page.GetByRole(AriaRole.Heading, new() { Level = 1 }), "sign-up");

        await page.GotoAsync(Authorize());
        await page.GetByLabel("Email address").FillAsync(Host.Email);
        await Button(page, "Continue").ClickAsync();
        await Link(page, "Forgot password?").ClickAsync();
        await CheckAsync(page, page.GetByRole(AriaRole.Heading, new() { Level = 1 }), "password reset");

        await page.GotoAsync(Authorize().Replace("client_id=demo-spa", "client_id=nobody", StringComparison.Ordinal));
        await CheckAsync(page, page.GetByText("Request refused"), "error");

        await page.GotoAsync(BrowserHost.Issuer + "/account/signed-out");
        await CheckAsync(page, page.GetByRole(AriaRole.Heading, new() { Level = 1 }), "no sign-in request");

        AssertNoViolation();
    }

    [BrowserTheory]
    [InlineData(ColorScheme.Light)]
    [InlineData(ColorScheme.Dark)]
    public async Task Pages_of_a_signed_in_user_have_no_violation(ColorScheme theme)
    {
        await using var context = await NewContextAsync(theme);
        var page = await context.NewPageAsync();
        await SignInAsync(page);

        await page.GotoAsync(Authorize("&prompt=login"));
        await CheckAsync(page, Heading(page, "Confirm it is you"), "confirm it is you");

        await page.GotoAsync(Authorize("&prompt=consent"));
        await CheckAsync(page, Button(page, "Allow"), "consent");
        await Button(page, "Allow").ClickAsync();
        await page.WaitForURLAsync(new Regex("^https://demo\\.localhost:4300/"));

        await page.GotoAsync(BrowserHost.Issuer + "/account/passkeys");
        // Not the button: an engine without WebAuthn shows a sentence in its place.
        await CheckAsync(page, page.GetByText(Host.Email + " has no passkey."), "passkeys");

        await page.GotoAsync(BrowserHost.Issuer + "/account/security");
        await CheckAsync(page, Button(page, "Change email address"), "password and email");
        await Button(page, "Change password").ClickAsync();
        await CheckAsync(page, Heading(page, "Change your password"), "change password");
        await page.GetByLabel("Current password").FillAsync("x");
        await Button(page, "Save password").ClickAsync();
        await CheckAsync(page, page.GetByRole(AriaRole.Alert), "change password, a problem");
        await Button(page, "Cancel").ClickAsync();
        await Button(page, "Change email address").ClickAsync();
        await CheckAsync(page, Heading(page, "Change your email address"), "change email address");

        await page.GotoAsync(BrowserHost.Issuer + "/account/apps");
        await CheckAsync(page, Button(page, "Remove access for Heimdall demo SPA"), "apps with access");
        await Button(page, "Remove access for Heimdall demo SPA").ClickAsync();

        // A second device, so that the page has every part.
        await using (var other = await NewContextAsync(theme))
        {
            await SignInAsync(await other.NewPageAsync());
            await page.GotoAsync(BrowserHost.Issuer + "/account/sessions");
            await CheckAsync(page, Button(page, "Sign out of all other sessions"), "devices and sessions");
            await Button(page, "Sign out of all other sessions").ClickAsync();
            await CheckAsync(page, page.GetByText(Host.Email + " is signed out of all other sessions."), "devices and sessions, after a sign-out");
        }

        await page.GotoAsync(BrowserHost.Issuer + "/account/logout");
        await CheckAsync(page, Heading(page, "Sign out of Heimdall?"), "sign out, one account");

        await page.GotoAsync(Authorize("&prompt=select_account"));
        await CheckAsync(page, Heading(page, "Choose an account"), "picker");
        await Button(page, "Use another account").ClickAsync();
        await EnterAccountAsync(page, Host.SecondEmail, Host.SecondPassword);
        await page.WaitForURLAsync(new Regex("^https://demo\\.localhost:4300/"));

        await page.GotoAsync(BrowserHost.Issuer + "/account/logout");
        await CheckAsync(page, Button(page, "Sign out " + Host.SecondEmail), "sign out, two accounts");
        await Button(page, "Sign out " + Host.SecondEmail).ClickAsync();
        await CheckAsync(page, page.GetByText(Host.SecondEmail + " is signed out."), "sign out, after one");

        await page.GotoAsync(Authorize("&prompt=select_account"));
        await CheckAsync(page, Button(page, "Forget " + Host.SecondEmail), "picker, signed-out account");

        await page.GotoAsync(BrowserHost.Issuer + "/account/logout");
        await page.Locator(".hd-actions button").ClickAsync();
        await CheckAsync(page, Heading(page, "Account signed out"), "signed out");

        AssertNoViolation();
    }

    /// <summary>The keyboard alone signs in, and each control that gets the focus shows it.</summary>
    [BrowserFact]
    public async Task The_keyboard_reaches_every_control_and_is_never_trapped()
    {
        await using var context = await NewContextAsync();
        var page = await context.NewPageAsync();
        await page.GotoAsync(Authorize());
        await Expect(page.GetByLabel("Email address")).ToBeVisibleAsync();
        await page.Keyboard.PressAsync("Tab");
        await Expect(page.GetByLabel("Email address")).ToBeFocusedAsync();
        await page.Keyboard.TypeAsync(Host.Email);
        await page.Keyboard.PressAsync("Enter");

        var password = page.GetByLabel("Password", new() { Exact = true });
        await Expect(password).ToBeFocusedAsync();

        // Tab goes round the page. A trap would never come back to the password field.
        var stops = new List<string>();
        for (var i = 0; i < 20; i++)
        {
            await page.Keyboard.PressAsync("Tab");
            var stop = await page.EvaluateAsync<string>(
                """
                () => {
                  const e = document.activeElement;
                  if (e === null || e === document.body) return '';
                  const style = getComputedStyle(e);
                  const ring = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
                  return (e.id || e.getAttribute('aria-label') || e.textContent.trim()) + (ring ? '' : ' [no focus ring]');
                }
                """);
            if (stop == "password")
            {
                break;
            }

            stops.Add(stop);
        }

        Assert.True(stops.Count < 20, "The focus never came back to the password field.");
        Assert.DoesNotContain(stops, stop => stop.EndsWith("[no focus ring]", StringComparison.Ordinal));
        // The order after the password field, then the control before it. Browsers differ in how they wrap around.
        Assert.Equal(["Show password", "Sign in", "Forgot password?"], stops.Where(stop => stop.Length > 0).Take(3));
        await password.FocusAsync();
        await page.Keyboard.PressAsync("Shift+Tab");
        await Expect(Button(page, "Change email")).ToBeFocusedAsync();

        await password.FocusAsync();
        await page.Keyboard.TypeAsync(Host.Password);
        await page.Keyboard.PressAsync("Enter");
        await page.WaitForURLAsync(new Regex("^https://demo\\.localhost:4300/"));
    }

    /// <summary>Checks one state. All findings of a test come out together.</summary>
    private async Task CheckAsync(IPage page, ILocator ready, string state)
    {
        await Expect(ready.First).ToBeVisibleAsync();
        // A color transition that is not done would give axe a color that the user sees for 120 ms only.
        await page.EvaluateAsync(
            "() => Promise.allSettled(document.getAnimations().filter(a => a instanceof CSSTransition).map(a => a.finished))");
        var result = await page.RunAxe(Wcag);
        _found.AddRange(result.Violations.Select(v =>
            $"{state}: {v.Id} at {string.Join(", ", v.Nodes.Select(n => $"{n.Target} {n.Any.FirstOrDefault()?.Message}"))}"));
    }

    private void AssertNoViolation() => Assert.True(_found.Count == 0, string.Join(Environment.NewLine, _found));
}
