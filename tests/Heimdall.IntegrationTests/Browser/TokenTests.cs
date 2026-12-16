using static Microsoft.Playwright.Assertions;

namespace Heimdall.IntegrationTests.Browser;

[Collection(BrowserGroup.Name)]
public sealed class TokenTests(BrowserHost host) : BrowserTest(host)
{
    [BrowserFact]
    public async Task A_used_refresh_token_revokes_the_family()
    {
        await using var context = await Host.NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);
        await Link(page, "Refresh and theft").ClickAsync();

        await Button(page, "Refresh now").ClickAsync();
        await Button(page, "Replay the old refresh token").ClickAsync();

        await Expect(page.GetByText("Reuse detected. The family is revoked.")).ToBeVisibleAsync();
    }

    [BrowserFact]
    public async Task A_stolen_token_is_useless_without_the_DPoP_key()
    {
        await using var context = await Host.NewContextAsync();
        var page = await context.NewPageAsync();
        await SignInAsync(page);
        await Link(page, "Refresh and theft").ClickAsync();

        await Button(page, "Steal the current refresh token").ClickAsync();

        await Expect(page.GetByText("The stolen token is useless without the key.")).ToBeVisibleAsync();
        // The page's own script cannot read the private key, so an XSS bug cannot copy it either.
        var exported = await page.EvaluateAsync<string>(
            """
            () => new Promise((resolve, reject) => {
              const open = indexedDB.open('heimdall-demo');
              open.onerror = () => reject(open.error);
              open.onsuccess = () => {
                const get = open.result.transaction('keys').objectStore('keys').get('dpop');
                get.onerror = () => reject(get.error);
                get.onsuccess = () => {
                  const key = get.result.privateKey;
                  crypto.subtle.exportKey('jwk', key).then(
                    () => resolve('exported'),
                    (error) => resolve(`${key.extractable} ${error.name}`));
                };
              };
            })
            """);
        Assert.Equal("false InvalidAccessError", exported);
    }
}
