# Angular app with the Heimdall client library

[Documentation home](../../documentation.md)

The library is in the repository (`ui/projects/client`). It is not on npm yet. The demo SPA (`ui/projects/demo`) uses it.

Register a public client with PKCE and refresh tokens. A popup returns to the same redirect URI, so register one URI.

## Set up

```ts
import { heimdallInterceptor, provideHeimdall } from 'heimdall-client/angular';

export const appConfig: ApplicationConfig = {
  providers: [
    provideHttpClient(withInterceptors([heimdallInterceptor])),
    provideHeimdall(
      {
        issuer: 'https://acme.example.com',
        clientId: 'orders-spa',
        redirectUri: `${location.origin}/callback`,
        postLogoutRedirectUri: `${location.origin}/`,
      },
      // Only these URLs get the access token.
      ['https://api.orders.example.com'],
    ),
    provideAppInitializer(async () => {
      await inject(HeimdallClient).handleRedirect();
    }),
    provideRouter(routes),
  ],
};
```

When `handleRedirect` returns `'popup'`, the page is the popup window. Show nothing more in it.

## Use

| Call | What it does |
|---|---|
| `loginRedirect()`, `loginPopup()` | Sign in. Call `loginPopup` from a click. |
| `acquireTokenSilent()` | Gives a valid access token. It renews with the refresh token. |
| `getAccounts()`, `selectAccount()` | The signed-in account, and the account picker of Heimdall. |
| `logout()` | Revokes the refresh token and signs out at Heimdall. |
| `heimdallGuard` | Sends a user with no session to Heimdall. |

`acquireTokenSilent` throws `InteractionRequiredError` when the user must sign in again.

## Rules that you cannot change

- Tokens are in memory only. A reload loses them, so call `loginRedirect` again.
- The tokens are bound to a DPoP key. Your API must check the proof. `AddHeimdallJwtBearer` of `Heimdall.AspNetCore` does this.
- There is no hidden iframe.
