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
| `acquireTokenSilent({ resource })` | Gives a token for one API (RFC 8707). Register that audience for the client. |
| `getAccounts()`, `selectAccount()` | The signed-in account, and the account picker of Heimdall. |
| `logout()` | Drops the tokens in memory, revokes the refresh token, and signs out at Heimdall. |
| `clearSession()` | Drops the tokens in memory only. Heimdall gets no request, so the session there stays. |
| `heimdallGuard` | Sends a user with no session to Heimdall. |

`acquireTokenSilent` throws `InteractionRequiredError` when the user must sign in again.

A renewal can be in progress when you call `logout()` or `clearSession()`, or when a new sign-in completes. The library drops the answer of that renewal. The caller that waits for it gets an `InteractionRequiredError`. Call `getAccounts()` to see if a new session exists.

## More than one API

A Heimdall token names one audience. Give each protected URL its `resource`:

```ts
provideHeimdall(config, [
  { url: 'https://api.orders.example.com', resource: 'https://api.orders.example.com' },
  // Needed when the client has an audience of its own.
  { url: 'https://acme.example.com/oauth/v1/userinfo', resource: 'https://acme.example.com/oauth/v1/userinfo' },
]);
```

The library keeps one token for each API in memory. It runs one refresh at a time.

The sample API (`samples/Heimdall.SampleApi`) shows the API side. It is for development only.

## Rules that you cannot change

- Tokens are in memory only. A reload loses them, so call `loginRedirect` again.
- The tokens are bound to a DPoP key. Your API must check the proof. `AddHeimdallJwtBearer` of `Heimdall.AspNetCore` does this.
- There is no hidden iframe.
