# DR-025: The demo SPA uses the Heimdall client library

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#42).
- Affects: U9 and U10 in [frontend-design.md](../frontend-design.md).

## Before

The demo SPA used `angular-auth-oidc-client`. It added DPoP and the split of token storage with its own code.

## After

The demo SPA uses `ui/projects/client`, which wraps `oidc-client-ts`. The library fixes the storage, DPoP, and renewal settings.

The client verifies the ID token with `jose`: signature, `iss`, `aud`, `exp`, and `typ`. It sends a `nonce`. `oidc-client-ts` itself checks `sub` and `nonce` only.

The client renews a token when a caller asks for one, not on a timer. All callers share one refresh request, because a refresh token works once.

## Reason

A client of Heimdall needs one call to sign in, as with MSAL. The demo is the first user of the library, so it must use it.

## Not chosen

- A wrapper over `angular-auth-oidc-client`: it works for Angular only, and it has no DPoP.
- No ID token check, because the token comes over TLS from the token endpoint. The client guide tells every client to check the signature.

## Risk

The demo no longer shows that a second certified library works against Heimdall. `ui/interop` and the ASP.NET Core tests still do.

One new package, `jose`, runs in the client.
