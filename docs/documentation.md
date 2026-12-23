# Heimdall documentation

Heimdall is an OAuth 2.1 and OpenID Connect identity provider. This documentation tells you how to connect your application to Heimdall.

Heimdall follows the standards. You do not need a Heimdall library. Use a certified OpenID Connect library for your platform, and set it up as these pages describe.

## Who this documentation is for

| You build | Start here |
|---|---|
| A browser app (Angular, React, or another single-page app) | [Sign in users](integration/sign-in-users.md), then the [Angular SPA recipe](integration/recipes/angular-spa.md). |
| A server app that signs users in (Node.js, ASP.NET Core) | [Sign in users](integration/sign-in-users.md), then the [Node.js recipe](integration/recipes/node-server.md) or the [ASP.NET Core recipe](integration/recipes/aspnet-core.md). |
| A service that calls an API with no user | [Service-to-service tokens](integration/service-to-service.md). |
| An API that accepts Heimdall access tokens | [Validate access tokens](integration/validate-access-tokens.md). |

## Quick start

1. Ask the Heimdall operator to register your client. See [Register a client](integration/register-a-client.md).
2. Get the issuer URL of your tenant, for example `https://acme.example.com`.
3. Give the issuer URL to your OpenID Connect library. The library reads the rest from discovery: `<issuer>/.well-known/openid-configuration`.
4. Use the authorization code flow with PKCE (`S256`). Heimdall refuses every other flow for user sign-in.
5. Check the `iss` parameter in the authorization response, and check the ID token. Most libraries do both for you.

## Guides

- [Concepts](integration/concepts.md): tenants, issuers, client types, and the tokens that Heimdall issues.
- [Register a client](integration/register-a-client.md): what to give the operator, and the rules for redirect URIs.
- [Sign in users](integration/sign-in-users.md): the authorization code flow with PKCE, step by step.
- [Pushed authorization requests](integration/par.md): send the sign-in parameters to Heimdall first, so the browser carries only a reference.
- [Refresh tokens](integration/refresh-tokens.md): rotation, reuse detection, and how to store refresh tokens.
- [DPoP](integration/dpop.md): bind tokens to a key that your client holds (RFC 9449). Supported at `/authorize`, `/token`, and `/userinfo`.
- [Service-to-service tokens](integration/service-to-service.md): the `client_credentials` grant.
- [Authenticate with a private key](integration/private-key-jwt.md): `private_key_jwt`, so no shared secret leaves your server.
- [Validate access tokens](integration/validate-access-tokens.md): the checks that a resource server must do.
- [Sign out](integration/sign-out.md): revocation, and what Heimdall does not support yet.
- [Errors and rate limits](integration/errors-and-limits.md): error codes, status codes, and what to do for each.

## Reference

- [Endpoint reference](integration/endpoint-reference.md): every endpoint, its parameters, and its responses.

## Recipes

Each recipe uses a client that signs in with Heimdall today, or it says that it is not tested yet.

- [Angular app with the Heimdall client library](integration/recipes/angular-library.md). Source: the demo SPA in `ui/projects/demo`.
- [Angular single-page app](integration/recipes/angular-spa.md) with `angular-auth-oidc-client`.
- [Node.js server](integration/recipes/node-server.md) with `openid-client` and `jose`. Source: the Huginn chat app.
- [ASP.NET Core](integration/recipes/aspnet-core.md) with the Microsoft OpenID Connect and JWT bearer handlers. The integration tests run the OpenID Connect handler against Heimdall. The JWT bearer part is not tested yet.

## What Heimdall supports

| Feature | Status |
|---|---|
| Authorization code flow with PKCE (`S256` only) | Supported. PKCE is required for every client. |
| Refresh tokens with rotation | Supported. Reuse revokes the family. |
| `client_credentials` grant | Supported for confidential clients. |
| Discovery and JWKS | Supported. |
| `iss` in the authorization response (RFC 9207) | Supported. |
| Resource indicators (`resource`, RFC 8707) | Supported at `/token`. |
| Userinfo endpoint | Supported. It releases `sub`, `name`, `email`, and `email_verified`. |
| Token revocation (RFC 7009) | Supported for refresh tokens. |
| DPoP (RFC 9449) | Supported: `dpop_jkt` at `/authorize`, bound access tokens, bound refresh tokens for public clients, bound tokens at `/userinfo`, and `dpop_signing_alg_values_supported` in discovery. No `DPoP-Nonce` yet. |
| Client authentication | `client_secret_basic` or `private_key_jwt` (RFC 7523) for confidential clients, one method for each client. `none` for public clients. See [Authenticate with a private key](integration/private-key-jwt.md). |
| Implicit flow, hybrid flow, password grant | Not supported, by design (OAuth 2.1, RFC 9700). |
| `response_mode=form_post` or `fragment` | Not supported. Heimdall returns the code in the query. |
| `client_secret_post`, `client_secret_jwt`, mTLS (RFC 8705), `jwks_uri` for client keys | Not supported. |
| Pushed authorization requests (RFC 9126) | Supported for every client, with an optional DPoP proof. A client can require it for itself. See [Pushed authorization requests](integration/par.md). |
| Request objects (`request`, JAR) | Not supported. |
| RP-initiated logout (`end_session_endpoint`) | Supported, with a confirm page when the request has no ID token of the current session. See [Sign out](integration/sign-out.md). |
| Back-channel logout | Supported. The `logout_token` carries `sid`. Front-channel logout is not supported, by design: browsers block third-party cookies in frames. |
| Passkeys (WebAuthn) | Supported on Heimdall's own pages. Your app changes no code. See [Passkeys](integration/sign-in-users.md#passkeys). |
| Sign-up, email code, and password reset | Supported on Heimdall's own pages. See [New users and forgotten passwords](integration/sign-in-users.md). Passwords are checked against known breaches. |
| Dynamic client registration | Not supported. The operator registers clients. |
| Token introspection (RFC 7662) | Supported for confidential clients. A sign-out or a revocation shows at once. See [Validate access tokens](integration/validate-access-tokens.md#revocation-and-logout). |
| Silent renew in a hidden iframe | Not supported, by design. Heimdall pages refuse to load in a frame. Use refresh tokens. |

Heimdall puts only what it supports in the discovery document. If a feature is not in discovery, do not use it.

Heimdall runs the OpenID Foundation conformance suite locally. See [Conformance results](conformance.md) for each result and the reason for each result that is not a pass.

## Report a security problem

Do not open a public issue. Follow [SECURITY.md](../SECURITY.md).
