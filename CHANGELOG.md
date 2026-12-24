# Changelog

This file lists the changes that matter to a client developer or an operator. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Heimdall has no release yet, so all entries are under "Unreleased", by phase and date. Each decision change also has a [decision record](docs/decisions/README.md).

## Unreleased

### Phase 3: Breadth

#### 2026-12-24

- Added: the page `/account/security` ("Password and email", #191, D105 to D108). A signed-in user changes the password or the email address with the current password. A password change ends every other session and every refresh token of the user. An email change needs a code from the new address, and `sub` stays the same. The API is `POST /session/v1/password`, `POST /session/v1/email`, and `POST /session/v1/email/confirm`.
- Changed: a password reset now also deletes the authorization codes that no client redeemed (DR-031). A client that redeems one later gets `invalid_grant`.
- Added (operators): the migration `AddCredentialChange`. Without an SMTP server, users can change their password but not their email address.
- Added: `Heimdall.AspNetCore` receives back-channel logouts (#174). `AddHeimdallBackchannelLogout` and `MapHeimdallBackchannelLogout` check the `logout_token` and end the app's cookies of that session, on every server that shares the app's `IDistributedCache`. See [Sign out](docs/integration/sign-out.md#aspnet-core-with-heimdallaspnetcore).
- Changed: `AddHeimdallOpenIdConnect` reads the signing keys again every 10 minutes, as `AddHeimdallJwtBearer` does. Before, it was 12 hours.
- Added (operators): backup and restore for the Docker Compose deployment (#187, D102, D103). `backup.sh` writes an encrypted file. `restore.sh` ends every session, token, and code that the backup brings back. See the [guide](docs/backup-restore.md).
- Added: `Heimdall.AspNetCore` accepts a shared store for used DPoP proofs (#181). An API on more than one server registers an `IDpopReplayStore`, and a proof then works once on all servers together. The default store stays in the memory of one server. See [Validate access tokens](docs/integration/validate-access-tokens.md#aspnet-core-with-heimdallaspnetcore).
- Added: a Docker Compose deployment for one server behind a Cloudflare Tunnel (`deploy/`, [guide](docs/deploy-cloudflare.md)). It also works without a domain, with a small Worker on a free `workers.dev` address. It runs with Docker or with rootless Podman.
- Added: a production key store (#34, D97). Heimdall encrypts the signing keys in the database with a master key from a file. Outside Development, set `Heimdall:KeyStore:MasterKeyPath`. Run the migration `WidenPrivateKeyRef` first.
- Added: the page `/account/sessions` ("Devices and sessions", #192, D98 to D101). A user sees where their account is signed in, and ends one session, all other sessions, or every session. A sign-out everywhere also ends refresh tokens from sign-ins whose session is over. The API is `GET /session/v1/sessions`, `POST /session/v1/sessions/end`, and `POST /session/v1/sessions/end-all`.
- Changed: a sign-out now also deletes the authorization codes of that session that no client redeemed (DR-030). A client that redeems one later gets `invalid_grant`.
- Added (operators): the migration `AddSessionDevice` adds the nullable column `device` to `sessions`. It holds a short name such as `Firefox on Windows`.
- Added: admin commands for operators (#186, D92 to D95): `create-tenant`, `register-client`, `rotate-secret`, `disable-user`, and `enable-user`. Each one writes an audit event in the same transaction. See the [operations runbook](docs/operations.md#admin-commands).
- Added: the admin commands `create-user` and `set-registration` (D104). An operator can create accounts and close sign-up on a deployment that has no email service.
- Changed: an unknown command name stops the program with exit code 2. Before, it started a server.
- Added: all servers share one Data Protection key ring in the database (#68, D91). A sign-in page or a sign-out from one server now works at another server and after a restart. Any server can send the emails of the outbox. The migration `AddDataProtectionKeys` creates the table.
- Changed (operators): outside Development, a server does not start without `Heimdall:DataProtection:CertificatePath`. `ConnectionStrings:HeimdallPlatform` is now also needed for sign-in. See "Data Protection key ring" in the [runbook](docs/operations.md). During the update to this version, open sign-in pages must load again, and emails that wait in the outbox are dropped.
- Fixed: the JWKS and discovery failed when the database was down for longer than one minute. They now keep the last good keys and tenants for at most 1 hour (#76, D96). Token issuance still fails. Operators: `Heimdall:SigningKeys:LastGoodLimit`.
- Fixed: `Heimdall.AspNetCore` with a client secret failed to sign in with `invalid_request`. The package now sends the secret in the `Authorization` header, to the PAR endpoint and to the token endpoint.
- Security: the settings of an app can no longer replace the token checks of `Heimdall.AspNetCore` (#182). Before, a validator delegate or a signing key on `TokenValidationParameters` replaced a check. An outside caller could not do this.
- Changed: `Heimdall.AspNetCore` compares the audience exactly. Before, it also accepted the audience with a slash at the end. It accepts only the configured issuer, also when the metadata names another one.
- Fixed (documents): the ASP.NET Core recipe failed at the PAR endpoint, because it sent the client secret in the form body there.
- Fixed (browser library): a renewal in progress can no longer bring back a session after `clearSession()` or `logout()`, or replace the user of a new sign-in (#182). `logout()` now drops the tokens in memory before it sends its requests.
- Fixed: some malformed requests got `500` instead of an OAuth error (#75). They had a NUL character, half of a surrogate pair in a JWT (`"\ud800"`), or only white space in a code, token, or secret. They now get the error of any other malformed value, such as `invalid_request` or `invalid_client`.
- Added: coverage-guided fuzzing of the parsers (#75), each week in CI. See `docs/development.md`.

#### 2026-12-17

- Fixed (documents): `email_verified` is `true` for a user who entered the sign-up code. Two client pages said that it is always `false`.

#### 2026-12-16

- Added: a browser client library in `ui/projects/client` (#42): redirect and popup sign-in, renewal, sign-out, and an Angular adapter. It is not on npm yet. The demo SPA uses it. It gets one token for each API with `resource`.
- Added: a sample API in `samples/Heimdall.SampleApi` (#43). The demo SPA calls it.
- Changed (development): `demo-spa` now has the sample API as its default audience. Run `seed-dev` again.
- Added: `Heimdall.AspNetCore` with `AddHeimdallJwtBearer` and `RequireScope` for .NET APIs, and `AddHeimdallOpenIdConnect` for .NET web apps (#43). It is not on NuGet yet. It accepts a DPoP-bound token with a proof of its key (RFC 9449).
- Added: passkey registration in the session API (#31): `POST /session/v1/passkeys/options` and `POST /session/v1/passkeys`. The sign-in must be at most 10 minutes old. The user gets an email. The account pages do not use it yet.
- Changed: passkey requests have their own limit, 20 each minute for each IP (`Heimdall:RateLimits:Passkey`, DR-024). Only the check of a passkey sign-in uses the sign-in limit.
- Added: the account pages offer passkeys (#31): "Use a passkey" at sign-in, and `/account/passkeys` to add and remove them.
- Added: `GET /session/v1/passkeys` and `POST /session/v1/passkeys/remove` (#31). A removal needs a sign-in at most 10 minutes old, and the user gets an email.
- Added: passkey sign-in in the session API (#31): `POST /session/v1/passkey-login/options` and `POST /session/v1/passkey-login`.
- Added: ID tokens have `amr`: `["pwd"]` for a password sign-in, `["pop","mfa"]` for a passkey sign-in (RFC 8176). Discovery lists `amr` in `claims_supported`.
- Changed: a password reset removes every passkey of the user (D88). The reset email says so.

- Changed: the `/token` budget of a public client is for each of its users, 30 each minute (#153, `Heimdall:RateLimits:PublicClientUserIssuance`, DR-021). One user can no longer cause `429` for the others. A refused request leaves the code or refresh token unused.
- Fixed: the `/userinfo` budget of a user is for each client, so one client cannot use it up for another (DR-021).
- Added: `/revoke` limits (#136, DR-020). A public client gets 60 requests each minute for each IP. A confidential client gets 300 successful calls each minute. There is no limit for each `client_id` at `/authorize` and no limit for each tenant. Operators: `Heimdall:RateLimits:PublicRevocation` and `ClientRevocation`.
- Fixed: a `/par` request of a public client no longer uses the issuance budget of the client. Anyone could use up that budget and block `/token` for its users. Public pushes now get 60 requests each minute for each IP (`Heimdall:RateLimits:PublicPush`, DR-020).
- Added: two rate limits (#136). `/userinfo` allows 120 reads each minute for each user. `/introspect` allows 600 successful calls each minute for each client. A refused request gets `429` with `Retry-After`. Operators: `Heimdall:RateLimits:UserInfoSubject` and `ClientIntrospection`.
- Changed: a public client that registers `http://127.0.0.1/...` or `http://[::1]/...` without a port can use any port (#150, D78, DR-019). Native apps need this. Every other redirect URI still matches exactly.
- Added: persisted consent (#27, D68 to D77, DR-018). The client guide (`sign-in-users.md`, `register-a-client.md`, `errors-and-limits.md`, `refresh-tokens.md`) and the diagrams 02, 04 and 06 describe it. Steps 1 and 2: An approval on the consent page is stored for the user and the client. A later request that the consent covers gets a code with no page. A request with more scopes shows the page. `prompt=consent` always shows it. `prompt=none` with a request that is not covered returns `consent_required`.
- Added: consent removal (step 3, D71, D75). One transaction revokes the consent, every unrevoked token family of the user and client (reason `consent_removed`), and every unredeemed authorization code of the user and client. The refresh token and the access token of that client stop working. The Heimdall session and other clients stay. The audit log gets `consent.revoked`. 
- Added: `GET /session/v1/consents` lists the apps that each signed-in account of the browser allowed. `POST /session/v1/consents/revoke` (`sid`, `client_id`) removes one app. It needs the antiforgery token and the Origin check. The user is the user of the `sid` in the browser's own list (D73). An unknown `sid` or client gets `400 invalid_request`.
- Added: the page `/account/apps` ("Apps with access", U20) lists the allowed apps of each signed-in account, with "Remove access". The consent page has a "asks for more access" variant with the new scopes first and "Already allowed" below. The account picker links to the apps page. The consent page no longer says that Heimdall asks again next time.
- Changed: the removal deletes the unredeemed codes before it revokes the families, so a redemption at the same time cannot leave a live family.
- Added: `GET /session/v1/consent` returns `already_allowed`, and `scopes` now lists only the scopes that need a decision.
- Added: the migration `AddConsents` creates the `consents` table and copies one consent for each user and client with an active family of a client that requires consent (D72).

#### 2026-12-15

- Added: sign-up. `POST /session/v1/signup`, `/challenge/code` and `/challenge/password` send a six-digit code by email, then create the user with a verified address. Every address gets the same answer (D57 to D64, DR-017). Operators: set `Heimdall:Registration:CodeKey`.
- Added: the account pages `/account/signup` and `/account/reset` (U19), and "Create an account" and "Forgot password?" on the sign-in page. `GET /session/v1/accounts` has a new field `can_register`: false when the tenant closed sign-up.
- Added: password reset (D65, D66). `POST /session/v1/reset` sends a code to a known account, and a "no account" email to any other address, with the same answer. The password step (`/challenge/password`) then changes the password, ends every session of the user, revokes every token family (reason `password_reset`), queues back-channel logouts, sends a security email, and signs the user in on this browser. A closed sign-up does not stop a reset.
- Added: the breached-password check (#29, D14, D67). `POST /session/v1/challenge/password` answers `400 breached_password` for a password in the Have I Been Pwned list. If the check does not answer, it answers `503` and keeps the challenge. Operators: see `Heimdall:BreachCheck`.
- Changed: `/userinfo` releases `name` with the `profile` scope. `email_verified` is true for users who signed up with a code. Discovery lists `profile` and `name`.
- Added: tenants have `registration_open` (default true). New rate limit `Challenge` (10 per hour for each IP).
- Changed: the "Sign out" link on the account picker keeps the sign-in in progress. After the sign-out, the page returns to the picker (#140).
- Changed: the signed-out page no longer says "You are signed out" when other accounts stay signed in. It now says "Account signed out" (#140).
- Fixed: a sign-in request that the Origin or antiforgery check refuses no longer takes a sign-in permit. A page on another site could use up the 5 permits of a visitor (#137).
- Added: the email outbox and its job, with an SMTP sender (MailKit) and a file sink for Development. Nothing sends email yet: sign-up and reset use it next. The new table `email_outbox` needs the migration `AddEmailOutbox`. The runbook has the settings in `Heimdall:Email` (#28, D60).
- Added: `/userinfo` has a rate limit of 600 requests each minute for each IP (`Heimdall:RateLimits:UserInfo`). Before, it had none (#136).
- Added: `seed-dev` creates a second development user, `bob@acme.localhost`, and the Bruno collection has a folder for the account picker requests (#141).

#### 2026-12-14

- Added: the account picker page at `/account/select-account`. The server redirected there before, but did not serve the page (#41).
- Changed: the sign-in page asks for the email first, then for the password (U18).
- Added: the sign-out confirm page lists several accounts and ends one or all.
- Changed: `/session/v1/accounts` sets `sign_in_sid` also for `prompt=login` and `max_age`, when one signed-in account fits.
- Added: "Switch account" in the demo SPA.
- Fixed: the integration tests pin `Microsoft.Bcl.Cryptography` 10.0.16 (GHSA-jhxf-6qff-p2jg). The server did not reference the package.

#### 2026-12-05

- Added: operators must offer the hybrid post-quantum key exchange `X25519MLKEM768` at every TLS endpoint in front of Heimdall. Kestrel on Linux with OpenSSL 3.5 or later offers it by default. See the runbook for the check (D56).

#### 2026-11-12

- Changed: one browser can hold up to five signed-in accounts of a tenant. The session cookie holds a list of session IDs (D12, D50, DR-013). The account picker and `prompt=select_account` follow (#41).
- Changed: a second sign-in of the same user in the same browser keeps the session and its `sid`. The ID token of the next sign-in has the same `sid` and a new `auth_time`. Before, the second sign-in started a new session, and a later sign-out did not revoke the token families of the first one (D13, DR-013).
- Added: `prompt=select_account`, `login_hint`, and `id_token_hint` at `/authorize` and `/par` (D51 to D54). With several accounts in the browser and no hint, Heimdall sends the user to the account picker. With `prompt=none`, the client gets `account_selection_required`.
- Changed: an `id_token_hint` that Heimdall cannot verify for the client is `invalid_request`. Before, `/authorize` ignored the parameter.
- Changed: RP-initiated logout ends only the account that the `id_token_hint` names. Other accounts in the same browser stay signed in (D31, DR-014).
- Changed: a sign-out keeps the session cookie. The account picker shows the account as "Signed out" until the user forgets it (D33, D55, DR-014).
- Added: the session API endpoints `/session/v1/accounts`, `/session/v1/select`, and `/session/v1/forget`. `/session/v1/logout` takes a `sid` to end one account.
- Added: the audit event `account.selected`.
- Added: the audit event `session.reauthenticated`, and the login API error `session_limit` (HTTP 409).
- Changed: dependency updates: Angular 22.2.4, vitest 5.1.0, OpenTelemetry instrumentation 1.20.2, Scalar 2.19.0, CsCheck 5.0.1, base images, and CI actions.

### Phase 2: Hardening

#### 2026-10-28

- Added: pushed authorization requests at `POST /oauth/v1/par` (RFC 9126, D40 to D43). A client can require them.
- Added: `prompt=consent`. It shows the consent page, also for a client that does not require consent. `prompt` values combine, except `none` with another value.
- Added: `scopes_supported` and `claims_supported` in discovery.
- Changed: `/userinfo` refuses an access token at once when its family is revoked: after a sign-out, a code or refresh token reuse, or `/revoke` (D44, DR-010).
- Added: the OpenID conformance results (`docs/conformance.md`) and the local suite tooling (`tools/conformance/`).
- Added: interop tests with the ASP.NET Core OpenID Connect handler and with `oidc-client-ts`.
- Added: the OpenAPI 3.1 document of the session API and its Scalar page, in Development only.
- Added: the operations runbook (`docs/operations.md`) and the decision records (`docs/decisions/`).
- Added: a Bruno collection for manual tests of each endpoint (`tools/bruno/`). It needs no browser.
- Added: `private_key_jwt` client authentication (RFC 7523, D45 to D49) at `/token`, `/revoke`, `/introspect`, and `/par`. The operator registers the client's public keys inline. `aud` must be the issuer. Each assertion works once (DR-011).
- Changed: CI runs each workflow only when its files change. A new workflow builds the server and migration images.

#### 2026-10-26

- Added: RP-initiated logout at `/oauth/v1/logout`, with a confirm page when the request has no ID token of the current session (D29 to D33).
- Added: back-channel logout. Heimdall sends a signed `logout_token` with `sid` to each client of the ended session (D34, D35).
- Added: the `sid` claim in ID tokens and the `fid` claim in user access tokens (D29).
- Changed: a sign-out revokes every token family of the session, also with `offline_access` (D33).
- Added: token introspection at `POST /oauth/v1/introspect` for confidential clients (RFC 7662, D36 to D39).

#### 2026-10-22 to 2026-10-25

- Added: DPoP (RFC 9449, D24 to D28): bound access tokens, bound refresh tokens for public clients, `dpop_jkt` at `/authorize`, and the DPoP scheme at `/userinfo`.
- Added: a group-commit audit writer.
- Added: mutation tests (Stryker.NET) and property tests (CsCheck). The property tests found two crashes on bad input, now fixed.
- Changed: the account pages took the U15 look on 2026-10-23, then the U16 Ledger card on 2026-10-25 (DR-007).

#### 2026-10-19

- Added: the client configuration cache.
- Added: OpenTelemetry traces and metrics, health endpoints, and forwarded headers from trusted proxies.
- Added: rate limits on sign-in, `/authorize`, `/token`, and `/revoke`, and a sign-in throttle for each account and source. Heimdall never locks an account.
- Added: CORS for the registered origins of browser clients (D23).
- Added: the Angular account pages (login, consent, error) and the demo SPA.

### Phase 1: Core engine

#### 2026-10-18 to 2026-10-19

- Added: the authorization code flow with PKCE `S256` for every client, and the `client_credentials` grant with an audience for each client (D22).
- Added: RS256 signing keys for each tenant, with rotation, a publish wait, and emergency removal (`remove-key`).
- Added: refresh token rotation. A reused refresh token or code revokes its family at once, with no grace window (DR-003).
- Added: Argon2id password hashing, sessions, and the login and consent API.
- Added: `/userinfo`, `/revoke`, discovery, and JWKS.
- Added: PostgreSQL row-level security on every tenant-owned table, as the second tenant layer (D20, DR-006).
- Added: the purge job.

### Phase 0: Threat model and design

#### 2026-10-18

- Added: the threat model (STRIDE for each endpoint, D1 to D22), the schema design, the domain model, and the diagrams.
