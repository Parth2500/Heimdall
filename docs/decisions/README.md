# Decision records

The current decisions are in the decision tables: D1 to D108 in the [threat model](../threat-model.md), and U1 to U22 in the [front-end design](../frontend-design.md). A table shows only what is true now.

A decision record keeps the history. Each record is one change to a decision: what was true before, what is true after, and the reason. A correction to the first draft also gets a record. A new decision gets a row in its table and no record.

## Rules

- Write a record in the same commit as the change.
- Do not change a record after its commit, except to set its status to "Superseded" and name the new record.
- Use the next number. Keep the sections: Before, After, Reason, Consequences.
- Name who decided: the owner, or Claude with the owner's go-ahead.

## Records

| Record | Date | Change |
|---|---|---|
| [DR-001](001-angular-for-all-ui.md) | 2026-10-18 | Angular for all user interfaces |
| [DR-002](002-claude-writes-the-implementation.md) | 2026-10-18 | Claude writes the implementation |
| [DR-003](003-code-reuse-revokes-the-family.md) | 2026-10-18 | Code reuse revokes the token family |
| [DR-004](004-exact-redirect-uris-no-implicit.md) | 2026-10-18 | Follow RFC 9700: no implicit flow, exact redirect URIs |
| [DR-005](005-signing-keys-and-token-tables.md) | 2026-10-18 | Signing keys for each tenant, and a table for token families |
| [DR-006](006-rls-tenant-set-at-connection-open.md) | 2026-10-19 | Row-level security sets the tenant when a connection opens |
| [DR-007](007-visual-direction.md) | 2026-10-19 to 2026-10-25 | Visual direction of the account pages: U13, then U15, then U16 |
| [DR-008](008-self-hosted-fonts-in-csp.md) | 2026-10-23 | The account pages may load fonts from Heimdall's own origin |
| [DR-009](009-keep-pkce-for-all-and-patch-the-suite.md) | 2026-10-28 | Keep PKCE for all clients and patch the conformance suite |
| [DR-010](010-userinfo-reads-the-family.md) | 2026-10-28 | /userinfo reads the token family (D44) |
| [DR-011](011-private-key-jwt.md) | 2026-10-28 | Confidential clients can use private_key_jwt |
| [DR-012](012-pnpm-replaces-npm.md) | 2026-10-31 | pnpm replaces npm for the Angular workspace |
| [DR-013](013-several-sessions-in-one-browser.md) | 2026-11-12 | One browser holds several sessions (#41) |
| [DR-014](014-sign-out-of-one-account.md) | 2026-11-12 | A sign-out ends one account and keeps the cookie (#41) |
| [DR-015](015-account-features-first-in-phase-3.md) | 2026-11-14 | Phase 3 starts with account features, for one shared tenant |
| [DR-016](016-sign-in-in-two-steps.md) | 2026-12-14 | The sign-in page has two steps (#41) |
| [DR-017](017-registration-and-password-reset.md) | 2026-12-15 | Registration, email verification, and password reset are in scope (#28) |
| [DR-018](018-persisted-consent.md) | 2026-12-16 | Consent persists until the user removes it (#27) |
| [DR-019](019-loopback-redirect-port.md) | 2026-12-16 | A loopback redirect URI of a public client may use any port (#150) |
| [DR-020](020-no-limit-that-one-caller-can-use-up-for-others.md) | 2026-12-16 | No rate limit that one caller can use up for others (#136) |
| [DR-021](021-budgets-for-each-client-and-user.md) | 2026-12-16 | A budget for each client and user (#153) |
| [DR-022](022-passkeys.md) | 2026-12-16 | A user can sign in with a passkey (#31) |
| [DR-023](023-amr-mfa-for-passkeys.md) | 2026-12-16 | A passkey sign-in reports `mfa` (#31) |
| [DR-024](024-passkey-rate-limit.md) | 2026-12-16 | A rate limit for passkey requests (#31) |
| [DR-025](025-demo-uses-the-client-library.md) | 2026-12-16 | The demo SPA uses the Heimdall client library (#42) |
| [DR-026](026-demo-spa-audience.md) | 2026-12-16 | The demo SPA has the sample API as its audience (#43) |
| [DR-027](027-challenge-and-stuffing-alert-later.md) | 2026-12-17 | The sign-in challenge and the stuffing alert are later work |
| [DR-028](028-own-server-behind-cloudflare.md) | 2026-12-24 | Heimdall runs on one server behind a Cloudflare Tunnel |
| [DR-029](029-encrypted-signing-keys.md) | 2026-12-24 | The signing keys are encrypted in the database (#34) |
| [DR-030](030-sign-out-deletes-unused-codes.md) | 2026-12-24 | A sign-out also deletes the unused codes of the session (#192) |
| [DR-031](031-reset-deletes-codes-and-notices-need-email.md) | 2026-12-24 | A password reset deletes the unused codes, and a notice needs an email service (#191) |
