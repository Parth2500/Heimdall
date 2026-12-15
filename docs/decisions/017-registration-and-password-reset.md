# DR-017: Registration, email verification, and password reset are in scope (#28)

- Date: 2026-12-15
- Status: Accepted. Approved by the owner, with all eight recommendations of the design note.
- Affects: D57 to D67 (new). The "out of scope" statement of the threat model (changed).

## Before

The threat model said that registration, email verification, password reset, and account recovery were out of scope. Only `seed-dev` created a user. Heimdall sent no email and had no code path that changed a password.

## After

A person creates an account in a tenant, proves control of the email address with a six-digit code, and sets a password. A user who forgot a password resets it the same way. A reset ends every session and revokes every token family. Heimdall sends email through an outbox and a background job. Account recovery without the mailbox stays out of scope.

## Reason

DR-015 put account features first in Phase 3. These flows are the most common route to account takeover, so the threat model must cover them before any public deployment. The design note [registration-design.md](../registration-design.md) has the threats and the eight questions that the owner answered.

## Consequences

Heimdall depends on MailKit and on the Have I Been Pwned range API. The Data Protection key ring must be shared between servers before Heimdall runs on two servers (#68). A sign-up or reset sends mail, so the mail rate limits (D61) are a new control to watch. The `Reset-Password` mockup loses its "Sign out of all other devices" checkbox (D65).
