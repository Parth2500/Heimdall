# DR-023: A passkey sign-in reports `mfa`

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#31).
- Affects: D89 and P11 of [passkey-design.md](../passkey-design.md).

## Before

The ID token of a passkey sign-in had `amr` `["pop","user"]`.

## After

It has `["pop","mfa"]`. A password sign-in still has `["pwd"]`.

## Reason

In RFC 8176, `user` is a test of user presence only. Heimdall requires user verification (D82). The sign-in proves possession of the key, and the authenticator checks the user. A client that requires `mfa` must accept it.

## Not chosen

- `["pop","user"]`: it says less than Heimdall checks.
- `["pop","user","mfa"]`: `user` adds nothing for a client.

## Risk

Heimdall does not ask for attestation (D82). So it trusts the user verification flag of the authenticator. A client that needs proof about the authenticator cannot use `amr` for that.
