# DR-027: The sign-in challenge and the credential stuffing alert are later work

- Date: 2026-12-17
- Status: Accepted. Approved by the owner on 2026-12-17.
- Affects: the abuse controls in [CLAUDE.md](../../CLAUDE.md) and in [diagram 06](../diagrams/06-login-and-session.md).

## Before

The plan put all layered abuse controls in Phase 2.

## After

Phase 2 built the IP limits, the backoff for each account and source, and an IP block after failed client authentication.
The sign-in challenge and the alert on credential stuffing patterns are later work. No phase has them yet.

## Reason

Phase 2 is closed, and these two controls are not in the code. The documents must not show them as built.

## Consequences

A distributed guessing attack meets only the IP limits and the backoff. Heimdall raises no alert for it. Security alerts exist only for code reuse and refresh token reuse.
