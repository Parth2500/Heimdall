# DR-016: The sign-in page has two steps (#41)

- Date: 2026-12-14
- Status: Accepted. Approved by the owner with U18.
- Affects: U4 (changed), U18 (new), D55 (changed).

## Before

U4 showed one form with the email field, the password field, and the "Sign in" button.

## After

The page asks for the email, then for the password (U18). It sends one `POST` after the password step. The email step calls no endpoint. The account list also names the account to confirm for `prompt=login` and `max_age` (D55).

## Reason

The account picker needs a password step for one fixed account: for a "Signed out" row and for a new sign-in. The U16 mockups already show two steps. A call at the email step would show whether an account exists, so the step makes none (D5).

## Consequences

A user clicks twice to sign in. A password manager needs the email on the password step, so the page keeps it in a hidden `autocomplete="username"` field. A tool that fills both fields on one page must change, as `tools/conformance/run-plan.mjs` did.
