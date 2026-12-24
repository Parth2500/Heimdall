# DR-031: A password reset deletes the unused codes, and a notice needs an email service (#191)

- Date: 2026-12-24
- Status: Accepted. Decided by Claude. The owner asked for the work on #191 without questions, and reviews the decision in the pull request.
- Affects: D57 and D58 (one more use), D65 and D66 (changed).

## Before

A password reset ended every session and revoked every token family. An authorization code that no client had redeemed yet stayed valid for the rest of its 5 minutes. DR-030 left this open.

D66 said that Heimdall sends a security email after each password change. The only change was a reset, which already needs email.

An email challenge had two purposes: sign-up and reset.

## After

A reset and a password change delete the unredeemed codes of the user before they revoke the families.

A signed-in user can now change the password (D105, D106). When the deployment has no email service, Heimdall changes the password and queues no notice (D108).

An email challenge has a third purpose, the change of an email address (D107).

## Reason

`/token` does not read the session. So an attacker who had a code could redeem it after the reset and get a new token family. That is the access that a reset must end.

The owner runs Heimdall with no email service. A queued notice there can never arrive. It only fills the log with failed sends.

## Consequences

A client that redeems its code after a reset or a change gets `invalid_grant`.

On a deployment with no email service, a user gets no notice of a password change. The audit event `password.changed` is the only record.
