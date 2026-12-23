# DR-022: A user can sign in with a passkey

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#31).
- Affects: D13, D14, the sign-in page of `frontend-design.md`, and new decisions D79 to D90.

## Before

A user signs in with an email address and a password. There is no other way and no second factor.

## After

A passkey is a second way to sign in, and it is complete by itself. The password stays. The design is in [passkey-design.md](../passkey-design.md).

## Reason

A passkey resists phishing. The browser uses it only on the host that made it, and Heimdall stores only a public key.

## Not chosen

- A passkey as a second factor after the password: the password step would stay open to phishing.
- The passkey support of ASP.NET Core Identity: it works only with the Identity user store.
- A password reset that keeps the passkeys: a person who had the session could have added one.

## Risk

The `Fido2` library is a new dependency in the sign-in path. The NuGet audit and Dependabot watch it.

## Consequences

- A password reset removes the passkeys of the user.
- A renamed tenant host breaks its passkeys.
- The ID token gets the `amr` claim.
