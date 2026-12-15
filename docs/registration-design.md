# Registration, Email Verification, and Password Reset: Design Note (#28)

Status: **Approved** (2026-12-15). The owner approved the note and all eight recommendations in section 8 (DR-017). R1 to R11 are D57 to D67 in the [threat model](threat-model.md). Build steps are in section 10.

This note designs recorded scope (DR-015). It changes one statement: the threat model says that registration and reset are out of scope. It also covers the breached-password check (#29, D14).

## 1. Goal

A person creates an account in a tenant without an administrator. The person proves control of the email address. A user who forgot a password sets a new one.

## 2. What exists today

- Only `seed-dev` creates a user. A user has an email, a password hash, a status, and `password_changed_at`. A user has no name.
- `email_verified` is always `false`.
- `PasswordPolicy` checks the length. It does not check breached passwords.
- Heimdall sends no email.
- A password change ends the sessions of the user (`password_changed_at`). No code path changes a password.
- The mockups show the flows: `Signup-*`, `Forgot-Password`, `Reset-Password`, `Email-Code`, `Email-Reset`, `Email-Security`.

## 3. Terms

| Term | Meaning |
|---|---|
| Email challenge | One stored attempt to prove control of an email address. It has a purpose (sign-up or reset), a code hash, an expiry, and an attempt count. |
| Code | Six random digits that Heimdall sends by email. |
| Challenge cookie | A `__Host-` cookie with a random secret. It binds a challenge to the browser that started it. |
| Outbox | A table of emails that wait for delivery. |

These terms are in the glossary of the threat model.

## 4. Proposed decisions

| ID | Decision | Reason |
|---|---|---|
| R1 | The user enters a six-digit code on the page. The email has no link. A code works once, for 10 minutes, and for 5 attempts. | The mockups use a code. A link scanner cannot use a code. The attempt limit keeps the chance of a guess at 5 in 1,000,000 for each challenge. |
| R2 | A challenge works only with its challenge cookie. The server stores an HMAC of the code and a hash of the cookie secret. | An attacker who reads or guesses a code needs the browser too. |
| R3 | Sign-up and reset give the same answer for every email address. For a sign-up with a known address, Heimdall sends a "you already have an account" email with no code. For a reset with an unknown or disabled account, Heimdall sends a "no account can be reset" email with no code (question 6). | An answer about the account is an enumeration oracle (D5). |
| R4 | A request only writes to the outbox. A background job sends the email. | The response time does not show if the account exists (R3). A slow mail server does not block a request. The back-channel logout job has the same pattern. |
| R5 | One address gets at most 1 email each minute, 3 each hour, and 10 each day. The limit counts by normalized address, with or without an account. Over the limit, the answer is the same 204, and Heimdall sends nothing. One IP address can start at most 10 challenges each hour, and then gets 429. The values are configuration. | Heimdall must not be a tool to flood a mailbox. A visible per-address refusal would show facts about an account. The IP refusal is about the network only (U4). |
| R6 | Heimdall creates the user row only after the code and the password are accepted. A correct code sets `email_verified_at`. | An unproven address creates no account. Nobody can reserve the address of another person. |
| R7 | Sign-up is open by default. The tenant setting `registration` closes it. A closed tenant shows no sign-up link and refuses the endpoints. | DR-015, decision 2. |
| R8 | Sign-up and reset start only from a stored authorization request, as sign-in does (U4). | No return URL comes from the browser. |
| R9 | A reset ends every session of the user, revokes every token family, and queues the back-channel logouts, in one transaction. There is no checkbox to keep them. | A person resets a password when someone else may have it. The `Reset-Password` mockup shows a checkbox. |
| R10 | Heimdall sends a security email after each password change. | The owner of the account learns of a takeover. |
| R11 | The password step refuses a breached password (D14). | See section 8, question 1. |

The code has only 1,000,000 values, so a plain hash does not protect it after a database leak (R2). The HMAC key comes from configuration or a secret store, never from the database (#34).

A code check first runs one conditional `UPDATE` that adds 1 to `attempts`, only when `attempts < 5` and the row is not expired. Then it compares. Parallel guesses cannot pass the limit. Code redemption uses the same pattern.

**Dependency on #68.** Each server has its own Data Protection key ring today. A server cannot open an outbox row that another server encrypted. #68 must be done before Heimdall runs on two servers.

## 5. Data and endpoints

| Item | Content |
|---|---|
| `users` | New: `name` (at most 100 characters) and `email_verified_at`. |
| `email_challenges` | New, tenant-owned, row-level security. Purpose, normalized email, name, code HMAC, cookie hash, attempts, `expires_at`, `verified_at`, request ID. The purge job deletes a row 24 hours after its expiry. |
| `email_outbox` | New, tenant-owned, row-level security. Recipient, template, values, attempts, `next_attempt_at`. A row with a code holds it until delivery. The values are encrypted with Data Protection (see #68). A sent row is deleted. |
| `POST /session/v1/signup` | Name, email, request ID. Always 204 with the challenge cookie. |
| `POST /session/v1/reset` | Email, request ID. Always 204 with the challenge cookie. |
| `POST /session/v1/challenge/code` | The code. 204, or one generic 400. |
| `POST /session/v1/challenge/password` | The new password. Needs a verified challenge. Creates or updates the user, signs the user in, and deletes the challenge. |

Each `POST` has the three CSRF layers of the login API. A challenge has one purpose, so a sign-up code cannot reset a password.

## 6. Pages

- `/account/signup`: details, code, password, then the stored request continues.
- `/account/reset`: email, code, new password, then the stored request continues.
- The sign-in page gets "Create an account" and "Forgot password?".

## 7. Threats (STRIDE)

| STRIDE | Threat | Mitigation |
|---|---|---|
| Spoofing | An attacker starts resets and guesses the code. | Each challenge allows 5 attempts (R1). Each address gets 10 challenges each day (R5). That is 50 guesses in 1,000,000 each day, about 2 percent in a year for one targeted account. The challenge cookie does not stop this attacker (question 7). |
| Spoofing | An attacker starts a reset and asks the victim for the code. | The email says that Heimdall never asks for the code. A reset sends a security email (R10). Passkeys (#31) reduce this risk later. |
| Spoofing | An attacker creates an account with the address of another person. | No account exists without the code (R6). |
| Tampering | CSRF starts a sign-up or sets a password. | The three CSRF layers, and the `SameSite` challenge cookie. |
| Repudiation | A user says they did not reset the password. | Audit events for the start, the code result, and the change. |
| Information disclosure | Sign-up or reset shows which addresses have accounts. | R3 and R4. Both paths write one challenge row and one outbox row before the response. |
| Information disclosure | The breached-password call shows facts about a password. | Heimdall sends 5 characters of a SHA-1 hash, never the password. It asks the API to pad the response (`Add-Padding`), so the response size shows less. |
| Denial of service | The breached-password API does not answer. | Sign-up and reset fail at the password step (question 1). Sign-in does not call the API. |
| Information disclosure | A code appears in a log. | No log and no audit event holds a code. The development mail sink is the exception, and it runs only in Development. |
| Denial of service | Mail flooding, or many Argon2id hashes. | R5. The hash runs only after a verified challenge, inside the existing hash limit. |
| Denial of service | An attacker uses up the codes of a victim, so the victim cannot reset. | Accepted. The limit ends after one day at most. The victim can still sign in with the password. |
| Elevation of privilege | A token family survives a reset. | R9. |

A risk that remains: a person who controls the mailbox controls the account. Multi-factor authentication (#31) is the defense.

## 8. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | Breached-password list (#29): the Have I Been Pwned range API, or a local list? | The range API. It sends 5 characters of a SHA-1 hash, never the password. If the API does not answer, the password step fails and asks the user to try again. A local list needs no outbound call. A small list misses most breached passwords. A large list adds gigabytes to a deployment. Both get old. |
| 2 | How does Heimdall send email? | SMTP with MailKit, a new dependency. Microsoft does not recommend `System.Net.Mail.SmtpClient` for new work. In Development, Heimdall writes each email to a file. |
| 3 | Does sign-up collect a name? | Yes, one field. The `profile` scope then has a `name` claim. |
| 4 | Does sign-up show a terms and privacy checkbox, as the mockup does? | No. No terms exist. Add it when they exist. |
| 5 | What is "account recovery" beyond a password reset by email (DR-015)? | Nothing in this step. Recovery without the mailbox needs an administrator (#32) or a second factor (#31). |
| 6 | For a reset with no account, does Heimdall send an email or nothing? | Send it (R3). Both paths then do the same work. It matches the sign-up email for a known address. Silence sends less mail, but the two paths differ by one write. |
| 7 | Is a 2 percent yearly chance to guess the code of one targeted account acceptable? | Yes, until passkeys (#31). The other choice is an 8-digit code: about 0.02 percent, but more to type, and it differs from the mockups. |
| 8 | R9 removes the "Sign out of all other devices" checkbox of the approved `Reset-Password` mockup. Do you agree? | Yes. A reset must end the access of an attacker. |

## 9. Not in this work

A password change for a signed-in user, a change of email address, invitations, profile completion, and passkeys.

## 10. Build steps after approval

Each step has its tests and one commit.

1. Email: outbox, job, SMTP sender, development sink, runbook.
2. Sign-up: challenge table, migration, endpoints, `name` and `email_verified`.
3. Breached-password check (#29).
4. Password reset, with R9 and the security email.
5. Pages, with accessibility checks (U12).
6. Threat model, schema design, domain model, diagrams, client guide, `CHANGELOG.md`, conformance run.
