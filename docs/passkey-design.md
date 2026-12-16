# Passkeys: Design Note (#31)

Status: **Approved** (2026-12-16). The owner approved the note and all five recommendations in section 8 (DR-022). P1 to P12 are D79 to D90 in the [threat model](threat-model.md). Build steps are in section 10.

This note changes recorded text in three places: D13 (a passkey is a second way to sign in), D14 (the password rules apply to passwords only), and the sign-in page in [frontend-design.md](frontend-design.md). The page text changes with build step 5.

## 1. Goal

A user signs in with a passkey. The sign-in resists phishing, because the browser uses a passkey only on the host that made it.

## 2. What exists today

- A user signs in with an email address and a password. There is no second factor.
- A sign-in makes a new session ID (D13). A session stores `auth_time`, but not how the user signed in.
- A password reset ends the sessions and the token families of the user.
- ASP.NET Core Identity has passkey support in .NET 10. It works only with the Identity user store. Heimdall does not use that store.

## 3. Terms

| Term | Meaning |
|---|---|
| Passkey | A WebAuthn credential that the authenticator can find without a username (a discoverable credential). |
| Authenticator | The device or the password manager that holds the private key. |
| RP ID | The host name that a passkey belongs to. |
| User verification | The authenticator checks the user, for example with a fingerprint or a PIN. |

## 4. Proposed decisions

| ID | Decision | Reason |
|---|---|---|
| P1 | A passkey is a full sign-in by itself. It is not a second factor after a password. The password stays. | A passkey with user verification proves possession and the user. A password first would keep the phishable step. |
| P2 | Heimdall uses the `Fido2` library (MIT) in Infrastructure, behind an Application interface. The metadata service stays off. | Heimdall must not write its own WebAuthn verification. With the service off, the library makes no outbound call. |
| P3 | The RP ID is the tenant host. The expected origin is the origin of the tenant issuer. Neither comes from the request. | A forged `Host` header cannot change them. A passkey of one tenant does not work at another. |
| P4 | User verification is `required`. Attestation is `none`. Heimdall stores the authenticator model ID (AAGUID) for display only. | Without attestation the model ID proves nothing, so no rule may depend on it. |
| P5 | The sign-in asks for a discoverable credential with an empty `allowCredentials` list. | A list built from an email address shows which accounts exist and which have passkeys. |
| P6 | The server stores each challenge in a table, for 5 minutes, for one use. A conditional statement takes it. A registration challenge is bound to the session that asked for it. | A sealed value can be used again. The Data Protection key ring is also not shared between servers (#68). |
| P7 | A user adds or removes a passkey only with a session whose `auth_time` is 10 minutes old or less. Each change sends a security email and goes to the audit log. | A stolen session cookie must not add a lasting key to the account. |
| P8 | A user has at most 10 passkeys. A name has at most 64 characters. | The limits stop a user from filling the table. |
| P9 | A signature counter of zero is valid. A counter that goes down from a value above zero refuses the sign-in and goes to the audit log. | Synced passkeys always send zero. A lower counter can mean a copied authenticator. |
| P10 | A password reset removes all passkeys of the user. The security email says so. | An attacker who had the session may have added a passkey. A reset must end every way in. |
| P11 | The session and the code record how the user signed in. The ID token gets `amr` (RFC 8176): `["pwd"]`, or `["pop","mfa"]` for a passkey. | A client can then require a passkey. Heimdall cannot prove that the key is in hardware, so it does not send `hwk`. |
| P12 | A passkey sign-in counts for `prompt=login` and `max_age`. On "Confirm it is you", the passkey must belong to the account that the page names. | It is a new authentication of the user. Another account must not confirm for this one. |

## 5. Data and endpoints

Two new tables, both with row-level security:

- `passkeys`: tenant, user, credential ID (unique in the tenant), public key, signature counter, AAGUID, name, backup flags, `created_at`, `last_used_at`.
- `webauthn_challenges`: tenant, hash of the challenge ID, purpose, session hash (registration only), `expires_at`. The purge job deletes expired rows.

New endpoints of the session API, all with the antiforgery, Origin, and JSON rules:

| Endpoint | Use |
|---|---|
| `POST /session/v1/passkeys/options` | Start a registration. |
| `POST /session/v1/passkeys` | Finish a registration. |
| `GET /session/v1/passkeys` | List the passkeys of each signed-in account. |
| `POST /session/v1/passkeys/remove` | Remove one passkey. |
| `POST /session/v1/passkey-login/options` | Start a sign-in. |
| `POST /session/v1/passkey-login` | Finish a sign-in. It works as `/session/v1/login` does (D13). |

The check of a passkey sign-in uses the per-IP rate limit of the password sign-in. The other passkey requests use a second per-IP limit, `Passkey` ([DR-024](decisions/024-passkey-rate-limit.md)). `LoginThrottle` does not apply, because there is no secret that a caller can guess.

## 6. Pages

- The email step of the sign-in page gets the button "Use a passkey".
- "Confirm it is you" gets the same button.
- A new page `/account/passkeys` lists, adds, and removes passkeys. The account picker and `/account/apps` link to it.

## 7. Threats (STRIDE)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | A phishing site asks for the passkey. | The browser does not offer the passkey on another host (P3). |
| Spoofing | An attacker sends a captured answer again. | The challenge works once (P6). |
| Spoofing | An attacker registers their key on the victim's account. | The challenge is bound to the session, and the sign-in must be recent (P6, P7). |
| Tampering | A request names another tenant host. | The RP ID and the origin come from the tenant record (P3). |
| Repudiation | A user says that they did not add the passkey. | The audit log records each change, and the user gets an email (P7). |
| Information disclosure | A caller tests which email addresses have passkeys. | The sign-in names no account (P5). |
| Denial of service | A caller fills the challenge table. | The per-IP rate limit applies, and the purge job deletes old rows. |
| Elevation of privilege | A lost device signs in. | The authenticator checks the user (P4). The user removes the passkey or resets the password (P10). |

## 8. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | Is a passkey a full sign-in, not a second factor (P1)? | Yes. |
| 2 | Do you accept the `Fido2` dependency (P2)? | Yes. |
| 3 | Does a password reset remove all passkeys (P10)? | Yes. The user adds them again. |
| 4 | Does the ID token get `amr` (P11)? | Yes. |
| 5 | Is 10 minutes the right age for "recent sign-in" (P7)? | Yes. |

## 9. Not in this work

Sign-up without a password, sign-in from the autofill list of the email field, attestation checks, a tenant rule that requires a passkey, and account recovery without a mailbox.

A renamed tenant host breaks its passkeys, because the RP ID changes (P3).

## 10. Build steps after approval

Each step has its tests and one commit.

1. `passkeys` and `webauthn_challenges`: mapping, migration with RLS, stores, purge.
2. Registration: the service, the two endpoints, the email, the audit events.
3. Sign-in: the two endpoints, the session record, `amr`.
4. List, remove, and the password reset rule.
5. Pages, with accessibility checks.
6. Browser tests with the virtual authenticator of Chromium. Only Chromium has one, so these tests skip in the other two engines and run in the Chromium job.
7. Threat model, schema design, domain model, diagrams, client guide, `CHANGELOG.md`, DR-022.
