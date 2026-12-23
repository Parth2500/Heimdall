# Persisted Consent: Design Note (#27)

Status: **Approved** (2026-12-16). The owner approved the note and all eight recommendations in section 8 (DR-018). C1 to C10 are D68 to D77 in the [threat model](threat-model.md). Build steps are in section 10.

This note changes recorded text in two places (done with DR-018): the refresh and `/userinfo` rows of the threat model say that Heimdall checks "that consent exists" on each call (section 4, C4). It builds on the Domain entity `Consent`, which exists since Phase 1 and has no table yet.

## 1. Goal

A user approves a client once. The next sign-in to that client shows no consent page, unless the client asks for more access. The user can see the apps that have access and can remove the access.

## 2. What exists today

- A client with `require_consent`, or a request with `prompt=consent`, shows the consent page on every request. The decision belongs to one stored request (`consent_user_id`, `consent_approved`).
- Heimdall writes `consent.granted` and `consent.denied` to the audit log.
- The Domain entity `Consent` has the rules: it covers a request only when it is active and has every requested scope. A new approval adds scopes. After a revocation, a new approval starts again with the new scopes only. There is no table, no store, and no page that uses it.
- The token family already has the revocation reason `consent_removed`.
- The Angular consent page lists every requested scope. The mockups `Edge-NewScopes` ("asks for more access") and `Portal-Apps` ("Apps with access") show the two new screens.

## 3. Terms

| Term | Meaning |
|---|---|
| Consent | The scopes that one user allowed for one client. One row for each tenant, user, and client. It stays after a revocation, with `revoked_at` set. |
| Covered | A request is covered when the consent is active and has every requested scope. |

These terms go into the glossary of the threat model.

## 4. Proposed decisions

| ID | Decision | Reason |
|---|---|---|
| C1 | An approval on the consent page writes the consent in the same save as the decision: it adds the scopes to an active consent, or starts a new consent after a revocation. A denial writes no consent. The denial still ends the request and goes to the audit log. | The user approved at that moment. A denial is for one request, so it must not block later requests. This matches the rules of the Domain entity. |
| C2 | `/authorize` and the resume step show no consent page for a covered request. A request with `prompt=consent` always shows the page. A request with more scopes than the consent shows the page with the new scopes first and "Already allowed" below, as in the mockup. A denial there ends the request, and the old consent stays as it was. With `prompt=none`, a covered request gets a code, and any other request gets `consent_required`. | The client cannot widen its access without the user. The request is not stored when it is covered, so the common path writes less. |
| C3 | A consent never expires. It ends when the user, or later an administrator (#32), revokes it. | An expiry adds a page for no gain in security: the tokens already have their own lifetimes. |
| C4 | A revocation is one transaction. It sets `revoked_at`, revokes every unrevoked token family of this user and client with the reason `consent_removed`, and deletes every unredeemed authorization code of this user and client. It does not end the Heimdall session and does not touch other clients. Heimdall then does **not** check consent on each refresh or `/userinfo` call. | The families end in the same transaction, and an access token dies with its family at once (D44), so a later check finds nothing new. The check would add a database read on a hot path. The deleted codes close one race: a code that was issued before the revocation cannot start a new family after it. |
| C5 | The migration copies one consent for each active family of a client with `require_consent`: the union of the scopes of its active families, with the oldest creation time of them. It does nothing for other families. | Without the copy, an app that the user approved before this change has no consent. The user could not see it or remove it, and would see the page again at the next sign-in. |
| C6 | Only the signed-in user changes a consent, through the session API. The user sees and removes the apps of each signed-in account of this browser, as the account picker shows them. The API takes a `sid` of the browser's own session list and a `client_id`. It never takes a user ID. | Consent belongs to the user. The browser already holds up to five accounts (D50). The same `sid` rule as `forget` and `logout` applies. |
| C7 | The apps page is `/account/apps`. It uses the card style (U16), not the portal frame of the mockup. "Remove access" works at once with no confirm step, and the page then says what happened. A removed app asks again at its next sign-in. The page has a link on the account picker and on the consent page. | The portal comes with the admin and tenant work. The action is easy to undo, because the app only asks again. |
| C8 | Each approval and each revocation goes to the audit log: `consent.granted` (exists) and the new `consent.revoked`, with the client, the scopes, and the number of families revoked. The actor is the user. | Repudiation: a user says they did not allow or remove the access. |
| C9 | Two approvals at the same time for one user and client end with one row. The second save finds the unique key, reads the row, adds its scopes, and saves again. A lost update only means that the user sees the page once more. | The rows are small and the user is slow, so locking is not worth the code. |
| C10 | Consent applies to a client that asks for consent, or to a request with `prompt=consent`. A client with no `require_consent` never shows the page and never writes a row. | The client of an operator needs no approval of each user (D22 and the client settings). |

**Cost on the hot paths.** `/authorize` gets one read by the unique key `(tenant_id, user_id, client_pk)` when a client asks for consent. `/token`, refresh, and `/userinfo` get none.

## 5. Data and endpoints

| Item | Content |
|---|---|
| `consents` | Already in `docs/schema-design.md`. Adds the check that `scope` is not empty, the composite foreign keys to `users` and `clients`, row-level security, and an index on `(tenant_id, user_id)`. The migration copies the consents of C5. |
| `GET /session/v1/consents` | The accounts of this browser, each with its apps: `client_id`, `client_name`, the scopes, and `granted_at`. Only active consents. |
| `POST /session/v1/consents/revoke` | `sid` and `client_id`. Three CSRF layers. 204, or one generic 400 for an unknown account, client, or consent. |
| `GET /session/v1/consent` | Gets two lists: `scopes` (new) and `already_allowed`. A request with no consent has an empty second list. |

## 6. Pages

- `/account/consent`: when `already_allowed` is not empty, the heading is "{client} asks for more access", the new scopes show, and "Already allowed (n)" is a closed list. "Deny" says that the app keeps what it had.
- `/account/apps`: one card for each signed-in account. Each app shows its name, `client_id`, the allowed date, the scopes, and "Remove access".

## 7. Threats (STRIDE)

| STRIDE | Threat | Mitigation |
|---|---|---|
| Spoofing | A second user on the same browser uses the consent of the first user. | The consent belongs to the user of the chosen session (D51). A consent never moves to another user. |
| Tampering | A client asks for more scopes and gets them with no new decision. | A request is covered only when every scope is in the consent (C2). Any other request shows the page. |
| Tampering | A script changes or removes a consent through CSRF, or a framing site tricks the user. | The three CSRF layers of the session API. The page has `frame-ancestors 'none'`. |
| Tampering | A script removes the consent of another user. | The API takes only a `sid` of the session list of this browser. A `sid` that is not in the list gives the generic 400. |
| Repudiation | A user says they did not allow or did not remove an app. | C8. The consent row stays after a revocation, with `revoked_at`. |
| Information disclosure | The apps page shows the apps of another user. | The page lists only the accounts of the session list. No request names a user. |
| Denial of service | Many approvals make many rows. | One row for each user and client (C9), and a client can only be registered by an operator. |
| Elevation of privilege | A token or a code lives on after the user removed the access. | C4: one transaction ends the families and deletes the unredeemed codes. Tests start a refresh, a `/userinfo` call, and a code redemption after the removal. |
| Elevation of privilege | An old approval comes back after a revocation. | After a revocation, a new approval starts with the new scopes only (the Domain rule). |
| Elevation of privilege | A removal and an approval run at the same time. | Each is one statement or one transaction on the same row. The result is either "approved after the removal" or "removed after the approval", and the second state has no live families. |

A risk that remains: a user who clicks "Allow" without reading gives the access. The page shows the scopes with fixed texts (U5) to reduce that.

## 8. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | Does a consent never expire (C3)? | Yes. |
| 2 | Heimdall does not check consent on each refresh or `/userinfo` call. A revocation ends the families instead (C4). This changes the threat-model rows that say "checks that consent exists". Do you agree? | Yes. The result is the same and no hot path gets a read. |
| 3 | Do you want the copy of existing consents from active families (C5)? | Yes. Without it, existing apps cannot be removed and ask again. |
| 4 | Does a denial on the "more access" page leave the old consent as it is (C2)? | Yes, as the mockup says. |
| 5 | Is the apps page a card at `/account/apps` and linked from the picker and the consent page (C7), not the portal frame of the mockup? | Yes. The portal comes with #32 and #33. |
| 6 | Does "Remove access" need no confirm step (C7)? | Yes. The app only asks again. |
| 7 | Does a revocation delete the unredeemed codes of the user and client (C4)? | Yes. It closes a real race. |
| 8 | Does Heimdall write no row for a denial (C1)? | Yes. The audit log has it. |

## 9. Not in this work

An administrator that views or removes consents (#32), a consent for a client without `require_consent`, a consent for `client_credentials` (no user), a portal with an overview, security, and devices, and a user-facing history of activity.

## 10. Build steps after approval

Each step has its tests and one commit.

1. `consents` table: mapping, migration with RLS and the copy of C5, `IConsentStore`, `EfConsentStore`.
2. Approval writes the consent. `/authorize` and the resume step use it. The consent prompt API gives the two lists.
3. Revocation (C4): the transaction, the service, the audit event. Tests for refresh, `/userinfo`, the code race, and the unrelated client.
4. The session API: list and revoke.
5. Pages: the "more access" variant, `/account/apps`, the links, and accessibility checks (U12).
6. Threat model (D68 to D77 and the changed rows), schema design, domain model, diagrams, client guide, `CHANGELOG.md`, DR-018, conformance run.
