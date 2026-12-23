# DR-018: Consent persists until the user removes it (#27)

- Date: 2026-12-16
- Status: Accepted. Approved by the owner, with all eight recommendations of the design note.
- Affects: D68 to D77 (new). Two rows of the threat model that said Heimdall checks "that consent exists" on each refresh and `/userinfo` call (changed).

## Before

A client that requires consent, or a request with `prompt=consent`, showed the consent page on every request. The decision belonged to one stored request. No stored consent existed that a user could see or remove. The threat model said that Heimdall would check consent on each refresh and `/userinfo` call, once consent persisted.

## After

An approval is stored for the user and the client, and it never expires. A covered request shows no page. A request that asks for more scopes shows the page with the new scopes. A user removes an app on `/account/apps`. A removal revokes the families of the user and client and deletes their unredeemed codes in one transaction. Heimdall does not check consent on each refresh or `/userinfo` call.

## Reason

Asking on every sign-in trains users to click "Allow" without reading. A removal that ends the families at once gives the same result as a check on each call, and it adds no database read to the hot paths. The design note [consent-design.md](../consent-design.md) has the threats and the eight questions that the owner answered.

## Consequences

The migration copies consents from active families, so existing apps stay visible. `/authorize` gets one indexed read for a client that asks for consent. An administrator view and removal come with #32 and use the same transaction. The `Portal-Apps` mockup is built as a card, not as a portal frame, until the portal exists.
