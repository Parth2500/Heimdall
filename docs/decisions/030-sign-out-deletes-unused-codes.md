# DR-030: A sign-out also deletes the unused codes of the session (#192)

- Date: 2026-12-24
- Status: Accepted. Decided by Claude. The owner asked for the work on #192 without questions, and reviews the decision in the pull request.
- Affects: D33 (changed), D34 (one sentence).

## Before

A sign-out ended the session and revoked its token families. An authorization code that no client had redeemed yet stayed valid for the rest of its 5 minutes. `/token` does not read the session, so a client could redeem that code after the sign-out. The result was a new token family that no sign-out had ended.

## After

The sign-out transaction also deletes the unredeemed codes with the `sid` of the session. It deletes them before it revokes the families.

## Reason

The user expects a sign-out to end all access of that sign-in. This matters more now, because a user can end a session on a device that someone else holds. The removal of an app (D71) and `disable-user` (D95) already delete the codes in this way.

## Consequences

A client that redeems its code after the sign-out gets `invalid_grant`, as for an expired code. The transaction has one more statement. It uses the index on `user_id`.

The password reset (D65) still leaves the unredeemed codes. That is a separate change.
