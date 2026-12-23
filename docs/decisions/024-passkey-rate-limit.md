# DR-024: Passkey requests have their own rate limit

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#31).
- Affects: section 5 of [passkey-design.md](../passkey-design.md).

## Before

Every passkey request used the sign-in limit, 5 each minute for each IP.

## After

The check of a passkey sign-in uses the sign-in limit. The start of a sign-in and each change of passkeys use `Passkey`, 20 each minute for each IP.

## Reason

A passkey sign-in has two requests, so it used two of the 5 permits. Users of one network share an IP, and normal use got `429`.

## Not chosen

- A higher sign-in limit: it also allows more password guesses.
- No limit on the start of a sign-in: anyone can call it, and each call writes a row.

## Risk

One IP can now write 20 challenge rows each minute, and not 5. A row lives for 5 minutes, and the purge job deletes it.
