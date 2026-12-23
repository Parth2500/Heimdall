# DR-020: No rate limit that one caller can use up for others

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#136).
- Affects: the `/authorize`, `/revoke`, `/par`, JWKS, and tenant rows of the threat model.

## Before

The threat model named a limit for each `client_id` at `/authorize` and `/revoke`, and a limit for each tenant. The code had none of them. A public `/par` request counted against the issuance budget of its client. The JWKS row named an IP limit that did not exist.

## After

- `/authorize` has a limit for each IP only.
- `/revoke` of a public client has a limit for each IP. Every request counts.
- `/revoke` of a confidential client has a limit for each client. Only successful calls count.
- `/par` of a public client has a limit for each IP. It does not use the issuance budget of the client.
- JWKS has no limit in Heimdall. The key cache and a proxy or CDN serve the volume.
- No limit exists for each tenant.

## Reason

A limit is safe only when the caller cannot choose whose budget it uses. A `client_id` is public. A request that proves nothing can name any client. A limit for each client there lets anyone block that client. All users share one tenant (DR-015), so a limit for each tenant lets one caller block everyone.

## Not decided

`/token` still counts each successful issuance of a public client against the budget of that client. A user with an account can get valid codes and refresh tokens, and so can use up that budget.

## Consequences

- A caller with many addresses can send more `/authorize` requests for one client. A stored request expires after 10 minutes, and the purge job deletes it.
- A public client behind one address, such as an office, shares the `/revoke` budget of that address.
- A proxy or CDN in front of Heimdall is the place for a global limit, when a deployment exists.
