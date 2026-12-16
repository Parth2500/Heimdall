# DR-021: A budget for each client and user

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#153).
- Affects: the `/token` issuance and `/userinfo` limits of the threat model. It settles the open point of DR-020.

## Before

`/token` had one issuance budget for each client, also for a public client. `/userinfo` had one budget for each user.

## After

- A confidential client keeps one `/token` budget for the client.
- A public client has a `/token` budget for each of its users.
- `/userinfo` has a budget for each user of a client.

## Reason

One budget must not be in reach of two parties that do not trust each other. All users of a public client shared one budget, so one user could use it up. All clients of a user shared the `/userinfo` budget, so one client could use it up.

## Consequences

- The `/token` grant asks for the permit inside its transaction. A refusal rolls back, so the code or refresh token stays unused. A check after the issuance would burn the refresh token.
- A refused request counts as a failed request of its IP address. A loop of refused requests ends at that limit. Other callers behind the same address, such as an office, share it. This reaches fewer users than the old budget, which the same loop used up for every user of the client.
- A public client has no total budget. A caller with many accounts gets a budget for each account. Registration limits slow the creation of accounts.
