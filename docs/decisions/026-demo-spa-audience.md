# DR-026: The demo SPA has the sample API as its audience

- Date: 2026-12-16
- Status: Accepted. It follows from the sample API that the owner approved (#43). The owner can change it at review.
- Affects: U9 and U11 in [frontend-design.md](../frontend-design.md).

## Before

`demo-spa` had no registered audience. Its access tokens were for `/userinfo`.

## After

`demo-spa` has one audience: the sample API, `https://localhost:4301`. D22 makes a single audience the default. The demo names the userinfo endpoint as the `resource` when it calls `/userinfo`. It also asks for the scope `orders.read`.

The client library keeps one access token for each resource. It runs one refresh at a time, because a refresh token works once.

## Reason

A Heimdall token names one audience (D22). The demo cannot call an API and `/userinfo` with one token.

## Not chosen

The sample API accepts the userinfo audience. Then a token for `/userinfo` works at the API. D22 exists to stop this.

## Effect

A request by `demo-spa` with no `resource` now gets a token for the sample API. `/userinfo` refuses that token. Run `seed-dev` again on an older database.
