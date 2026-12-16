# DR-019: A loopback redirect URI of a public client may use any port

- Date: 2026-12-16
- Status: Accepted. Approved by the owner (#150).
- Affects: D17, DR-004, the `/authorize` section of the threat model, and a new decision D78.

## Before

A redirect URI must equal a registered URI exactly (DR-004, D17). This includes the port.

## After

D78: The port is ignored in the redirect URI match when all of these are true.

1. The client is public.
2. The registered URI has the scheme `http`, the host exactly `127.0.0.1` or `[::1]`, and no port.
3. The requested URI is the registered URI with a port added after the host. The port is 1 to 5 digits, from 1 to 65535.

Every other part stays an exact string match. A loopback client must send `redirect_uri` in both requests. Without it, `/authorize` would use the registered URI, which has no port. The token request must send the same URI as the authorization request, port included. This rule does not change.

## Reason

A native app listens on a port that the operating system gives it at run time. The app cannot register that port first. RFC 8252, section 7.3, requires the server to allow any port for loopback redirect URIs. A home of the Asgard suite is such a client (DR-015).

## Not included

- `localhost`: the name can resolve to another address (RFC 8252, section 8.3). It keeps the exact match.
- Confidential clients: they have a fixed address.
- `post_logout_redirect_uri`: it keeps the exact match (D32). No client needs a change yet.
- A setting for each client: D17 allows no setting for redirect URI matching.

## Risk

Another program on the same computer can listen on a loopback port and receive a code. It cannot redeem the code without the PKCE verifier (D2).

## Consequences

- `Client.IsRedirectUriAllowed` changes. `/authorize` and PAR use this one check.
- The match compares strings. It must not compare parsed `Uri` parts, because parsing turns `127.1` into `127.0.0.1`.
- The digits of the port must be followed by exactly the rest of the registered URI.
- Tests cover each near miss: a confidential client, `localhost`, `127.1`, `127.0.0.10`, `[0:0:0:0:0:0:0:1]`, `HTTP://`, another path, another query, `https`, user information after the port (`:8080@evil.example`), a colon with no digits, port `0`, and port `65536`.
- The same change updates these files: the threat model (D17, D78, and a STRIDE row for another program on the loopback port), `docs/domain-model.md`, `docs/decisions/README.md`, `CHANGELOG.md`, and the client guide.
