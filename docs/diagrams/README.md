# Diagrams

The diagrams use Mermaid. GitHub renders them in the browser. In VS Code, use a Markdown preview with Mermaid support.
The diagrams show the design in `docs/threat-model.md` and `docs/schema-design.md`. When a design decision changes, change the diagram in the same commit.

| File | Content |
|---|---|
| [01-architecture.md](01-architecture.md) | Layers, system context with trust boundaries, settings layers |
| [02-authorization-code-flow.md](02-authorization-code-flow.md) | Full authorization code flow with PKCE, decisions at `/token` |
| [03-refresh-and-reuse.md](03-refresh-and-reuse.md) | Refresh rotation, reuse detection, double redemption race, state diagrams |
| [04-data-model.md](04-data-model.md) | Entity relationship diagram |
| [05-keys-and-jwks.md](05-keys-and-jwks.md) | Signing key lifecycle, rotation, order of rotation steps, JWKS request path |
| [06-login-and-session.md](06-login-and-session.md) | Login checks, session cookie, abuse control layers, consent and CSRF |
| [07-sign-out.md](07-sign-out.md) | RP-initiated logout, the confirm page, the sign-out transaction, back-channel delivery |
| [08-introspection.md](08-introspection.md) | Introspection decisions for an access token and a refresh token |
| [09-pushed-authorization.md](09-pushed-authorization.md) | PAR: push, the single-use `request_uri`, sign-in |
| [10-passkeys.md](10-passkeys.md) | Add a passkey, sign in with a passkey, what removes a passkey |
