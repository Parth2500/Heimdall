# 10 Passkeys (D79 to D90)

## Add a passkey

```mermaid
sequenceDiagram
    autonumber
    participant A as Authenticator
    participant B as Browser
    participant H as Heimdall
    participant DB as PostgreSQL

    B->>H: POST /session/v1/passkeys/options (sid)
    H->>H: Live session of this sid, signed in at most 10 minutes ago, fewer than 10 passkeys
    H->>DB: Store the challenge, bound to the session
    H-->>B: challenge_id and options (RP ID = tenant host)
    B->>A: Create a credential (user verification required)
    A-->>B: Public key and signed answer
    B->>H: POST /session/v1/passkeys (sid, challenge_id, name, credential)
    H->>H: The same checks again
    H->>DB: DELETE ... RETURNING takes the challenge
    H->>H: Same session? Verify origin, RP ID, challenge, user verification
    H->>DB: One transaction: lock the live session, insert the passkey and the email
    H->>DB: Audit event passkey.registered
    H-->>B: 204
```

## Sign in with a passkey

```mermaid
sequenceDiagram
    autonumber
    participant A as Authenticator
    participant B as Browser
    participant H as Heimdall
    participant DB as PostgreSQL

    B->>H: POST /session/v1/passkey-login/options
    H->>DB: Store the challenge (no user, no session)
    H-->>B: challenge_id and options (empty allowCredentials)
    B->>A: Sign the challenge (user verification required)
    A-->>B: Credential ID and signature
    B->>H: POST /session/v1/passkey-login (challenge_id, credential, sid on "Confirm it is you")
    H->>DB: DELETE ... RETURNING takes the challenge
    H->>DB: Find the passkey by credential ID
    H->>H: Verify signature, origin, RP ID, user verification
    H->>H: User and tenant active? Passkey of the named account?
    H->>DB: One statement: the counter rises, or stays zero
    H->>DB: Audit event, then session with method "passkey" (D13)
    H-->>B: 204 and session cookie, or one generic failure
```

The ID token of this session has `amr` `["pop","mfa"]`.

## What removes a passkey

```mermaid
flowchart LR
    U["The user removes it (recent sign-in, email, audit)"] --> P[("passkeys")]
    R["A password reset removes all of them (D88)"] --> P
    X["A removal does not end sessions. A reset does."]
```
