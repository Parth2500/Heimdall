# 06 Login, session, and abuse controls

## Login request

Cheap checks run first. The expensive Argon2id hash runs last.

```mermaid
flowchart TD
    S(["POST login"]) --> RL{"IP rate limit passed?"}
    RL -- No --> T1["429 Too Many Requests"]
    RL -- Yes --> CS{"Anti-forgery token valid?"}
    CS -- No --> T2["400 Bad Request"]
    CS -- Yes --> CC{"Concurrent hash limit passed?"}
    CC -- No --> T4["503 Retry later"]
    CC -- Yes --> LU["Load user by tenant and email"]
    LU --> TH{"Wait running for this account and source?"}
    TH -- Yes --> T3["Argon2id against the dummy hash, generic failure"]
    TH -- No --> HV["Argon2id verify (dummy hash if user is unknown)"]
    HV --> OK{"Password correct and user active?"}
    OK -- No --> F["Generic failure, count failure for account and source, audit event"]
    OK -- Yes --> LS{"Live session of this user in the session list?"}
    LS -- Yes --> RA["Same session and sid, new session ID"]
    LS -- No --> FL{"Five live sessions in the list?"}
    FL -- Yes --> SL["Refuse: session_limit"]
    FL -- No --> NS["New session, new sid, new session ID"]
    RA --> CK["Set cookie with the session list, audit event"]
    NS --> CK
```

Failure responses and timing are the same for an unknown user and a wrong password (D5).

A passkey sign-in is a second path to the same session. See [10 Passkeys](10-passkeys.md).

## Session cookie

```mermaid
flowchart LR
    CK["Cookie __Host-Heimdall.Session: 1 to 5 random 256-bit IDs, Secure, HttpOnly, SameSite=Lax, no Domain"]
    SV[("sessions table: hash of each ID")]
    CK -->|"hash each ID, one query for each request"| SV
    SV --> CH{"Not revoked, idle limit and absolute limit not passed, created after password change?"}
    CH -- Yes --> OK["Valid session"]
    CH -- No --> NO["Show login page"]
```

## Abuse control layers

Throttle. Do not hard-lock accounts. A lock lets an attacker deny service to a victim.

```mermaid
flowchart TB
    L1["Layer 1: IP rate limit (cheap, first)"]
    L2["Layer 2: backoff for each account and source (delay doubles with failures, never a lock)"]
    L3["Layer 3: challenge after repeated failures (later, not built)"]
    L4["Layer 4: temporary IP block after failed client authentication (built for client endpoints)"]
    L5["Layer 5: alert on credential stuffing patterns (later, not built)"]
    L1 --> L2 --> L3 --> L4 --> L5
```

## Consent and CSRF

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant H as Heimdall
    participant DB as PostgreSQL

    B->>H: GET /authorize
    H->>DB: Store authorization request R (checked parameters)
    H->>B: 302 to /consent?request_id=R
    B->>H: GET /session/v1/consent?request_id=R
    H->>B: Client name, new scopes, already allowed scopes, redirect host (from R, the consent, and the client registration)
    B->>H: POST /session/v1/consent (JSON: request ID R, decision; antiforgery header; Origin)
    H->>DB: Load R, store the decision and the user on R. An approval also adds the scopes to the consent (D68).
    B->>H: GET /oauth/v1/authorize/resume?request_id=R
    H->>DB: Decision of this user: approve inserts the code, deny deletes R
    H->>B: Redirect to redirect_uri (code, or error=access_denied)
```

## Remove an app (D71 to D75)

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant H as Heimdall
    participant DB as PostgreSQL

    B->>H: GET /session/v1/consents
    H->>DB: Sessions of the cookie, then the active consents of their users
    H->>B: The apps of each signed-in account
    B->>H: POST /session/v1/consents/revoke (JSON: sid, client_id; antiforgery header; Origin)
    H->>H: The user is the user of this sid in the browser's own list (D73)
    H->>DB: One transaction: revoke the consent, delete unredeemed codes, revoke the families (D71)
    H->>DB: Audit event consent.revoked (D75)
    H->>B: 204. The session and other apps stay.
```

## Sign-up (D57 to D64)

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as Heimdall
    participant M as Email outbox and job
    B->>H: POST /signup (name, email, request_id)
    H->>H: Check tenant open, stored request, mail limits
    H->>M: Queue code email (or "account exists" email, no code)
    H-->>B: 204 and challenge cookie (same for every address)
    B->>H: POST /challenge/code (code)
    H->>H: One statement counts the attempt, then compare HMAC
    H-->>B: 204 (challenge verified)
    B->>H: POST /challenge/password (password)
    H->>H: Delete challenge, create user with email_verified_at
    H-->>B: 204 and session cookie
```

## Password reset (D65, D66)

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as Heimdall
    participant DB as PostgreSQL
    B->>H: POST /reset (email, request_id)
    H-->>B: 204 and challenge cookie (same for every address)
    Note over H: A known active account gets a code. Any other address gets an email with no code.
    B->>H: POST /challenge/code, then POST /challenge/password
    H->>DB: One transaction: new hash, end all sessions, delete unredeemed codes, revoke all families, queue back-channel logouts
    H->>H: Queue the security email, start a new session
    H-->>B: 204 and session cookie
```

## Password change (D105, D106)

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as Heimdall
    participant DB as PostgreSQL
    B->>H: POST /password (sid, current password, new password)
    H->>H: Sign-in check of the current password, then the breach check of the new one
    H->>DB: One transaction: new hash if the old hash is still current, end all sessions, delete unredeemed codes, revoke all families, queue back-channel logouts and the notice
    H->>DB: Start a new session with a new sid
    H-->>B: 204 and session cookie
    Note over B,H: The passkeys stay.
```

## Email change (D107)

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as Heimdall
    participant M as Email outbox and job
    B->>H: POST /email (sid, current password, new address)
    H->>H: Sign-in check of the current password, mail limits
    H->>M: Queue code email to the new address (or "address in use" email, no code)
    H-->>B: 204 and challenge cookie (same for every address)
    B->>H: POST /email/confirm (sid, code)
    H->>H: Count the attempt for this cookie and this session, compare HMAC
    H->>H: One transaction: delete challenge, set address and email_verified_at
    H->>M: In the same transaction: notice to the old address
    H-->>B: 204 (sessions and tokens stay)
```
