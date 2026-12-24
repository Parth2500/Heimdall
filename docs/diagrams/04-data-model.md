# 04 Data model

Only key columns are shown. The full design is in `docs/schema-design.md`.
Every tenant-owned table has `tenant_id`. Every unique index and foreign key includes it (D20).

```mermaid
erDiagram
    tenants ||--o{ users : has
    tenants ||--o{ clients : has
    tenants ||--o{ signing_keys : has
    tenants ||--o{ sessions : has
    tenants ||--o{ email_challenges : "waits for"
    tenants ||--o{ email_outbox : "has to send"
    tenants ||--o{ login_throttles : has
    users ||--o{ login_throttles : "fails to sign in"
    tenants ||--o{ dpop_proofs : "has seen"
    tenants ||--o{ client_assertions : "has seen"
    clients ||--o{ client_secrets : "has (max 2 valid)"
    clients ||--o{ authorization_requests : receives
    clients ||--o{ authorization_codes : receives
    clients ||--o{ token_families : owns
    clients ||--o{ consents : receives
    clients ||--o{ backchannel_logouts : "gets a logout_token"
    users ||--o{ sessions : opens
    users ||--o{ consents : grants
    users ||--o{ passkeys : "has (max 10)"
    tenants ||--o{ webauthn_challenges : "waits for"
    users ||--o{ authorization_codes : "is subject of"
    users ||--o{ token_families : "is subject of"
    token_families ||--o{ refresh_tokens : contains
    authorization_codes }o--o| token_families : "starts"
    sessions ||..o{ token_families : "sid (no FK)"
    refresh_tokens |o--o| refresh_tokens : "replaced_by"

    tenants {
        uuid id PK
        text host UK
        text status
        int session_idle_seconds
        int refresh_absolute_seconds
    }
    users {
        uuid id PK
        uuid tenant_id FK
        text email_normalized UK
        text password_hash
        text status
        timestamptz password_changed_at
    }
    clients {
        uuid id PK
        uuid tenant_id FK
        text client_id UK
        text type
        text token_endpoint_auth_method
        text jwks
        text status
        text_array allowed_grant_types
        text_array redirect_uris
        text_array allowed_audiences
        text_array post_logout_redirect_uris
        text backchannel_logout_uri
    }
    client_secrets {
        uuid id PK
        uuid client_pk FK
        bytea secret_hash
        timestamptz expires_at
        timestamptz revoked_at
    }
    authorization_requests {
        uuid id PK
        uuid client_pk FK
        text code_challenge
        text dpop_key_thumbprint
        timestamptz expires_at
    }
    authorization_codes {
        uuid id PK
        uuid tenant_id FK
        bytea code_hash UK
        uuid family_id FK
        text dpop_key_thumbprint
        char22 sid
        text method
        timestamptz expires_at
        timestamptz redeemed_at
    }
    token_families {
        uuid id PK
        uuid tenant_id FK
        uuid source_code_id
        timestamptz absolute_expires_at
        timestamptz idle_expires_at
        timestamptz revoked_at
        text dpop_key_thumbprint
        char22 sid
    }
    refresh_tokens {
        uuid id PK
        uuid family_id FK
        bytea token_hash UK
        timestamptz used_at
        uuid replaced_by_id FK
    }
    sessions {
        bytea id_hash PK
        char22 sid UK
        uuid user_id FK
        text method
        varchar device
        timestamptz absolute_expires_at
        timestamptz revoked_at
    }
    backchannel_logouts {
        uuid id PK
        uuid client_pk FK
        uuid user_id
        char22 sid
        int attempts
        timestamptz next_attempt_at
    }
    dpop_proofs {
        uuid tenant_id PK
        bytea proof_hash PK
        timestamptz expires_at
    }
    client_assertions {
        uuid tenant_id PK
        bytea assertion_hash PK
        timestamptz expires_at
    }
    consents {
        uuid id PK
        uuid user_id FK
        uuid client_pk FK
        text_array scopes
        timestamptz granted_at
        timestamptz revoked_at
    }
    passkeys {
        uuid id PK
        uuid user_id FK
        bytea credential_id UK
        bytea public_key
        bigint sign_count
        text name
        timestamptz last_used_at
    }
    webauthn_challenges {
        bytea id_hash PK
        uuid tenant_id FK
        text purpose
        bytea challenge
        bytea session_hash
        timestamptz expires_at
    }
    email_challenges {
        uuid id PK
        uuid tenant_id FK
        text purpose
        text email_normalized
        bytea code_hmac
        bytea cookie_hash UK
        uuid request_id
        bytea session_hash
        int attempts
        timestamptz expires_at
        timestamptz verified_at
    }
    email_outbox {
        uuid id PK
        uuid tenant_id FK
        text recipient
        int template
        text protected_values
        int attempts
        timestamptz next_attempt_at
    }
    login_throttles {
        uuid tenant_id PK
        uuid user_id PK
        text source_key PK
        int failures
        timestamptz last_failure_at
        timestamptz throttled_until
    }
    signing_keys {
        uuid id PK
        uuid tenant_id FK
        text kid UK
        text status
        timestamptz remove_after
    }
    data_protection_keys {
        text friendly_name PK
        text xml
    }
    audit_events {
        uuid id PK
        uuid tenant_id
        timestamptz occurred_at
        text type
        uuid family_id
    }
```

`audit_events` has no foreign keys on purpose. The rows must outlive the rows they describe. The application role can only insert and select.

`data_protection_keys` has no tenant. All servers share it (D91). Only the platform role can read it.
