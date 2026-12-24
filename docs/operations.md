# Operations runbook

This runbook is for the operator of a Heimdall deployment. It covers the database roles, migrations, admin commands, signing keys, the background jobs, and every configuration section. The security reasons are in the [threat model](threat-model.md). The tables and statements are in the [schema design](schema-design.md).

## Parts of a deployment

| Part | Purpose |
|---|---|
| Server image (`docker build -t heimdall .`) | The API and the account pages. It listens on port 8080 over plain HTTP. |
| Migration image (`docker build -t heimdall-migrate --target migrate .`) | The EF Core migration bundle. It runs once for each release. |
| PostgreSQL | All state. The servers keep only caches. |
| Reverse proxy | It ends TLS and passes the original `Host` header. Heimdall refuses plain HTTP from a client (D1). It must offer the hybrid post-quantum key exchange `X25519MLKEM768` (D56). nginx gets it from OpenSSL 3.5 or later. Caddy has it from version 2.10. Kestrel on Linux offers it by default with OpenSSL 3.5 or later. On Windows, turn it on with `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`. Check: `openssl s_client -connect <host>:443 -tls1_3 -brief` prints `Negotiated TLS1.3 group: X25519MLKEM768`. |

The image is chiseled. It has no shell and no package manager. The server runs as uid 1654. Configuration comes from environment variables, for example `ConnectionStrings__Heimdall`. [Deploy Heimdall on one server behind Cloudflare](deploy-cloudflare.md) puts these parts together with Docker Compose.

## Known limits before production

- **A person who controls the server can copy the signing keys.** The master key is on the server (D97, DR-029).
- **Rate limits are counted for each server.** With N servers, a caller gets up to N times each limit. The sign-in throttle for each account is in the database, so it is exact.

## Database roles and logins

The migrations create two group roles. Neither role can log in.

| Role | Rights | Used by |
|---|---|---|
| `heimdall_app` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on `tenants` and the tenant-owned tables. `SELECT` and `INSERT` only on `audit_events`. Row-level security limits each request to its tenant. | Every request (`ConnectionStrings:Heimdall`). |
| `heimdall_platform` | Sees the rows of every tenant (policy `platform_access`). | The key job's tenant list, the purge job, and the Data Protection key ring (`ConnectionStrings:HeimdallPlatform`). |

Create one login for each group role in each environment:

```sql
CREATE ROLE heimdall_app_login LOGIN PASSWORD '<password>' IN ROLE heimdall_app;
CREATE ROLE heimdall_platform_login LOGIN PASSWORD '<password>' IN ROLE heimdall_platform;
```

Rules:

- The migrations run as the database owner. Never give the owner login to a server.
- Never use a superuser login for a server. A superuser bypasses row-level security.
- Without `ConnectionStrings:HeimdallPlatform`, the platform jobs and the key ring use `ConnectionStrings:Heimdall`. This works only for a superuser, as in local development. With an application login, sign-in fails.
- Keep the passwords in the platform's secret store. Never put them in an appsettings file.

## Migrations

The server never applies migrations. For each release:

1. Back up the database (see [Backup and restore](#backup-and-restore)).
2. Run the bundle with the owner connection string:
   ```
   docker run --rm heimdall-migrate --connection "<owner connection string>"
   ```
3. Start the new servers.

During a rolling update, the old servers run against the new schema for a short time. Write each migration so that the previous server version still works with it. Add a column or a table in one release. Remove the old one in a later release.

CI checks the migrations on each pull request:

- `MigrationTests` fails when the model has a change with no migration.
- The integration tests apply every migration to an empty database. `RowLevelSecurityTests` then checks each tenant-owned table.
- The `rolling-update` job runs the integration tests of the base branch against the new migrations (`tools/ci/rolling-update.sh <base commit>`). It covers only what those tests use. It does not cover data that an existing database already holds.

A new tenant-owned table needs the grants and the row-level security policies in its migration. A test (`RowLevelSecurityTests`) fails the build when a tenant-owned table has no policy.

## Backup and restore

The guide is [Back up and restore Heimdall](backup-restore.md). Two rules hold on every platform:

- Keep the backups and the files that open the keys in different places (D103).
- After a restore, run [`after-restore.sql`](../deploy/postgres/after-restore.sql) before a server starts (D102). Without it, ended sessions and used refresh tokens work again.

## Admin commands

The server image has commands to create a tenant, open or close its sign-up, register a client, rotate a client secret, and create, disable, or enable a user. Each command writes an audit event in the same transaction as its change (D92). The commands need no signing key.

Run a command with the application connection string:
```
docker run --rm --log-driver none -e ConnectionStrings__Heimdall="<connection string>" heimdall <command>
```
Locally: `dotnet run --project src/Heimdall.Api -- <command>`.

`register-client` and `rotate-secret` print a secret once, to standard output. `--log-driver none` keeps it out of the container log. Do not run them in a CI job that stores its output. Logs and errors go to standard error.

| Exit code | Meaning |
|---|---|
| 0 | The command is done. |
| 1 | Heimdall refused the command. Nothing changed. |
| 2 | The arguments are wrong. Nothing changed. |
| Other | The program failed, for example because the database did not answer. Check the audit log before you run the command again. |

### Create a tenant

```
create-tenant <host> <name> [--close-registration]
```
1. Point the DNS name and the TLS certificate of the host to the proxy.
2. Run the command. The tenant gets the default lifetimes. Sign-up is open unless you use `--close-registration` (D63).
3. Wait. A running server creates the first signing key, then the key waits one publish wait. Token issuance starts after about 12 minutes with the default settings.

### Open or close sign-up

```
set-registration <tenant host> open|closed
```
Running servers follow within one server cache lifetime (1 minute by default). Close sign-up when no email service is set, because Heimdall cannot send the codes.

### Register a client

```
register-client <tenant host> <client_id> --name <name> --type public|confidential --grant <grant>...
```
| Option | Meaning |
|---|---|
| `--grant` | `authorization_code`, `client_credentials`, or `refresh_token`. Repeat it for each grant. |
| `--scope`, `--redirect-uri`, `--audience` | One value each. Repeat the option for more values. |
| `--post-logout-redirect-uri`, `--backchannel-logout-uri` | The sign-out URIs (D32, D34). |
| `--resource-audience` | An audience that the client serves as an API, for introspection (D37). |
| `--jwks-file` | A file with the public keys of a `private_key_jwt` client (D46). The client then gets no secret. |
| `--no-consent` | The users see no consent page. Use it only for your own apps. |
| `--require-dpop`, `--require-par` | Every token request needs a DPoP proof (D24). Every authorization request goes through PAR (D43). |

Example for a browser app:
```
register-client acme.example.com web-app --name "Web app" --type public --grant authorization_code --grant refresh_token --scope openid --scope offline_access --redirect-uri https://app.example.com/callback
```
The client is active at once (D93). Running servers accept it within one server cache lifetime (1 minute by default).

### Rotate a client secret

```
rotate-secret <tenant host> <client_id> [--overlap <d.hh:mm:ss>]
```
1. Run the command. The old secret stays valid for the overlap: 1 day by default, 30 days at most (D94).
2. Wait one server cache lifetime (1 minute by default). Running servers then accept the new secret.
3. Give the new secret to the client before the overlap ends.

For a leaked secret, use `--overlap 00:00:00`. Every older secret ends within one server cache lifetime. The client cannot authenticate until it has the new secret.

A client can have two valid secrets. Heimdall refuses another rotation until the older one ends. If you lost the new secret, use `--overlap 00:00:00`.

### Create a user

```
create-user <tenant host> <email>
```
The command asks for the password two times and hides the input. A script can send the password as one line on standard input. The command never takes the password as an argument (D104).

The password follows the sign-up rules: at least 12 characters, and not in the breached-password list. The address stays unverified, because nobody proved it with a code. The container needs `-it` for the prompt:
```
docker run --rm -it --log-driver none -e ConnectionStrings__Heimdall="<connection string>" heimdall create-user <tenant host> <email>
```

### Disable and enable a user

```
disable-user <tenant host> <email or user ID>
enable-user <tenant host> <email or user ID>
```
`disable-user` ends every session, token family, and unused code of the user, and queues the back-channel logouts (D95). An access token still works at a resource server that checks it offline, until it expires (5 minutes by default). `enable-user` lets the user sign in again. The old sessions and tokens stay ended.

### Find the record of a change

The event types are `tenant.created`, `tenant.changed`, `client.registered`, `client.secret_rotated`, `user.created`, `user.disabled`, and `user.enabled`. The correlation ID starts with `cli-` and the command name. The event does not name the person, because all operators use one database login. Keep that record in the platform that starts the container.

## Signing keys

Each tenant has its own keys. The key job (`SigningKeyJob`) runs on every server and does the rotation without an operator:

1. It creates the next key one publish wait before the active key reaches its rotation interval (90 days by default).
2. The new key is in the JWKS for one publish wait before it signs. The publish wait is the JWKS cache lifetime plus the server cache lifetime (10 plus 1 minutes by default).
3. The new key then signs. The old key stays in the JWKS until its last token has expired, plus the clock skew.

A tenant has at most one pending key, so two servers cannot create two next keys.

### Emergency key removal

Use this procedure only when a private key is stolen or exposed.

1. Find the `kid` of the key. It is in the JWT header and in the JWKS.
2. Run the command with the application connection string:
   ```
   docker run --rm -e ConnectionStrings__Heimdall="<connection string>" \
     -v <master key file>:/master.key:ro -e Heimdall__KeyStore__MasterKeyPath=/master.key \
     heimdall remove-key <tenant host> <kid>
   ```
   Locally: `dotnet run --project src/Heimdall.Api -- remove-key <tenant host> <kid>`.
3. The key leaves the JWKS at once. Tokens that the key signed stop working at Heimdall. Resource servers refuse them when their JWKS cache expires (10 minutes by default).
4. Heimdall activates a ready next key, or it creates a new key. Token issuance stops until the new key is active, at most one publish wait.
5. Another server can sign with the removed key for one server cache lifetime (1 minute by default). Restart all servers if you cannot accept this gap.
   A server that cannot read the database does not sign, but its JWKS can show the removed key for up to `LastGoodLimit` (1 hour by default, D96). Stop that server.
6. Find out how the key was exposed before you close the incident.

### Change the master key

The master key encrypts the private signing keys in the database (D97). All servers need the same file.

1. Create the new key: `openssl rand -base64 32 > master-new.key`. The user with uid 1654 must be able to read the file.
2. On each server, add the new file to `Heimdall:KeyStore:PreviousMasterKeyPaths`. Restart the servers one at a time. Now every server can open a key that another server creates in step 3.
3. On each server, set `MasterKeyPath` to the new file, and put the old file in `PreviousMasterKeyPaths`. Restart the servers one at a time. With one server, skip step 2.
4. New signing keys now use the new master key. Keep the old file until no `pending` or `active` row of `signing_keys` has its ID. The next rotation does this, after 90 days by default. The ID is the second part of `private_key_ref`:
   ```sql
   SELECT kid, status, split_part(private_key_ref, ':', 2) AS master_key_id FROM signing_keys;
   ```

### Lost or stolen master key

- **Lost:** Heimdall cannot sign. Set a new master key and restart the servers. Then run `remove-key` for the pending key and the active key of each tenant.
- **Stolen, together with a copy of the database:** every signing key is exposed. Set a new master key without the old one, and restart the servers. Then run `remove-key` for every key in the JWKS of each tenant.

`remove-key` stops token issuance for that tenant for one publish wait.

## Data Protection key ring

Data Protection keys are not signing keys. They protect values that only Heimdall reads: the antiforgery tokens, the sealed `logout_request`, and the email outbox. All servers share one key ring in the table `data_protection_keys` (D91). A certificate encrypts the keys. Heimdall creates the next key without an operator, about every 90 days.

### Create the certificate

1. Create an RSA key and a self-signed certificate. Heimdall does not check the certificate chain or the end date.
   ```
   openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=heimdall-key-ring" -keyout key-ring.key -out key-ring.crt
   ```
2. Put both in one PKCS#12 file. The command asks for a password.
   ```
   openssl pkcs12 -export -inkey key-ring.key -in key-ring.crt -out key-ring.pfx
   ```
3. Delete `key-ring.key`. Keep `key-ring.pfx` and its password in the secret store.
4. Mount the file in each server. The user with uid 1654 must be able to read it.
5. Set `Heimdall:DataProtection:CertificatePath` and `CertificatePassword` on each server. Use the same certificate on all servers.

### Change the certificate

1. Create the new certificate.
2. On each server, set `CertificatePath` to the new file. Move the old file to `PreviousCertificates:0:Path` and its password to `PreviousCertificates:0:Password`.
3. Restart the servers one at a time.
4. Keep the old certificate for 100 days. After that, no key in use needs it. Then remove it from the configuration.

### Lost or stolen certificate

No lasting data depends on the key ring. A new key ring costs only this: open sign-in pages must load again, and the servers drop the emails that wait in the outbox.

- **Lost:** set a new certificate and restart all servers. Each server creates new keys, because it cannot open the old ones.
- **Stolen, together with a copy of the database:** stop all servers. Run `DELETE FROM data_protection_keys;` as the database owner. Set a new certificate. Start the servers.

## Background jobs

Every server runs the four jobs. They are safe to run on many servers at the same time.

| Job | What it does | How servers share the work |
|---|---|---|
| `SigningKeyJob` | Creates, activates, and retires signing keys. | One pending key for each tenant, and `status` is a concurrency token. |
| `PurgeJob` | Deletes expired and ended rows in batches: codes, token families with their refresh tokens, sessions, stored requests, DPoP proofs, client assertions, throttle rows, back-channel logout rows. | `FOR UPDATE SKIP LOCKED`: two servers never wait for the same rows. |
| `BackchannelLogoutJob` | Sends the signed `logout_token` to each client after a sign-out (D35). | A server takes rows with a lease. A crashed server's rows come back after the lease. |
| `EmailJob` | Sends the emails of the outbox: sign-up codes, reset codes, and security notices (D60). | A server takes rows with a lease. A crashed server's rows come back after the lease. |

`Heimdall:Jobs:Enabled = false` stops all four loops. Use it only for a test host or for a server that must not change keys.

## Health, telemetry, and proxies

- `/health/live` answers when the process runs. `/health/ready` answers when the database answers. The body is one word, `Healthy` or `Unhealthy`.
- During a database outage, tokens are not issued, but the JWKS and discovery still answer (D96). `/health/ready` is `Unhealthy` then. If the load balancer sends no traffic to a server that is not ready, resource servers cannot reach the JWKS. Put a CDN in front, or send `/.well-known/` to servers that are only live.
- Set `Heimdall:Health:Port` to a management port. The probes then answer only on that port. Do not publish that port to the internet.
- Set `OTEL_EXPORTER_OTLP_ENDPOINT` to send OpenTelemetry traces and metrics to a collector. Without it, Heimdall sends nothing. Heimdall's meter is `Heimdall`. Watch `heimdall.security.alerts`: each alert is a code reuse or a refresh token reuse. A person must look at each one.
- Behind a proxy, list it in `Heimdall:ForwardedHeaders`. Without that, every request seems to come from the proxy, and the rate limits for each IP block everyone together. Heimdall never reads `X-Forwarded-Host`.

## Configuration reference

All durations use the .NET format `d.hh:mm:ss`, for example `00:10:00` for 10 minutes. A value that is not valid stops the server at startup.

### Connection strings

| Key | Default | Meaning |
|---|---|---|
| `ConnectionStrings:Heimdall` | None. Required. | The application login, a member of `heimdall_app`. |
| `ConnectionStrings:HeimdallPlatform` | `ConnectionStrings:Heimdall` | The platform login, a member of `heimdall_platform`. |

### `Heimdall:Issuer`

| Key | Default | Meaning |
|---|---|---|
| `Port` | None (443) | The public port, when it is not 443. The scheme is always `https`, and the host is the tenant's host (D21). |

### `Heimdall:SigningKeys`

| Key | Default | Meaning |
|---|---|---|
| `JwksCacheLifetime` | 10 minutes | The `max-age` of the JWKS. |
| `ServerCacheLifetime` | 1 minute | How long one server keeps a tenant's keys in memory. |
| `LastGoodLimit` | 1 hour | How long the JWKS and discovery keep the last good keys and tenants when the database does not answer (D96). The limit is 1 day. Zero turns it off. |
| `ActivationCheckInterval` | 30 seconds | How often the key job runs. |
| `RotationInterval` | 90 days | How long a key signs before the next key replaces it. |
| `ClockSkew` | 5 minutes | The extra time that a retired key stays in the JWKS after its last token. |
| `DevelopmentKeyFile` | `.local/signing-keys.json` | Development only. The file of plain private keys, relative to the server folder. |

### `Heimdall:KeyStore`

| Key | Default | Meaning |
|---|---|---|
| `MasterKeyPath` | None. Required outside Development. | A file with the master key: 32 random bytes in base64 (D97). Without it, Development uses the development key file. |
| `PreviousMasterKeyPaths` | Empty | Older master keys. They only open existing signing keys. |

### `Heimdall:PlatformLimits`

The smallest and largest value that a tenant or a client may set (D16). Each entry has `Min` and `Max`.

| Key | Default |
|---|---|
| `SessionIdle` | 5 minutes to 24 hours |
| `SessionAbsolute` | 1 hour to 30 days |
| `AccessToken` | 1 minute to 60 minutes |
| `RefreshIdle` | 1 hour to 30 days |
| `RefreshAbsolute` | 1 day to 90 days |

### `Heimdall:PasswordHashing`

| Key | Default | Meaning |
|---|---|---|
| `MemoryKiB` | 65536 (64 MiB) | Argon2id memory for one hash. |
| `Iterations` | 3 | Argon2id passes over the memory. |
| `MaxConcurrentHashes` | The number of processors | Hashes that run at the same time. Each one holds `MemoryKiB`. |
| `MaxQueueWait` | 5 seconds | The wait for a free slot. After it, the sign-in gets `503` with `Retry-After`. |

Size the server memory for `MemoryKiB` times `MaxConcurrentHashes`, plus the rest of the server.

### `Heimdall:LoginThrottle`

| Key | Default | Meaning |
|---|---|---|
| `FreeFailures` | 5 | Failures in a row for one account and source that cost no wait. |
| `MaxDelay` | 15 minutes | The longest wait. The wait doubles with each failure after the free ones. |
| `ResetAfter` | 24 hours | A source with no failure for this long starts again from zero. |

### `Heimdall:RateLimits`

Each entry has `PermitLimit` and `Window` (1 minute by default). The counters are for each server.

| Key | Default `PermitLimit` | Counts |
|---|---|---|
| `Login` | 5 | Sign-in attempts for each IP. A change of a password or an email address also counts, because it checks the password. A request that the CSRF checks refuse does not count. |
| `Passkey` | 20 | Passkey requests for each IP that check no sign-in: the start of a sign-in, and each change of passkeys. The check of a passkey sign-in counts in `Login`. |
| `Authorize` | 120 | `/authorize` requests for each IP. |
| `UserInfo` | 600 | `/userinfo` requests for each IP. |
| `UserInfoSubject` | 120 | `/userinfo` reads for each user of a client, for a token that passed its checks. |
| `PublicClientUserIssuance` | 30 | Token issuances of a public client for each user. |
| `ClientIntrospection` | 600 | Successful `/introspect` calls for each client. |
| `PublicRevocation` | 60 | `/revoke` requests of public clients for each IP. |
| `ClientRevocation` | 300 | Successful `/revoke` calls for each confidential client. |
| `PublicPush` | 60 | `/par` requests of public clients for each IP. |
| `Challenge` | 10 per hour | Sign-ups, password resets, and email changes that one IP starts. Each can send an email (D61). |
| `ClientFailures` | 60 | Failed `/token` and `/revoke` requests for each IP. |
| `ClientIssuance` | 300 | Successful token issuances for each confidential client. |

### `Heimdall:Purge`

| Key | Default | Meaning |
|---|---|---|
| `Interval` | 1 hour | How often the purge job runs. |
| `BatchSize` | 1000 | The most rows that one statement deletes. |
| `FamilyRetention` | 7 days | How long an ended token family stays. A reused token of a recent family must still revoke and alert. |
| `CodeRetention` | 24 hours | How long an expired code with no family stays. |
| `SessionRetention` | 7 days | How long an ended session stays, for an investigation. |
| `BackchannelLogoutRetention` | 1 day | The longest time that a back-channel logout row may stay. |
| `EmailRetention` | 1 day | The longest time that an unsent email may stay in the outbox. |
| `ChallengeRetention` | 24 hours | How long an email challenge stays after it expires. The mail limits count it. |

### `Heimdall:BackchannelLogout`

| Key | Default | Meaning |
|---|---|---|
| `Interval` | 5 seconds | How often the job looks for due rows. |
| `Timeout` | 5 seconds | The time limit of one call (D35). |
| `MaxRetries` | 5 | Retries after the first call. After the last failure, the row is dropped. |
| `FirstRetryDelay` | 30 seconds | The wait before the first retry. Each later wait is twice as long. |
| `BatchSize` | 16 | The most rows that one pass sends at the same time. |
| `BlockPrivateAddresses` | `true` | Refuse loopback, private, and link-local addresses (D35). Development sets it to `false`. |

### `Heimdall:Registration`
| Key | Default | Meaning |
|---|---|---|
| `CodeKey` | none | Base64 key of at least 32 bytes for the sign-up code HMAC (D58). Keep it in a secret store, never in the database. Without it, sign-up answers `503` and the server logs a warning. Development makes a random key at each start. A new key ends the codes in progress, which live 10 minutes. |

To close sign-up for a tenant, set `registration_open = false` on its row.

### `Heimdall:BreachCheck`
| Key | Default | Meaning |
|---|---|---|
| `Enabled` | true | False turns the breached-password check off. `appsettings.Development.json` sets it to false. |
| `Address` | `https://api.pwnedpasswords.com/range/` | The range API (D67). It must use https and end with a slash. |
| `Timeout` | 3 seconds | The time limit of one call. |

The check runs at sign-up and at password reset, never at sign-in. It sends 5 characters of a SHA-1 hash and asks for padding. Heimdall never sends the password. If the API fails or times out, the password step answers `503` and the user tries again. The server logs a warning. Allow outbound HTTPS to the API host in production.

### `Heimdall:Email`

Heimdall sends email through the outbox and `EmailJob` (D60). Set `Smtp:Host` before you turn on sign-up. Without a host, outside Development, a send fails, logs the failure, and retries until the row is dropped. The server still runs. A signed-in user can then still change the password, but not the email address, and gets no notice (D108). Put `Smtp:Password` in a secret store, never in a file of the repository.

| Key | Default | Meaning |
|---|---|---|
| `FromAddress` | `no-reply@localhost` | The sender address. Use an address of a domain with SPF, DKIM, and DMARC set up, or mailboxes will reject the email. |
| `FromName` | `Heimdall` | The sender name. |
| `Smtp:Host` | empty | The SMTP server. In Development, an empty host means that Heimdall writes each email to a file. |
| `Smtp:Port` | 587 | The port. |
| `Smtp:StartTls` | `true` | `true`: start TLS on the port (587). `false`: TLS from the first byte (465). Heimdall never sends mail in plain text. |
| `Smtp:Username`, `Smtp:Password` | empty | Credentials. An empty user name means no login. |
| `SinkDirectory` | `.local/mail` | Development only. One `.eml` file for each email. A file holds the code, so never use the sink outside Development. |
| `Interval` | 5 seconds | How often the job looks for due rows. |
| `Timeout` | 30 seconds | The time limit of one send. |
| `MaxRetries` | 5 | Retries after the first send. After the last failure, the row is dropped. |
| `FirstRetryDelay` | 30 seconds | The wait before the first retry. Each later wait is twice as long. |
| `BatchSize` | 16 | The most rows that one pass sends. |

The metric `heimdall.email.deliveries` counts sends by outcome (`sent`, `failed`, `dropped`). The log names the row and the template, never the address or the code. A row can hold a code, so the outbox values are encrypted. A server that cannot open the key ring drops the rows of the other servers.

### `Heimdall:DataProtection`

| Key | Default | Meaning |
|---|---|---|
| `CertificatePath` | None. Required outside Development. | The PKCS#12 file with an RSA certificate and its private key. It encrypts the Data Protection key ring. Development stores the keys in plain form when it is empty. |
| `CertificatePassword` | None | The password of the file. Keep it in a secret store. |
| `PreviousCertificates:<n>:Path`, `PreviousCertificates:<n>:Password` | None | Older certificates. They only open existing keys, after a certificate change. |

### `Heimdall:ForwardedHeaders`

| Key | Default | Meaning |
|---|---|---|
| `KnownProxies` | Empty | Proxy addresses, for example `10.0.0.5`. |
| `KnownNetworks` | Empty | Proxy networks in CIDR form, for example `10.0.0.0/24`. |

With both empty, Heimdall reads no forwarded header. Heimdall trusts one hop only.

### `Heimdall:Health`

| Key | Default | Meaning |
|---|---|---|
| `Port` | None (every port) | The management port for the probes. |

### `Heimdall:Jobs`

| Key | Default | Meaning |
|---|---|---|
| `Enabled` | `true` | Runs the loops of the three background jobs. |

### `Heimdall:Ui`

The paths of the account pages. Keep the defaults unless the pages move.

| Key | Default |
|---|---|
| `LoginPath` | `/account/login` |
| `ConsentPath` | `/account/consent` |
| `SelectAccountPath` | `/account/select-account` |
| `ErrorPath` | `/account/error` |
| `LogoutPath` | `/account/logout` |
| `SignedOutPath` | `/account/signed-out` |
| `AccountDirectory` | `wwwroot/account`, relative to the server folder. The image puts the built account pages there. |

### Other settings

| Key | Meaning |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | The OpenTelemetry collector. Without it, Heimdall sends no telemetry. |
| `ASPNETCORE_ENVIRONMENT` | `Development` allows the development key file, `seed-dev`, and the OpenAPI document. Never set it in production. |
| `Logging:LogLevel` | The standard .NET log levels. Logs are JSON outside Development. Heimdall never logs a secret, a code, or a token (D7). |
