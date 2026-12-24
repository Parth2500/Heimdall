# Deploy Heimdall on one server behind Cloudflare

This guide is for the operator. It runs Heimdall and PostgreSQL with Docker Compose on a Linux server. A Cloudflare Tunnel is the only way in. The files are in [`deploy/`](../deploy). The [operations runbook](operations.md) explains each setting. [DR-028](decisions/028-own-server-behind-cloudflare.md) records the reason for this setup.

## What you need

- A Linux server with Docker Engine or Podman, and Docker Compose, on `amd64`. For Podman, read [Podman instead of Docker](#podman-instead-of-docker) first. The image build needs the most memory. Use at least 4 GB.
- A Cloudflare account. The free plan is enough.
- An address: a domain that uses Cloudflare for DNS, or a free `workers.dev` address (step 3).
- One host name for each tenant, for example `login.example.com`. The host name becomes part of the issuer. A change of host name later breaks each client.

## Steps

### 1. Create the secrets

On the server:

```
git clone https://github.com/Parth2500/Heimdall.git
cd Heimdall/deploy
./init.sh
```

The script creates four files. Git ignores them.

| File | Contents |
|---|---|
| `.env` | The database passwords and the tunnel token. Docker Compose reads it. |
| `heimdall.env` | The settings of the server: connection strings, the key for sign-up codes, and email. |
| `secrets/key-ring.pfx` | The certificate that encrypts the Data Protection keys (#68). |
| `secrets/master.key` | The master key that encrypts the signing keys (D97). |

Keep a copy of these files in a password manager, never next to a database backup. A backup and the master key together reveal every signing key. If you lose the master key, Heimdall cannot sign, and you must replace each signing key ([runbook](operations.md#lost-or-stolen-master-key)). The script never replaces a file that exists.

### 2. Create the tunnel

1. In the Cloudflare dashboard, open **Networking > Tunnels** and select **Create Tunnel**.
2. Give the tunnel a name.
3. The dashboard shows an install command. Copy only the token from it. Do not run the command, because Docker Compose runs `cloudflared`.
4. Paste the token after `TUNNEL_TOKEN=` in `.env`. A person with this token can receive the traffic of your host name, so keep it secret.

### 3. Publish the host name

Choose one option. The host name becomes part of the issuer, so a later change from B to A breaks each client.

#### Option A: your own domain

1. Open the tunnel. Under **Routes**, select **Add route > Published application**.
2. Enter the host name of the tenant.
3. Enter the service URL `http://heimdall:8080`.
4. Leave the **HTTP Host Header** setting empty. Heimdall finds the tenant from the original host name (D21).

Cloudflare creates the DNS record. Do not add a route to port 8081. It is the management port.

Check these settings of the domain:

| Setting | Value | Reason |
|---|---|---|
| Minimum TLS Version | 1.2 | Older versions are not secure. |
| TLS 1.3 | On | The post-quantum key exchange needs it (D56). |
| Bot Fight Mode | Off | It can challenge servers that call `/token`, and a rule cannot make an exception. It also adds scripts, which the Content Security Policy of the account pages blocks. |
| Rocket Loader | Off | It changes the scripts of the account pages. |

#### Option B: a free address, no domain

A small Worker ([`deploy/worker/`](../deploy/worker)) receives the requests at `https://<name>.<account>.workers.dev`. It sends them through the tunnel with Workers VPC.

1. Create the VPC service. It names the container and its port:
   ```
   npx wrangler vpc service create heimdall --type http --tunnel-id <tunnel ID> --hostname heimdall --http-port 8080
   ```
2. Put the service ID in `deploy/worker/wrangler.jsonc`. The `name` in that file is the first part of the address.
3. Deploy the Worker. Run this in `deploy/worker`:
   ```
   npx wrangler deploy
   ```

Limits of this option:

- The free plan allows 100,000 requests each day for all Workers of the account. After that, Cloudflare answers with an error until the next day.
- Workers VPC is in beta. It is free during the beta, and Cloudflare can change it.
- The tunnel must use QUIC. The firewall must allow outbound UDP to port 7844.

### 4. Start

```
docker compose up -d --build
docker compose ps -a
```

The `migrate` container applies the migrations and stops with exit code 0. The server starts after it.

### 5. Create the tenant and the first client

```
docker compose run --rm -T heimdall create-tenant login.example.com "Example"
docker compose run --rm -T heimdall register-client login.example.com web-app --name "Web app" --type public --grant authorization_code --grant refresh_token --scope openid --scope offline_access --redirect-uri https://app.example.com/callback
```

Use the host name from step 3. Token issuance starts after about 12 minutes. The [runbook](operations.md#admin-commands) explains each command and option. A confidential client gets a secret, which the command prints once.

With no email service, nobody can sign up. Create the accounts yourself, and close sign-up:

```
docker compose run --rm heimdall create-user login.example.com you@example.com
docker compose run --rm -T heimdall set-registration login.example.com closed
```

A user can change their password at `https://login.example.com/account/security`. A change of the email address needs an email service.

The first command asks for the password.

### 6. Check

Run these commands on another computer:

```
curl https://login.example.com/.well-known/openid-configuration
openssl s_client -connect login.example.com:443 -tls1_3 -brief </dev/null
```

- The first command prints the discovery document after the tenant exists. Before that, the answer is an empty `404`.
- The second command prints `Negotiated TLS1.3 group: X25519MLKEM768`. It needs OpenSSL 3.5 or later on your computer.
- After a sign-in, `source_ip` in `audit_events` must be the address of your computer. If it is `172.30.57.10`, the forwarded headers do not work, and the rate limits block all users together.

## Podman instead of Docker

The deployment also runs with rootless Podman. It needs no root and no Docker service. This was tested on Fedora 44 with Podman 5.8 and Docker Compose 5.8.

1. Start the socket of your user, and use it in this terminal:
   ```
   systemctl --user enable --now podman.socket
   export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock
   ```
2. In the root folder of the repository, build the images with Podman:
   ```
   podman build -t heimdall .
   podman build -t heimdall-migrate --target migrate .
   ```
3. In step 4, use `--no-build` in place of `--build`. All other commands stay the same.

Rootless containers can stop when the user logs out, and they do not start after a reboot. After a reboot, run `docker compose up -d --no-build` in `deploy/` again.

## Update

1. Back up the database:
   ```
   ./backup.sh
   ```
   The first time, do the "Set up" of the [backup guide](backup-restore.md). Copy the file to another machine. It holds password hashes, email addresses, and encrypted signing keys.
2. Get the new version and start it:
   ```
   git pull
   docker compose up -d --build
   ```

Sign-in stops for a few seconds while the server container restarts.

## Security notes

- **Never set `ASPNETCORE_ENVIRONMENT` to `Development` on this server.** Development turns off protections, for example the block on calls to private addresses.
- **Cloudflare sees all traffic.** TLS ends at Cloudflare. It can read passwords, codes, and tokens (trust boundary B6). Passkeys and DPoP-bound tokens stay useful there: a copied value alone does not sign in again.
- **Heimdall trusts forwarded headers from one address only**, the fixed address of `cloudflared` in the `edge` network. Heimdall reads the last value of `X-Forwarded-For`. Cloudflare writes it (option A), or the Worker writes it from `CF-Connecting-IP` (option B). A client cannot forge it.
- **A person who controls the server can copy the signing keys.** The master key protects a copy of the database, not a server that an attacker controls (DR-029).
- **The server has no rights to change the schema.** Three database logins exist: the owner for migrations, one for requests, and one for the platform jobs. The `heimdall` container gets only the last two.
- **The database has no route to the internet**, and no container publishes a port.
- **`docker compose down -v` deletes the database.** Use `docker compose down` to stop.
