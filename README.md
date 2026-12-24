<div align="center">

<img src="docs/brand/logos/heimdall-mark.svg" alt="" width="96" height="96">

# Heimdall

**A self-hosted OAuth 2.1 and OpenID Connect identity provider, built on .NET 10.**

[![CI](https://github.com/Parth2500/Heimdall/actions/workflows/ci.yml/badge.svg)](https://github.com/Parth2500/Heimdall/actions/workflows/ci.yml)
[![UI](https://github.com/Parth2500/Heimdall/actions/workflows/ui.yml/badge.svg)](https://github.com/Parth2500/Heimdall/actions/workflows/ui.yml)
[![Browser tests](https://github.com/Parth2500/Heimdall/actions/workflows/browser.yml/badge.svg)](https://github.com/Parth2500/Heimdall/actions/workflows/browser.yml)
[![CodeQL](https://github.com/Parth2500/Heimdall/actions/workflows/codeql.yml/badge.svg)](https://github.com/Parth2500/Heimdall/actions/workflows/codeql.yml)

[Quick start](#quick-start) · [Integrate](docs/documentation.md) · [Threat model](docs/threat-model.md) · [Architecture](#architecture) · [Roadmap](#roadmap)

</div>

> [!WARNING]
> Heimdall is a portfolio project in development. It has had no independent security review. Do not use it in production.

## Features

| Area | What you get |
|---|---|
| **Protocols** | Authorization code with PKCE, client credentials, refresh tokens, discovery, JWKS, `/userinfo`, revocation, introspection, pushed authorization requests (PAR), RP-initiated and back-channel logout |
| **Accounts** | Sign-up with email verification, password reset, change of password and email address, passkeys, several accounts in one browser, consent that the user can remove |
| **Token security** | DPoP sender-constrained tokens, refresh token rotation with reuse detection, `private_key_jwt`, signing key rotation |
| **Platform** | A separate issuer, users, clients, and keys for each tenant, PostgreSQL row-level security, rate limits, audit events, OpenTelemetry |
| **For developers** | A browser client library with an Angular adapter, an ASP.NET Core package, a demo app, and a sample API |

The browser library and the .NET package are not on npm or NuGet yet.

## Secure by default

- **PKCE with `S256` is mandatory** for every client. There is no implicit flow and no password grant.
- **Redirect URIs match exactly.** The one exception is the port of a loopback address for a public client.
- **A reused code or refresh token revokes the token family** and raises a security alert.
- **Passwords use Argon2id.** Heimdall also checks them against known breaches.
- **Every decision traces to a threat model**, with STRIDE for each endpoint and trust boundary.

Heimdall runs the OpenID Foundation conformance suite locally, with a patch to the suite. The [results](docs/conformance.md) are not a certification.

## Quick start

You need the .NET 10 SDK (10.0.400 or later), Node.js 24 with pnpm, and Docker.

```sh
git clone https://github.com/Parth2500/Heimdall.git && cd Heimdall

# 1. Start PostgreSQL. Set POSTGRES_PASSWORD in .env first.
cp .env.example .env
docker compose up -d

# 2. Give the API the connection string.
dotnet user-secrets set "ConnectionStrings:Heimdall" \
  "Host=localhost;Port=5432;Database=heimdall;Username=heimdall;Password=<POSTGRES_PASSWORD>" \
  --project src/Heimdall.Api

# 3. Build the sign-in pages.
(cd ui && pnpm install --frozen-lockfile --ignore-scripts && pnpm run build)

# 4. Create the database, a development tenant, clients, and users.
dotnet run --project src/Heimdall.Api -- seed-dev

# 5. Start the server.
dotnet run --project src/Heimdall.Api --launch-profile https
```

`seed-dev` prints each password and the client secret once, so save them. The server activates its first signing key after 35 seconds. Then request a token:

```sh
curl -k --resolve acme.localhost:7200:127.0.0.1 -u "demo-service:<client_secret>" \
  -d grant_type=client_credentials https://acme.localhost:7200/oauth/v1/token
```

Heimdall finds the tenant from the host name, so use `acme.localhost`. To sign in with a browser, run the [demo app](ui/README.md#demo-spa-against-heimdall).

## Use Heimdall in your app

Heimdall follows the standards, so any certified OpenID Connect library works. To protect an ASP.NET Core API with the Heimdall package:

```csharp
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddHeimdallJwtBearer("https://acme.example.com", "https://api.orders.example.com");
```

The [client documentation](docs/documentation.md) covers browser apps, server apps, services, and APIs.

## Architecture

```mermaid
flowchart LR
    app["Your app or API"] -->|"OAuth 2.1 / OIDC"| api
    browser["User's browser"] -->|"sign-in pages (Angular)"| api
    subgraph heimdall["Heimdall"]
        api["Api"] --> application["Application"] --> domain["Domain"]
        api --> infrastructure["Infrastructure"] --> application
    end
    infrastructure --> db[("PostgreSQL")]
```

Heimdall follows Clean Architecture: dependencies point inward, and tests fail the build when a layer rule breaks. Sessions are in PostgreSQL, not in server memory.

**Stack:** .NET 10, ASP.NET Core, EF Core, PostgreSQL, Angular.

| Path | Content |
|---|---|
| `src/Heimdall.Domain` | Entities and rules, with no dependencies |
| `src/Heimdall.Application` | Use cases and interfaces |
| `src/Heimdall.Infrastructure` | EF Core, PostgreSQL, and key storage |
| `src/Heimdall.Api` | Endpoints and composition root |
| `src/Heimdall.AspNetCore` | Package for .NET apps that use Heimdall |
| `ui/` | Sign-in pages, demo app, browser library, and UI kit |
| `samples/` | A small API that trusts Heimdall tokens |
| `tests/` | Unit tests, PostgreSQL integration tests, and [fuzz harnesses](docs/development.md#fuzzing) |

## Documentation

| Read this | To learn |
|---|---|
| [Client documentation](docs/documentation.md) | How to connect an app or API |
| [Development guide](docs/development.md) | Tests, the container image, and local tools |
| [Deploy behind Cloudflare](docs/deploy-cloudflare.md) | Docker Compose and a Cloudflare Tunnel on one server |
| [Back up and restore](docs/backup-restore.md) | What to back up, how to restore, and what a restore does to sessions |
| [Operations runbook](docs/operations.md) | Database roles, migrations, admin commands, keys, jobs, and configuration |
| [Threat model](docs/threat-model.md) | Threats and security decisions |
| [Schema design](docs/schema-design.md) and [domain model](docs/domain-model.md) | Tables, atomic SQL, and entity rules |
| [Front-end design](docs/frontend-design.md) and [mockups](docs/mockups/README.md) | The sign-in pages and the demo app |
| [Diagrams](docs/diagrams/README.md) | Flows and data model |
| [Decision records](docs/decisions/README.md) and [changelog](CHANGELOG.md) | What changed, and why |

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 0. Design | Threat model and design documents | Done |
| 1. Core engine | Code flow with PKCE, key rotation, refresh rotation, Argon2id | Done |
| 2. Hardening | DPoP, PAR, rate limits, introspection, logout, conformance | Done |
| 3. Breadth | Account features, passkeys, consent, client libraries | In progress |
| 4. Operations | Infrastructure as code, load tests | Planned (CI exists) |

Phase 3 still needs tenant administration, the admin portal, the account portal, and published packages.

## Security

Report a vulnerability in private. See [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). The IBM Plex fonts keep their own license (SIL Open Font License 1.1).
