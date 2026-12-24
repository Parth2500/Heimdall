# DR-028: Heimdall runs on one server behind a Cloudflare Tunnel

- Date: 2026-12-24
- Status: Accepted. The owner chose this option on 2026-12-24.
- Affects: the deployment target in [CLAUDE.md](../../CLAUDE.md), and trust boundary B6 in the [threat model](../threat-model.md).

## Before

The deployment target was open. Azure was an option.

## After

Heimdall and PostgreSQL run with Docker Compose on a Linux server of the owner. A Cloudflare Tunnel is the only way in. The files are in `deploy/`. The code stays cloud-agnostic.

## Reason

- Heimdall cannot run as a Cloudflare Worker, because it is an ASP.NET Core server.
- Cloudflare Containers can run it. A container that is always on costs about 12 US dollars each month plus CPU time, and PostgreSQL must come from another provider. A container also sleeps when no request comes, and the background jobs of Heimdall must keep running.
- The tunnel opens no port on the server and hides its address.

## Consequences

- Cloudflare ends TLS, so it can read every request (B6).
- One server is one point of failure. The operator does the backups and updates.
- The production key store (#34) is still open. This setup has no key service of its own.
