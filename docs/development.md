# Development guide

This guide is for people who change Heimdall. To run it for the first time, see the [quick start](../README.md#quick-start).

## Build and test

You need the .NET 10 SDK, feature band 10.0.400 or later. `global.json` pins the version.

```
dotnet build Heimdall.slnx
dotnet test Heimdall.slnx
```

The integration tests start PostgreSQL with Testcontainers. Without Docker, they are skipped. CI requires them.

To use rootless Podman instead of Docker on Linux, start its socket and set two variables:
```
systemctl --user start podman.socket
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock
export TESTCONTAINERS_RYUK_DISABLED=true   # Ryuk often fails under rootless Podman
```

### Failure-injection tests

`FailureInjectionTests` checks what Heimdall does when a part fails in the middle of a request. The rule is: fail closed, and leave nothing half done.

- `ToxiproxyFixture` starts Toxiproxy between the server and PostgreSQL. It can cut the connection, or lose the answers of PostgreSQL.
- `DatabaseFault` runs an action just before a chosen SQL statement or a `COMMIT`. A new test names the statement and does not depend on timing.
- The assertions read PostgreSQL directly, not through the proxy.

When you add a statement to one of these transactions, add it to the test of that transaction.

### Property tests

The tests in `tests/Heimdall.UnitTests/Properties` use CsCheck. Each test states a rule for every input, and CsCheck tries thousands of generated inputs against it. The parsers of client input must refuse bad input without an exception.

Each run uses new random inputs. A failure prints a seed. To run the same inputs again, set the seed:
```
CsCheck_Seed=<seed> dotnet test tests/Heimdall.UnitTests --filter "FullyQualifiedName~Properties"
```
Add each failure as an example test too, so that it stays tested.

### Fuzzing

`tests/Heimdall.Fuzz` has one harness for each parser that reads bytes from an attacker. The harnesses use SharpFuzz and libFuzzer, which change the inputs toward code that no earlier input reached. The property tests use random inputs, so they can miss that code.

| Target | Code under test |
|---|---|
| `jwt` | `Jws`, `TenantJwsVerifier`, `AccessTokenValidator`, `IdTokenHintValidator` |
| `dpop-proof` | `DpopProofValidator` |
| `client-assertion` | `ClientAssertionValidator` |
| `oauth-form` | `OAuthFormReader`, which has the form rules of `/token`, `/revoke`, `/par`, and `/introspect`, and the parsers of the parameter values |
| `public-jwk` | `PublicJwk` |

A parser must return a result for every input. An exception, a run of more than 5 seconds, or an allocation of more than 4 MiB for one input is a finding. The harness signs the JWT inputs, because a fuzzer cannot make a valid signature.

To fuzz one parser for 60 seconds on Linux, install clang with its libFuzzer runtime, then run the script:
```
sudo apt-get install clang libclang-rt-dev
tests/Heimdall.Fuzz/run.sh oauth-form 60
```

The script writes new inputs and findings to `.local/fuzz`. The committed inputs are in `tests/Heimdall.Fuzz/corpus`. `Program.cs` and the summary of each target describe the input format.

When the fuzzer finds an input:
1. Run the input again. This needs no clang:
   ```
   dotnet run --project tests/Heimdall.Fuzz -- oauth-form .local/fuzz/oauth-form/findings/<file>
   ```
2. Write a unit test that fails with this input.
3. Correct the parser.
4. Add the input to the corpus.

The workflow `fuzz.yml` runs each harness for 20 minutes each week, and for one minute on a pull request that changes a parser. Its log is public, and it prints each finding.

### Mutation testing

Stryker.NET is a local tool. It mutates one project and runs the unit tests against each mutant.
```
dotnet tool restore
cd tests/Heimdall.UnitTests
dotnet stryker --project Heimdall.Domain.csproj
dotnet stryker --project Heimdall.Application.csproj
dotnet stryker --project Heimdall.Infrastructure.csproj -m "**/Keys/AccessTokenValidator.cs" -m "**/Keys/TenantJwsVerifier.cs" -m "**/Keys/IdTokenHintValidator.cs" -m "**/Keys/Jws.cs" -m "**/Dpop/DpopProofValidator.cs" -m "**/Keys/PublicJwk.cs" -m "**/Clients/ClientAssertionValidator.cs" -m "**/Logout/OutboundAddressGuard.cs"
dotnet stryker --project Heimdall.Api.csproj -m "**/Endpoints/OAuthFormReader.cs"
```

In Infrastructure and Api, only the token and hint validators, the DPoP proof validator, the outbound address guard, and the form reader have unit tests. The integration tests cover the rest. In `Heimdall.AspNetCore`, only `DpopCheck` and the in-memory replay store have unit tests. The tests of its back-channel logout are in the integration project, but they need no Docker.

A surviving mutant shows a rule that no test checks. Write a test that kills it.
Some mutants change only the timing or the text, and no test can detect them. Mark each one in the code with `// Stryker disable once <mutator> : <reason>`.
A marker disables every variant of that mutator on the line. When a marker would also hide a mutant that a test kills, change the code instead.
When Stryker logs "Safe Mode", it skipped every mutant of a method, because one mutant did not compile. An `out` variable that is read after a `||` chain is the usual cause. Change the code so that Stryker can test the method.
`stryker-config.json` ignores three groups of mutants:
- Argument guards and exception constructors.
- `ConfigureAwait`. The test host has no synchronization context.
- The audit detail of `OAuthError`. The client sees only the error code (D5).

The configuration also excludes `DependencyInjection.cs`. The integration tests cover the service wiring.
The unit tests use in-memory fakes for the stores. `InMemoryTokenStore` has the same conditions as each SQL statement in `EfTokenStore`, and a rollback undoes its changes. The integration tests check the SQL itself.

### Interop tests

Certified client libraries sign in, refresh, revoke, and sign out against Heimdall (issue #21).

- ASP.NET Core OpenID Connect handler: `tests/Heimdall.IntegrationTests/Interop`. It runs with the integration tests, so CI runs it. The handler uses PAR, because discovery lists the endpoint.
- `oidc-client-ts`: `ui/interop`. It needs a running Heimdall (`seed-dev`, then `dotnet run --launch-profile https`), a user, and the exported development certificate:
```
dotnet dev-certs https --export-path .local/heimdall-dev-ca.pem --format PEM --no-password
cd ui
HEIMDALL_INTEROP_EMAIL=<email> HEIMDALL_INTEROP_PASSWORD=<password> HEIMDALL_CA_FILE=../.local/heimdall-dev-ca.pem pnpm run interop
```
Delete the `.key` file that the export also writes. Without the variables, the tests are skipped. CI does not run them yet.

## The session API and database logins

The API for the Angular account pages is under `/session/v1`. It covers sign-in, accounts, sessions, consent, sign-up, password reset, and passkeys. It needs the antiforgery header, so test it with the integration tests, not plain `curl`. In Development, its OpenAPI 3.1 document is at `https://acme.localhost:7200/openapi/v1.json`, and the Scalar page at `https://acme.localhost:7200/scalar/`. A generator can make a client from the document. The OAuth and OpenID Connect endpoints are not in it: discovery and the RFCs describe them.

The local `heimdall` database user is a superuser, so it bypasses row-level security. The integration tests use restricted logins instead. To run locally with the same restriction, create the logins once, then use them in `ConnectionStrings:Heimdall` and `ConnectionStrings:HeimdallPlatform`. Keep the superuser for migrations and `seed-dev`.
```sql
CREATE ROLE heimdall_app_login LOGIN PASSWORD '<password>' IN ROLE heimdall_app;
CREATE ROLE heimdall_platform_login LOGIN PASSWORD '<password>' IN ROLE heimdall_platform;
```

## Browser tests

The browser tests sign in, consent, refresh, and sign out in a browser, against Heimdall and the demo SPA. They also check the account pages for WCAG 2.2 AA violations (axe-core) in both themes. CI runs them on each pull request that changes `src`, `tests`, or `ui`. They need Docker, and ports 7200 and 4300 must be free.

1. Build the account pages and the demo SPA:
   ```
   cd ui && pnpm install --frozen-lockfile --ignore-scripts && pnpm run build && cd ..
   ```
2. Run the tests. The first run downloads the browser. `HEIMDALL_BROWSER` selects `chromium` (default), `firefox`, or `webkit`:
   ```
   HEIMDALL_BROWSER_TESTS=1 dotnet test tests/Heimdall.IntegrationTests --filter "FullyQualifiedName~IntegrationTests.Browser."
   ```

Without `HEIMDALL_BROWSER_TESTS=1`, `dotnet test` skips them.

## Manual tests with Bruno

`tools/bruno` is a Bruno collection for each endpoint: discovery, JWKS, `client_credentials`, introspection, the session API, `/authorize` with PKCE and with PAR, `/userinfo`, refresh and reuse, `/revoke`, and sign-out. It needs no browser. See [tools/bruno/README.md](../tools/bruno/README.md).

## Container image

The `Dockerfile` builds the account pages and the server into one image. It also builds the migration bundle as a separate target.
```
docker build -t heimdall .
docker build -t heimdall-migrate --target migrate .
```

- The server listens on port 8080 over plain HTTP. TLS ends at the proxy in front, such as Cloudflare or an ingress. Set `Heimdall:ForwardedHeaders` to that proxy, or every request looks like it comes from the proxy.
- The image is chiseled: it has no shell and no package manager, and the server runs as a non-root user (uid 1654). The `-extra` variant adds ICU, which password normalization (NFKC) needs.
- The platform probes `/health/live` and `/health/ready`. The image has no curl for a Docker `HEALTHCHECK`.
- Configuration comes from environment variables, for example `ConnectionStrings__Heimdall` and `ConnectionStrings__HeimdallPlatform`.
- The server never applies migrations. Run the bundle once for each release, with an owner connection string:
  ```
  docker run --rm heimdall-migrate --connection "<owner connection string>"
  ```
- Outside Development, the server refuses to start without `Heimdall:KeyStore:MasterKeyPath` (D97). The development key file holds plain private keys, so it is allowed only in Development.

## Operations

The [operations runbook](operations.md) covers the database roles, migrations, key rotation and emergency key removal, the background jobs, and every configuration section. Short forms of the main procedures:

Emergency removal of a stolen signing key (see `docs/threat-model.md`, JWKS):
```
dotnet run --project src/Heimdall.Api -- remove-key <tenant host> <kid>
```
The key leaves the JWKS at once, and tokens it signed stop working. Token issuance stops until the replacement key is active, at most one publish wait.

Telemetry: set `OTEL_EXPORTER_OTLP_ENDPOINT` (for example `http://localhost:4317`) to send OpenTelemetry traces and metrics to a collector. Without it, Heimdall sends nothing. Heimdall's own metrics are in the meter `Heimdall` (`heimdall.token.requests`, `heimdall.login.attempts`, `heimdall.password_hash.*`, `heimdall.security.alerts`, `heimdall.cache.lookups`).

Behind a reverse proxy, list the proxy addresses in `Heimdall:ForwardedHeaders:KnownProxies` (or CIDR ranges in `KnownNetworks`). The proxy must keep the original Host header and set `X-Forwarded-For` and `X-Forwarded-Proto`. Without this setting, Heimdall ignores forwarded headers.

Rate limits are in `Heimdall:RateLimits` (`Login`, `Challenge`, `Authorize`, `UserInfo`, `UserInfoSubject`, `ClientFailures`, `ClientIssuance`, `ClientIntrospection`, `PublicRevocation`, `ClientRevocation`, `PublicPush`, `PublicClientUserIssuance`, each with `PermitLimit` and `Window`). The counters are per server.

Health probes: `/health/live` (the process answers) and `/health/ready` (the database answers). Set `Heimdall:Health:Port` to a management port in each deployment, so the probes answer only there.

To create a migration, use the pinned tool: `dotnet dotnet-ef migrations add <Name> --project src/Heimdall.Infrastructure --startup-project src/Heimdall.Api --output-dir Persistence/Migrations`.

## Supply chain checks

- NuGet audit runs at each restore (`Directory.Build.props`). A known-vulnerable package, direct or transitive, fails the build, on a developer machine and in CI.
- CI pins each GitHub Action to a full commit SHA. A moved or hijacked tag cannot change the code that runs. Dependabot updates the pins.
- CodeQL scans the C# code with the `security-extended` queries on each push, each pull request, and once a week.
- Dependency review fails a pull request that adds a dependency with a known vulnerability.
- GitHub secret scanning with push protection, Dependabot alerts, and Dependabot security updates are on for the repository.
