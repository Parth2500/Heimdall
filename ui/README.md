# Heimdall UI

One Angular workspace (U1 in `docs/frontend-design.md`). It holds the `account` application (the Heimdall login, consent, error, and signed-out pages), the `demo` application (a sample client), the `client` library (the Heimdall browser library, not on npm yet), and the `ui-kit` library (design tokens and the page frame, U16).

## Setup

Use Node.js 24 (`.nvmrc`) and the pnpm version in the `packageManager` field of `package.json`. Install without install scripts (U8):

```sh
pnpm install --frozen-lockfile --ignore-scripts
```

## Commands

| Command                | What it does                                                                          |
| ---------------------- | ------------------------------------------------------------------------------------- |
| `pnpm start`           | Serves the demo SPA on `https://demo.localhost:4300`, with a self-signed certificate. |
| `pnpm test`            | Runs the unit tests once (Vitest).                                                    |
| `pnpm run build`       | Builds the demo SPA with subresource integrity.                                       |
| `pnpm run lint:format` | Checks the formatting (Prettier).                                                     |

## Demo SPA against Heimdall

1. Run `seed-dev` (see the root README). It registers the public client `demo-spa` and prints the password of `alice@acme.localhost` once.
2. Build the account pages: `pnpm run build` or `pnpm run watch:account`.
3. Run Heimdall with the `https` launch profile, then `pnpm start`.
4. Open `https://demo.localhost:4300` and accept the development certificates of both origins.

## Dependency overrides

`pnpm-workspace.yaml` has one override. Remove it when it is no longer needed.

| Override                            | Reason                                                                                                                                                                                                                               | Remove when                                                     |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------- |
| `vite` 8.3.8 everywhere | `@angular/build` 22.2.3 pins `vite` 8.3.0, and `vitest` can resolve to it. Versions from 8.3.0 to 8.3.6 have a critical advisory (GHSA-p4f5-76q4-ffq7), and older ones have others. They affect the development server only. | `@angular/build` depends on `vite` 8.3.7 or later. |
