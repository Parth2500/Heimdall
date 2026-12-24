import { HeimdallConfig } from 'heimdall-client';

/** Where the demo runs, and which Heimdall it uses there. */
export interface DemoEnvironment {
  readonly issuer: string;
  /** The sample API (`samples/Heimdall.SampleApi`), or null where nobody runs it. */
  readonly sampleApi: string | null;
}

/** The public demo (docs/deploy-cloudflare.md). */
const PUBLIC_DEMO_ORIGIN = 'https://heimdall-demo.drunkdragonslayer.workers.dev';

/** Compares the whole origin, so no other address can select the public Heimdall. */
export function environmentFor(origin: string): DemoEnvironment {
  return origin === PUBLIC_DEMO_ORIGIN
    ? { issuer: 'https://heimdall.drunkdragonslayer.workers.dev', sampleApi: null }
    : // The development tenant that `seed-dev` creates. Its issuer has the Kestrel port (IssuerOptions).
      { issuer: 'https://acme.localhost:7200', sampleApi: 'https://localhost:4301' };
}

const environment = environmentFor(window.location.origin);

export const HEIMDALL_ISSUER = environment.issuer;

/** The public client that `seed-dev` registers for this application (frontend-design.md, S6). */
export const DEMO_CLIENT_ID = 'demo-spa';

/** A Heimdall token names one audience (D22), so the demo asks for one token for each of these. */
export const USERINFO_URL = `${HEIMDALL_ISSUER}/oauth/v1/userinfo`;

/** In development, it is the default audience of `demo-spa`. */
export const SAMPLE_API = environment.sampleApi;

export function demoAuthConfig(origin: string): HeimdallConfig {
  const { issuer, sampleApi } = environmentFor(origin);
  return {
    issuer,
    clientId: DEMO_CLIENT_ID,
    redirectUri: `${origin}/callback`,
    // Exactly the URI that the client registration has, with the slash: Heimdall compares by exact match (D32).
    postLogoutRedirectUri: `${origin}/`,
    // `offline_access` gets a refresh token. `email` releases `email` and `email_verified`.
    scopes: ['openid', 'email', 'offline_access', ...(sampleApi ? ['orders.read'] : [])],
  };
}
