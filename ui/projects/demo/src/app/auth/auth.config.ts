import { HeimdallConfig } from 'heimdall-client';

/** The development tenant that `seed-dev` creates. Its issuer has the Kestrel port (IssuerOptions). */
export const HEIMDALL_ISSUER = 'https://acme.localhost:7200';

/** The public client that `seed-dev` registers for this application (frontend-design.md, S6). */
export const DEMO_CLIENT_ID = 'demo-spa';

/** A Heimdall token names one audience (D22), so the demo asks for one token for each of these. */
export const USERINFO_URL = `${HEIMDALL_ISSUER}/oauth/v1/userinfo`;

/** The sample API (`samples/Heimdall.SampleApi`). It is the default audience of `demo-spa`. */
export const SAMPLE_API = 'https://localhost:4301';

export function demoAuthConfig(origin: string): HeimdallConfig {
  return {
    issuer: HEIMDALL_ISSUER,
    clientId: DEMO_CLIENT_ID,
    redirectUri: `${origin}/callback`,
    // Exactly the URI that seed-dev registers, with the slash: Heimdall compares by exact match (D32).
    postLogoutRedirectUri: `${origin}/`,
    // `offline_access` gets a refresh token. `email` releases `email` and `email_verified`.
    scopes: ['openid', 'email', 'offline_access', 'orders.read'],
  };
}
