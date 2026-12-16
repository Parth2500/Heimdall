import { HeimdallConfig } from 'heimdall-client';

/** The development tenant that `seed-dev` creates. Its issuer has the Kestrel port (IssuerOptions). */
export const HEIMDALL_ISSUER = 'https://acme.localhost:7200';

/** The public client that `seed-dev` registers for this application (frontend-design.md, S6). */
export const DEMO_CLIENT_ID = 'demo-spa';

/** The demo calls `/userinfo` itself, so this URL gets the access token. */
export const USERINFO_URL = `${HEIMDALL_ISSUER}/oauth/v1/userinfo`;

export function demoAuthConfig(origin: string): HeimdallConfig {
  return {
    issuer: HEIMDALL_ISSUER,
    clientId: DEMO_CLIENT_ID,
    redirectUri: `${origin}/callback`,
    // Exactly the URI that seed-dev registers, with the slash: Heimdall compares by exact match (D32).
    postLogoutRedirectUri: `${origin}/`,
    // `offline_access` gets a refresh token. `email` releases `email` and `email_verified`.
    scopes: ['openid', 'email', 'offline_access'],
  };
}
