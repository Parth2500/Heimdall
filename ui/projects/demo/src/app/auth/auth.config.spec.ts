import { demoAuthConfig, environmentFor } from './auth.config';

const PUBLIC = 'https://heimdall-demo.drunkdragonslayer.workers.dev';

describe('demoAuthConfig', () => {
  it('uses the public Heimdall only on the public address', () => {
    expect(environmentFor(PUBLIC).issuer).toBe('https://heimdall.drunkdragonslayer.workers.dev');
    for (const origin of [
      'https://demo.localhost:4300',
      'https://1234abcd-heimdall-demo.drunkdragonslayer.workers.dev',
      `${PUBLIC}.evil.example`,
    ]) {
      expect(environmentFor(origin).issuer).toBe('https://acme.localhost:7200');
    }
  });

  it('asks for the orders scope only where the sample API runs', () => {
    expect(demoAuthConfig('https://demo.localhost:4300').scopes).toContain('orders.read');
    expect(demoAuthConfig(PUBLIC).scopes).toEqual(['openid', 'email', 'offline_access']);
    expect(demoAuthConfig(PUBLIC).redirectUri).toBe(`${PUBLIC}/callback`);
  });
});
