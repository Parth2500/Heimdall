import { SignJWT, exportJWK, generateKeyPair, createLocalJWKSet } from 'jose';
import { ErrorResponse, User, UserManager } from 'oidc-client-ts';
import { protectionOf } from './angular';
import { HeimdallClient, InteractionRequiredError, settingsFor } from './heimdall-client';

const config = {
  issuer: 'https://acme.example.com',
  clientId: 'spa',
  redirectUri: 'https://app.example.com/callback',
};

function user(expiresIn: number, refreshToken = 'r1', accessToken = 'a1'): User {
  return {
    access_token: accessToken,
    refresh_token: refreshToken,
    expires_in: expiresIn,
    profile: { sub: 'u1' },
  } as unknown as User;
}

function clientWith(manager: Partial<UserManager>): HeimdallClient {
  return new HeimdallClient(config, async () => manager as UserManager);
}

describe('settingsFor', () => {
  it('keeps tokens in memory and sign-in state in sessionStorage, with no timer and no iframe', async () => {
    const settings = settingsFor(config, {} as never, true);
    await settings.userStore!.set('probe', 'token');
    await settings.stateStore!.set('probe', 'state');

    expect(JSON.stringify({ ...sessionStorage })).not.toContain('token');
    expect(JSON.stringify({ ...localStorage })).not.toContain('probe');
    expect(sessionStorage.getItem('oidc.probe')).toBe('state');
    expect(settings.automaticSilentRenew).toBe(false);
    expect(settings.silent_redirect_uri).toBeUndefined();
    expect(settings.dpop?.bind_authorization_code).toBe(true);
  });
});

describe('acquireTokenSilent', () => {
  it('returns a fresh token without a request', async () => {
    const signinSilent = vi.fn();
    const client = clientWith({ getUser: async () => user(300), signinSilent });

    expect(await client.acquireTokenSilent()).toBe('a1');
    expect(signinSilent).not.toHaveBeenCalled();
  });

  it('sends one refresh request for calls at the same time', async () => {
    const signinSilent = vi.fn(async () => user(300, 'r2', 'a2'));
    const client = clientWith({ getUser: async () => user(5), signinSilent });
    const seen: string[] = [];
    client.onTokens((tokens) => seen.push(tokens.refreshToken));

    const tokens = await Promise.all([client.acquireTokenSilent(), client.acquireTokenSilent()]);

    expect(tokens).toEqual(['a2', 'a2']);
    expect(signinSilent).toHaveBeenCalledTimes(1);
    expect(seen).toEqual(['r2']);
  });

  it('asks for interaction, and tries no iframe, without a refresh token', async () => {
    const signinSilent = vi.fn();
    const client = clientWith({ getUser: async () => user(5, ''), signinSilent });

    await expect(client.acquireTokenSilent()).rejects.toBeInstanceOf(InteractionRequiredError);
    expect(signinSilent).not.toHaveBeenCalled();
  });

  it('waits after a failed renewal before it sends another request', async () => {
    vi.useFakeTimers();
    let expiresIn = 5;
    const signinSilent = vi.fn(async () => Promise.reject(new Error('offline')));
    const client = clientWith({ getUser: async () => user(expiresIn), signinSilent });

    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    // The token has some seconds left, so the caller can still use it.
    expect(await client.acquireTokenSilent()).toBe('a1');
    expiresIn = 0;
    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    expect(signinSilent).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(30_000);
    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    expect(signinSilent).toHaveBeenCalledTimes(2);
    vi.useRealTimers();
  });

  it('ends the session on invalid_grant only', async () => {
    const removeUser = vi.fn();
    const failing = (error: Error) =>
      clientWith({
        getUser: async () => user(5),
        removeUser,
        signinSilent: async () => Promise.reject(error),
      });

    await expect(failing(new Error('offline')).acquireTokenSilent()).rejects.toThrow('offline');
    expect(removeUser).not.toHaveBeenCalled();

    const reused = new ErrorResponse({ error: 'invalid_grant' });
    await expect(failing(reused).acquireTokenSilent()).rejects.toBeInstanceOf(
      InteractionRequiredError,
    );
    expect(removeUser).toHaveBeenCalledTimes(1);
  });
});

describe('the ID token of a new sign-in', () => {
  async function signIn(claims: { iss?: string; aud?: string; exp?: string; typ?: string }) {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const keys = createLocalJWKSet({ keys: [{ ...(await exportJWK(publicKey)), kid: 'k1' }] });
    const idToken = await new SignJWT({ sub: 'u1' })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: claims.typ ?? 'JWT' })
      .setIssuer(claims.iss ?? config.issuer)
      .setAudience(claims.aud ?? config.clientId)
      .setExpirationTime(claims.exp ?? '5 minutes')
      .sign(privateKey);
    const removeUser = vi.fn();
    const manager = {
      removeUser,
      signinPopup: async () => ({ ...user(300), id_token: idToken }) as unknown as User,
    } as unknown as UserManager;
    const client = new HeimdallClient(
      config,
      async () => manager,
      async () => keys,
    );
    return { result: client.loginPopup(), removeUser };
  }

  it('is accepted when it is from this issuer, for this client, and current', async () => {
    expect((await (await signIn({})).result).sub).toBe('u1');
  });

  it.each([
    { iss: 'https://evil.example' },
    { aud: 'another-client' },
    { exp: '10 minutes ago' },
    { typ: 'at+jwt' },
  ])('drops the user for %o', async (claims) => {
    const { result, removeUser } = await signIn(claims);

    await expect(result).rejects.toThrow();
    expect(removeUser).toHaveBeenCalled();
  });
});

describe('tokens for more than one resource', () => {
  const jwt = (aud: string) => `h.${btoa(JSON.stringify({ aud })).replace(/=+$/, '')}.s`;

  it('refreshes one after the other, and each caller gets its own token', async () => {
    let running = 0;
    let most = 0;
    const signinSilent = vi.fn(async (args?: { resource?: string }) => {
      most = Math.max(most, ++running);
      await new Promise((resolve) => setTimeout(resolve, 5));
      running--;
      return { ...user(300), access_token: jwt(args!.resource!) } as unknown as User;
    });
    const client = clientWith({ getUser: async () => user(300), signinSilent });

    const tokens = await Promise.all(
      ['a', 'b', 'a'].map((resource) => client.acquireTokenSilent({ resource })),
    );

    expect(tokens).toEqual([jwt('a'), jwt('b'), jwt('a')]);
    expect(signinSilent).toHaveBeenCalledTimes(2);
    expect(most).toBe(1);
    // Both stay in memory, so no new request goes out.
    expect(await client.acquireTokenSilent({ resource: 'a' })).toBe(jwt('a'));
    expect(signinSilent).toHaveBeenCalledTimes(2);
  });
});

describe('logout', () => {
  it('revokes the refresh token first, and signs out when that fails', async () => {
    const calls: string[] = [];
    const client = clientWith({
      revokeTokens: async () => {
        calls.push('revoke');
        throw new Error('offline');
      },
      signoutRedirect: async () => {
        calls.push('signout');
      },
    });

    await client.logout();

    expect(calls).toEqual(['revoke', 'signout']);
  });
});

describe('protectionOf', () => {
  const allowed = ['https://api.example.com/orders'];
  const at = (url: string) => protectionOf(url, allowed, 'https://app.example.com') !== undefined;

  it('matches the URL and the paths below it only', () => {
    expect(at('https://api.example.com/orders')).toBe(true);
    expect(at('https://api.example.com/orders/1?x=2')).toBe(true);
    expect(at('https://api.example.com/orders-admin')).toBe(false);
    expect(at('https://api.example.com.evil.test/orders')).toBe(false);
    expect(at('https://evil.test/?u=https://api.example.com/orders')).toBe(false);
    expect(at('http://api.example.com/orders')).toBe(false);
  });
});
