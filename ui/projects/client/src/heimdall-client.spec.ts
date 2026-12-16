import { ErrorResponse, User, UserManager } from 'oidc-client-ts';
import { isProtected } from './angular';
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

describe('isProtected', () => {
  const allowed = ['https://api.example.com/orders'];
  const at = (url: string) => isProtected(url, allowed, 'https://app.example.com');

  it('matches the URL and the paths below it only', () => {
    expect(at('https://api.example.com/orders')).toBe(true);
    expect(at('https://api.example.com/orders/1?x=2')).toBe(true);
    expect(at('https://api.example.com/orders-admin')).toBe(false);
    expect(at('https://api.example.com.evil.test/orders')).toBe(false);
    expect(at('https://evil.test/?u=https://api.example.com/orders')).toBe(false);
    expect(at('http://api.example.com/orders')).toBe(false);
  });
});
