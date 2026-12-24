import { SignJWT, exportJWK, generateKeyPair, createLocalJWKSet } from 'jose';
import { ErrorResponse, OidcClient, SigninResponse, User, UserManager } from 'oidc-client-ts';
import { protectionOf } from './angular';
import { HeimdallClient, InteractionRequiredError, settingsFor } from './heimdall-client';

const config = {
  issuer: 'https://acme.example.com',
  clientId: 'spa',
  redirectUri: 'https://app.example.com/callback',
};

function user(expiresIn: number, refreshToken = 'r1', accessToken = 'a1'): User {
  return new User({
    access_token: accessToken,
    refresh_token: refreshToken,
    id_token: 'id1',
    token_type: 'DPoP',
    expires_at: Math.floor(Date.now() / 1000) + expiresIn,
    profile: { sub: 'u1', iss: config.issuer, aud: config.clientId, exp: 0, iat: 0 },
  });
}

/** The answer of the token endpoint. */
function answer(refreshToken: string, accessToken: string): SigninResponse {
  const { access_token, refresh_token, expires_at } = user(300, refreshToken, accessToken);
  return { access_token, refresh_token, expires_at } as SigninResponse;
}

/** The real user manager and its real store. Only the requests to Heimdall are replaced. */
async function signedInWith(current: User): Promise<{
  client: HeimdallClient;
  manager: UserManager;
}> {
  const { dpop: _, ...settings } = settingsFor(config, {} as never, false);
  const manager = new UserManager(settings);
  await manager.storeUser(current);
  return { client: new HeimdallClient(config, async () => manager), manager };
}

function refreshWith(send: OidcClient['useRefreshToken']) {
  return vi.spyOn(OidcClient.prototype, 'useRefreshToken').mockImplementation(send);
}

/** A promise that the test settles. */
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((onValue, onError) => {
    resolve = onValue;
    reject = onError;
  });
  return { promise, resolve, reject };
}

/** A refresh request that waits until the test answers it. */
function heldRefresh() {
  const held = deferred<SigninResponse>();
  const send = refreshWith(() => held.promise);
  return { ...held, sent: () => vi.waitFor(() => expect(send).toHaveBeenCalled()) };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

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
    const send = refreshWith(async () => answer('r2', 'a2'));
    const { client } = await signedInWith(user(300));

    expect(await client.acquireTokenSilent()).toBe('a1');
    expect(send).not.toHaveBeenCalled();
  });

  it('sends one refresh request for calls at the same time, and keeps its answer', async () => {
    const send = refreshWith(async () => answer('r2', 'a2'));
    const { client, manager } = await signedInWith(user(5));
    const seen: string[] = [];
    client.onTokens((tokens) => seen.push(tokens.refreshToken));

    const tokens = await Promise.all([client.acquireTokenSilent(), client.acquireTokenSilent()]);

    expect(tokens).toEqual(['a2', 'a2']);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0].state.refresh_token).toBe('r1');
    expect(seen).toEqual(['r2']);
    const stored = await manager.getUser();
    expect(stored?.refresh_token).toBe('r2');
    // A refresh answer need not have an ID token. The account and the sign-out hint stay.
    expect(stored?.id_token).toBe('id1');
    expect(stored?.profile.sub).toBe('u1');
  });

  it('sends the refresh token and the resource, and reads the answer of the endpoint', async () => {
    const { client, manager } = await signedInWith(user(5));
    vi.spyOn(manager.metadataService, 'getTokenEndpoint').mockResolvedValue(
      'https://acme.example.com/oauth/v1/token',
    );
    const send = vi.spyOn(globalThis, 'fetch').mockImplementation(
      async () =>
        new Response(
          JSON.stringify({
            access_token: 'a2',
            refresh_token: 'r2',
            token_type: 'DPoP',
            expires_in: 300,
          }),
          { headers: { 'Content-Type': 'application/json' } },
        ),
    );

    expect(await client.acquireTokenSilent({ resource: 'https://api.example.com' })).toBe('a2');

    const body = new URLSearchParams(send.mock.calls[0][1]!.body as string);
    expect(Object.fromEntries(body)).toMatchObject({
      grant_type: 'refresh_token',
      refresh_token: 'r1',
      resource: 'https://api.example.com',
      client_id: 'spa',
    });
    expect(await client.getTokens()).toMatchObject({ refreshToken: 'r2', idToken: 'id1' });
    expect((await client.getAccounts())[0].sub).toBe('u1');
  });

  it('asks for interaction, and sends nothing, without a refresh token', async () => {
    const send = refreshWith(async () => answer('r2', 'a2'));
    const { client } = await signedInWith(user(5, ''));

    await expect(client.acquireTokenSilent()).rejects.toBeInstanceOf(InteractionRequiredError);
    expect(send).not.toHaveBeenCalled();
  });

  it('waits after a failed renewal before it sends another request', async () => {
    vi.useFakeTimers();
    const send = refreshWith(async () => Promise.reject(new Error('offline')));
    const { client, manager } = await signedInWith(user(5));

    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    // The token has some seconds left, so the caller can still use it.
    expect(await client.acquireTokenSilent()).toBe('a1');
    await manager.storeUser(user(0));
    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    expect(send).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(30_000);
    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    expect(send).toHaveBeenCalledTimes(2);
  });

  it('ends the session on invalid_grant only', async () => {
    const { client } = await signedInWith(user(5));

    refreshWith(async () => Promise.reject(new Error('offline')));
    await expect(client.acquireTokenSilent()).rejects.toThrow('offline');
    expect(await client.getAccounts()).toHaveLength(1);

    refreshWith(async () => Promise.reject(new ErrorResponse({ error: 'invalid_grant' })));
    await expect(client.acquireTokenSilent({ forceRefresh: true })).rejects.toBeInstanceOf(
      InteractionRequiredError,
    );
    expect(await client.getAccounts()).toEqual([]);
  });
});

describe('a renewal in progress', () => {
  it('cannot bring back a cleared session', async () => {
    const refresh = heldRefresh();
    const { client, manager } = await signedInWith(user(5));
    const announced = vi.fn();
    client.onTokens(announced);

    const renewal = client.acquireTokenSilent();
    const outcome = expect(renewal).rejects.toBeInstanceOf(InteractionRequiredError);
    await refresh.sent();
    await client.clearSession();
    refresh.resolve(answer('r2', 'a2'));
    await outcome;

    expect(await manager.getUser()).toBeNull();
    expect(await client.getTokens()).toBeNull();
    expect(announced).not.toHaveBeenCalled();
    await expect(client.acquireTokenSilent()).rejects.toBeInstanceOf(InteractionRequiredError);
  });

  it('does not send the renewals that wait behind it after the session was cleared', async () => {
    const refresh = heldRefresh();
    const { client } = await signedInWith(user(5));

    const outcomes = Promise.allSettled([
      client.acquireTokenSilent({ resource: 'a' }),
      client.acquireTokenSilent({ resource: 'b' }),
    ]);
    await refresh.sent();
    await client.clearSession();
    refresh.resolve(answer('r2', 'a2'));

    expect((await outcomes).map((outcome) => outcome.status)).toEqual(['rejected', 'rejected']);
    expect(OidcClient.prototype.useRefreshToken).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['an answer', (held: ReturnType<typeof heldRefresh>) => held.resolve(answer('r2', 'a2'))],
    [
      'invalid_grant',
      (held: ReturnType<typeof heldRefresh>) =>
        held.reject(new ErrorResponse({ error: 'invalid_grant' })),
    ],
  ])('cannot change the next session with %s', async (_, finish) => {
    const old = heldRefresh();
    const { client, manager } = await signedInWith(user(5));
    const outcome = expect(client.acquireTokenSilent()).rejects.toBeInstanceOf(
      InteractionRequiredError,
    );
    await old.sent();
    await client.clearSession();
    await manager.storeUser(user(5, 'n1', 'new1'));

    // The new session does not wait for the old request, and does not share it.
    refreshWith(async () => answer('n2', 'new2'));
    expect(await client.acquireTokenSilent()).toBe('new2');
    finish(old);
    await outcome;

    expect((await manager.getUser())?.refresh_token).toBe('n2');
  });

  it('cannot replace the user of a new sign-in', async () => {
    const refresh = heldRefresh();
    const { keys, idToken } = await signedIdToken({});
    const { manager } = await signedInWith(user(5));
    const client = new HeimdallClient(
      config,
      async () => manager,
      async () => keys,
    );
    vi.spyOn(manager, 'signinPopup').mockImplementation(async () => {
      const next = user(300, 'n1', 'new1');
      next.id_token = idToken;
      await manager.storeUser(next);
      return next;
    });

    const outcome = expect(client.acquireTokenSilent()).rejects.toBeInstanceOf(
      InteractionRequiredError,
    );
    await refresh.sent();
    await client.loginPopup();
    refresh.resolve(answer('r2', 'a2'));
    await outcome;

    expect((await client.getTokens())?.refreshToken).toBe('n1');
  });

  it('cannot bring back the session during a sign-out', async () => {
    const refresh = heldRefresh();
    const { client, manager } = await signedInWith(user(5));
    const revoked = deferred<void>();
    const revoke = vi
      .spyOn(OidcClient.prototype, 'revokeToken')
      .mockImplementation(() => revoked.promise);
    const signoutRedirect = vi.spyOn(manager, 'signoutRedirect').mockResolvedValue();

    const outcome = expect(client.acquireTokenSilent()).rejects.toBeInstanceOf(
      InteractionRequiredError,
    );
    await refresh.sent();
    const signOut = client.logout();
    await vi.waitFor(() => expect(revoke).toHaveBeenCalledWith('r1', 'refresh_token'));
    refresh.resolve(answer('r2', 'a2'));
    await outcome;
    expect(await client.getTokens()).toBeNull();

    revoked.resolve();
    await signOut;
    expect(signoutRedirect).toHaveBeenCalledWith({ id_token_hint: 'id1' });
    expect(await manager.getUser()).toBeNull();
  });
});

async function signedIdToken(claims: { iss?: string; aud?: string; exp?: string; typ?: string }) {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const keys = createLocalJWKSet({ keys: [{ ...(await exportJWK(publicKey)), kid: 'k1' }] });
  const idToken = await new SignJWT({ sub: 'u1' })
    .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: claims.typ ?? 'JWT' })
    .setIssuer(claims.iss ?? config.issuer)
    .setAudience(claims.aud ?? config.clientId)
    .setExpirationTime(claims.exp ?? '5 minutes')
    .sign(privateKey);
  return { keys, idToken };
}

describe('the ID token of a new sign-in', () => {
  async function signIn(claims: { iss?: string; aud?: string; exp?: string; typ?: string }) {
    const { keys, idToken } = await signedIdToken(claims);
    const removeUser = vi.fn();
    const manager = {
      removeUser,
      signinPopup: async () => Object.assign(user(300), { id_token: idToken }),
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

  it('does not sign in when the session was cleared during the check', async () => {
    const { keys, idToken } = await signedIdToken({});
    const fetched = deferred<void>();
    const asked = vi.fn();
    const { manager } = await signedInWith(user(300));
    vi.spyOn(manager, 'signinPopup').mockResolvedValue(
      Object.assign(user(300), { id_token: idToken }),
    );
    const client = new HeimdallClient(
      config,
      async () => manager,
      async () => {
        asked();
        await fetched.promise;
        return keys;
      },
    );
    const announced = vi.fn();
    client.onTokens(announced);

    const outcome = expect(client.loginPopup()).rejects.toBeInstanceOf(InteractionRequiredError);
    await vi.waitFor(() => expect(asked).toHaveBeenCalled());
    await client.clearSession();
    fetched.resolve();
    await outcome;

    expect(announced).not.toHaveBeenCalled();
    expect(await client.getAccounts()).toEqual([]);
  });
});

describe('tokens for more than one resource', () => {
  const jwt = (aud: string) => `h.${btoa(JSON.stringify({ aud })).replace(/=+$/, '')}.s`;

  it('refreshes one after the other, and each caller gets its own token', async () => {
    let running = 0;
    let most = 0;
    const send = refreshWith(async ({ resource }) => {
      most = Math.max(most, ++running);
      await new Promise((resolve) => setTimeout(resolve, 5));
      running--;
      return answer('r2', jwt(resource as string));
    });
    const { client } = await signedInWith(user(300));

    const tokens = await Promise.all(
      ['a', 'b', 'a'].map((resource) => client.acquireTokenSilent({ resource })),
    );

    expect(tokens).toEqual([jwt('a'), jwt('b'), jwt('a')]);
    expect(send).toHaveBeenCalledTimes(2);
    expect(most).toBe(1);
    // Both stay in memory, so no new request goes out.
    expect(await client.acquireTokenSilent({ resource: 'a' })).toBe(jwt('a'));
    expect(send).toHaveBeenCalledTimes(2);
  });
});

describe('logout', () => {
  it('revokes the refresh token first, and signs out when that fails', async () => {
    const calls: string[] = [];
    const { client, manager } = await signedInWith(user(300));
    vi.spyOn(OidcClient.prototype, 'revokeToken').mockImplementation(async (token) => {
      calls.push(`revoke ${token}`);
      throw new Error('offline');
    });
    vi.spyOn(manager, 'signoutRedirect').mockImplementation(async (args) => {
      calls.push(`signout ${args?.id_token_hint}`);
    });

    // The second call must not sign out without the hint.
    await Promise.all([client.logout(), client.logout()]);

    expect(calls).toEqual(['revoke r1', 'signout id1']);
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
