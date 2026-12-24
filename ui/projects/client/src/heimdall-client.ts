import {
  calculateJwkThumbprint,
  createRemoteJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  jwtVerify,
} from 'jose';
import {
  DPoPState,
  ErrorResponse,
  IndexedDbDPoPStore,
  InMemoryWebStorage,
  OidcClient,
  User,
  UserManager,
  UserManagerSettings,
  WebStorageStateStore,
} from 'oidc-client-ts';

export interface HeimdallConfig {
  /** The issuer of the tenant, exactly as discovery gives it. */
  readonly issuer: string;
  readonly clientId: string;
  /** The registered redirect URI. A popup returns to the same one. */
  readonly redirectUri: string;
  readonly postLogoutRedirectUri?: string;
  /** Default: `openid offline_access`. Without `offline_access` there is no silent renewal. */
  readonly scopes?: readonly string[];
}

export interface LoginOptions {
  readonly prompt?: 'login' | 'select_account' | 'consent';
  readonly loginHint?: string;
}

export interface HeimdallAccount {
  readonly sub: string;
  readonly claims: Readonly<Record<string, unknown>>;
}

/** The tokens of the signed-in user. They are in memory only. */
export interface HeimdallTokens {
  readonly accessToken: string;
  readonly idToken: string;
  readonly refreshToken: string;
  /** Seconds until the access token expires. */
  readonly expiresIn: number;
}

/** The app must send the user to Heimdall again: call `loginRedirect` or `loginPopup`. */
export class InteractionRequiredError extends Error {
  override readonly name = 'InteractionRequiredError';

  constructor() {
    super('The user must sign in again.');
  }
}

/** After a failed renewal, the client sends no other request for this time. */
const RETRY_AFTER_MS = 30_000;

/** The keys that sign the ID tokens of a tenant. */
export type IdTokenKeys = Parameters<typeof jwtVerify>[1];

/** A popup window has this name, so its page knows that it must report to its opener. */
export const POPUP_NAME = 'heimdall-popup';

/** An access token this close to its end is renewed first. */
const RENEW_WITHIN_SECONDS = 30;

/** The library does not export the type of its key store. */
type DPoPStore = NonNullable<UserManagerSettings['dpop']>['store'];

/** For a browser with no IndexedDB (a blocked site store). The key lives as long as the page. */
class MemoryDpopStore implements DPoPStore {
  private readonly keys = new Map<string, DPoPState>();

  async set(key: string, value: DPoPState): Promise<void> {
    this.keys.set(key, value);
  }

  async get(key: string): Promise<DPoPState> {
    return this.keys.get(key)!;
  }

  async getAllKeys(): Promise<string[]> {
    return [...this.keys.keys()];
  }

  async remove(key: string): Promise<DPoPState> {
    const value = this.keys.get(key)!;
    this.keys.delete(key);
    return value;
  }
}

/**
 * The settings of the protocol library. A caller cannot change them: the library's own defaults
 * put tokens in `sessionStorage` and sign-in state in `localStorage`.
 *
 * @param keyPersists False when the DPoP key dies with the page. The code is then not bound to it,
 * because the page that comes back from Heimdall has another key.
 */
export function settingsFor(
  config: HeimdallConfig,
  store: DPoPStore,
  keyPersists: boolean,
): UserManagerSettings {
  return {
    authority: config.issuer,
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    popup_redirect_uri: config.redirectUri,
    popupWindowTarget: POPUP_NAME,
    post_logout_redirect_uri: config.postLogoutRedirectUri,
    response_type: 'code',
    scope: (config.scopes ?? ['openid', 'offline_access']).join(' '),
    // Tokens in memory. Only the values of one sign-in request go to sessionStorage.
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
    dpop: { store, bind_authorization_code: keyPersists },
    // The library's timer could send a refresh token while another call sends it. Heimdall
    // revokes the family at the second use, so this client renews in one place only.
    automaticSilentRenew: false,
    // No iframe: Heimdall pages send frame-ancestors 'none'. So there is no silent_redirect_uri.
    monitorSession: false,
    loadUserInfo: false,
  };
}

async function createManager(config: HeimdallConfig): Promise<UserManager> {
  let store: DPoPStore = new IndexedDbDPoPStore();
  let persists = true;
  try {
    await store.get(config.clientId);
  } catch {
    store = new MemoryDpopStore();
    persists = false;
  }
  return new UserManager(settingsFor(config, store, persists));
}

/** Sign-in, silent renewal, and sign-out against one Heimdall tenant, for one user at a time. */
export class HeimdallClient {
  private manager?: Promise<UserManager>;
  /** The renewals that are not done, by resource. */
  private readonly renewals = new Map<string, Promise<string>>();
  private queue: Promise<unknown> = Promise.resolve();
  /** Goes up when a session ends or starts. A renewal of an older session must change nothing. */
  private session = 0;
  private signOut?: Promise<void>;
  /** The access tokens by audience. A Heimdall token names one audience (D22). */
  private readonly accessTokens = new Map<string, { token: string; expiresAt: number }>();
  /** The audience of the token from the sign-in: the one that a call with no resource asks for. */
  private defaultAudience?: string;
  private failure?: { readonly error: unknown; readonly until: number };
  private readonly listeners: ((tokens: HeimdallTokens) => void)[] = [];

  constructor(
    private readonly config: HeimdallConfig,
    private readonly create: (config: HeimdallConfig) => Promise<UserManager> = createManager,
    private readonly keys: (manager: UserManager) => Promise<IdTokenKeys> = remoteKeys,
  ) {}

  /** Calls `listener` each time the client gets new tokens. */
  onTokens(listener: (tokens: HeimdallTokens) => void): void {
    this.listeners.push(listener);
  }

  /** Sends the browser to Heimdall. */
  async loginRedirect(options: LoginOptions = {}): Promise<void> {
    await (await this.ready()).signinRedirect(toArgs(options));
  }

  /** Signs in through a popup window. The app stays on its page. */
  async loginPopup(options: LoginOptions = {}): Promise<HeimdallAccount> {
    const manager = await this.ready();
    return this.signedIn(manager, await manager.signinPopup(toArgs(options)));
  }

  /**
   * Finishes a sign-in when the page URL holds the answer of Heimdall. Call it once when the app
   * starts, before routing. In a popup window it reports to the opener and returns `'popup'`; the
   * app must then do nothing more.
   */
  async handleRedirect(
    url: string = window.location.href,
  ): Promise<HeimdallAccount | 'popup' | null> {
    // Sets up the key store now, so that a later click waits less before its popup opens.
    const manager = await this.ready();
    const at = new URL(url);
    const answer =
      at.searchParams.has('state') && (at.searchParams.has('code') || at.searchParams.has('error'));
    if (!answer || at.origin + at.pathname !== new URL(this.config.redirectUri).href) {
      return null;
    }
    if (window.opener && window.name === POPUP_NAME) {
      await manager.signinPopupCallback(url);
      return 'popup';
    }
    return this.signedIn(manager, await manager.signinRedirectCallback(url));
  }

  /**
   * An access token that is valid now. It renews with the refresh token when it must. It never
   * opens a page. `resource` names the API of the token (RFC 8707); without it, the token is for
   * the default audience of the client.
   * @throws {InteractionRequiredError} The user must sign in again.
   */
  async acquireTokenSilent(
    options: { forceRefresh?: boolean; resource?: string } = {},
  ): Promise<string> {
    const manager = await this.ready();
    const user = await manager.getUser();
    if (!user) {
      throw new InteractionRequiredError();
    }
    const cached = this.cached(user, options.resource);
    const left = cached ? cached.expiresAt - Date.now() / 1000 : 0;
    if (cached && left > RENEW_WITHIN_SECONDS && !options.forceRefresh) {
      return cached.token;
    }
    // Heimdall is down or limits the rate. A caller with a timer must not add to that.
    if (!options.forceRefresh && this.failure && Date.now() < this.failure.until) {
      if (cached && left > 0) {
        return cached.token;
      }
      throw this.failure.error;
    }
    return this.renew(manager, options.resource);
  }

  /**
   * Drops every token in memory, revokes the refresh token, then ends the session at Heimdall
   * (RP-initiated logout).
   */
  logout(): Promise<void> {
    // A second call has no ID token left to send, so it shares the first one.
    this.signOut ??= this.endEverywhere().finally(() => (this.signOut = undefined));
    return this.signOut;
  }

  /**
   * Drops every token in memory without a call to Heimdall. A renewal in progress cannot bring the
   * session back: its answer is dropped, and its caller gets an `InteractionRequiredError`.
   */
  async clearSession(): Promise<void> {
    this.dropRenewals();
    this.accessTokens.clear();
    await (await this.ready()).removeUser();
  }

  /** The signed-in account. The list has at most one entry: Heimdall holds the other accounts. */
  async getAccounts(): Promise<HeimdallAccount[]> {
    const user = await (await this.ready()).getUser();
    return user ? [accountOf(user)] : [];
  }

  /** Lets the user choose the account at Heimdall (`prompt=select_account`). */
  selectAccount(): Promise<void> {
    return this.loginRedirect({ prompt: 'select_account' });
  }

  /** The tokens of the session. The access token is the one for the default audience. */
  async getTokens(): Promise<HeimdallTokens | null> {
    const user = await (await this.ready()).getUser();
    if (!user) {
      return null;
    }
    const cached = this.cached(user, undefined);
    return { ...tokensOf(user), accessToken: cached?.token ?? user.access_token };
  }

  /**
   * A DPoP proof for one request (RFC 9449). Give the access token for a request to an API. Give
   * none for a request to the token endpoint.
   */
  async dpopProof(method: string, url: string, accessToken?: string): Promise<string> {
    const manager = await this.ready();
    const at = new URL(url);
    const proof = await manager.dpopProof(
      at.origin + at.pathname,
      { access_token: accessToken } as User,
      method,
    );
    if (!proof) {
      throw new InteractionRequiredError();
    }
    return proof;
  }

  /** The RFC 7638 thumbprint of the DPoP public key. */
  async dpopThumbprint(): Promise<string> {
    const proof = await this.dpopProof('GET', this.config.issuer);
    return calculateJwkThumbprint(decodeProtectedHeader(proof).jwk!);
  }

  /**
   * The library reads the claims of an ID token and checks `sub` and `nonce` only. So the
   * signature, `iss`, `aud`, `exp`, and `typ` are checked here (OpenID Connect Core, 3.1.3.7).
   */
  private async signedIn(manager: UserManager, user: User | undefined): Promise<HeimdallAccount> {
    // The library has stored the new user. A renewal for the old one must not replace it.
    const session = this.dropRenewals();
    try {
      await jwtVerify(user?.id_token ?? '', await this.keys(manager), {
        issuer: this.config.issuer,
        audience: this.config.clientId,
        algorithms: ['RS256'],
        typ: 'JWT',
        requiredClaims: ['exp', 'sub'],
        clockTolerance: '5 minutes',
      });
    } catch (error) {
      await manager.removeUser();
      throw error;
    }
    if (session !== this.session) {
      // The app ended the session while the keys were on their way.
      throw new InteractionRequiredError();
    }
    // A new sign-in can be another user. No token of the old one may stay.
    this.accessTokens.clear();
    this.defaultAudience = audienceOf(user!.access_token);
    return accountOf(this.announce(user));
  }

  private async endEverywhere(): Promise<void> {
    const manager = await this.ready();
    const user = await manager.getUser();
    // First, so no renewal can store or announce tokens while the requests below run.
    await this.clearSession();
    try {
      // Before the redirect, so the family ends even when the user does not confirm at Heimdall.
      // Any token of the family revokes it, also one that a renewal has just used.
      if (user?.refresh_token) {
        await protocolOf(manager).revokeToken(user.refresh_token, 'refresh_token');
      }
    } catch {
      // The sign-out at Heimdall revokes the family too.
    }
    await manager.signoutRedirect({ id_token_hint: user?.id_token });
  }

  /** Cuts off the renewals of the session until now. Returns the number of the next session. */
  private dropRenewals(): number {
    this.renewals.clear();
    this.queue = Promise.resolve();
    return ++this.session;
  }

  private ready(): Promise<UserManager> {
    this.manager ??= this.create(this.config);
    return this.manager;
  }

  private cached(
    user: User,
    resource: string | undefined,
  ): { token: string; expiresAt: number } | undefined {
    const audience = resource ?? this.defaultAudience;
    if (audience === undefined) {
      return { token: user.access_token, expiresAt: Date.now() / 1000 + (user.expires_in ?? 0) };
    }
    return this.accessTokens.get(audience);
  }

  /**
   * A refresh token works once. So callers for one resource share a request, and requests for
   * different resources run one after the other.
   */
  private renew(manager: UserManager, resource: string | undefined): Promise<string> {
    const key = resource ?? this.defaultAudience ?? '';
    let renewal = this.renewals.get(key);
    if (!renewal) {
      const session = this.session;
      renewal = this.queue
        .then(() => this.refresh(manager, resource, session))
        .finally(() => {
          // After a new sign-in, the entry can be a renewal of the new session.
          if (session === this.session) {
            this.renewals.delete(key);
          }
        });
      this.queue = renewal.catch(() => undefined);
      this.renewals.set(key, renewal);
    }
    return renewal;
  }

  private async refresh(
    manager: UserManager,
    resource: string | undefined,
    session: number,
  ): Promise<string> {
    const before = await manager.getUser();
    if (!before?.refresh_token || session !== this.session) {
      throw new InteractionRequiredError();
    }
    try {
      // Not signinSilent: it stores the answer before this client can check the session.
      const { refresh_token, id_token, session_state, scope, profile } = before;
      const state = { refresh_token, id_token, session_state, scope, profile };
      const answer = await protocolOf(manager).useRefreshToken({
        state,
        resource,
        timeoutInSeconds: manager.settings.silentRequestTimeoutInSeconds,
      });
      if (session !== this.session) {
        throw new InteractionRequiredError();
      }
      // The store is in memory, so this call writes at once. A session that ends while the call
      // returns removes the user again.
      const user = new User({ ...state, ...answer });
      await manager.storeUser(user);
      if (session !== this.session) {
        throw new InteractionRequiredError();
      }
      this.announce(user);
      this.failure = undefined;
      return user.access_token;
    } catch (error) {
      if (session !== this.session) {
        // The error is about a session that ended. It says nothing about the current one.
        throw new InteractionRequiredError();
      }
      const code = error instanceof ErrorResponse ? error.error : null;
      // Only invalid_grant ends the session. A network error or 429 leaves the token unused.
      if (code === 'invalid_grant') {
        this.accessTokens.clear();
        await manager.removeUser();
        throw new InteractionRequiredError();
      }
      // invalid_target is about one resource, so it does not hold back the others.
      if (code !== 'invalid_target') {
        this.failure = { error, until: Date.now() + RETRY_AFTER_MS };
      }
      throw error;
    }
  }

  private announce(user: User | undefined): User {
    if (!user) {
      throw new InteractionRequiredError();
    }
    const audience = audienceOf(user.access_token);
    if (audience !== undefined) {
      this.accessTokens.set(audience, {
        token: user.access_token,
        expiresAt: Date.now() / 1000 + (user.expires_in ?? 0),
      });
    }
    const tokens = tokensOf(user);
    this.listeners.forEach((listener) => listener(tokens));
    return user;
  }
}

/** The `aud` claim of an access token, or undefined when the value is not such a JWT. */
function audienceOf(accessToken: string): string | undefined {
  try {
    const { aud } = decodeJwt(accessToken);
    return typeof aud === 'string' ? aud : undefined;
  } catch {
    return undefined;
  }
}

/** The protocol calls alone. Unlike the methods of `UserManager`, they store nothing. */
function protocolOf(manager: UserManager): OidcClient {
  return new OidcClient(manager.settings, manager.metadataService);
}

async function remoteKeys(manager: UserManager): Promise<IdTokenKeys> {
  return createRemoteJWKSet(new URL((await manager.metadataService.getKeysEndpoint())!));
}

/** The library sends and checks a nonce only when it gets one. */
function toArgs(options: LoginOptions): { prompt?: string; login_hint?: string; nonce: string } {
  return { prompt: options.prompt, login_hint: options.loginHint, nonce: crypto.randomUUID() };
}

function accountOf(user: User): HeimdallAccount {
  return { sub: user.profile.sub, claims: user.profile };
}

function tokensOf(user: User): HeimdallTokens {
  return {
    accessToken: user.access_token,
    idToken: user.id_token ?? '',
    refreshToken: user.refresh_token ?? '',
    expiresIn: user.expires_in ?? 0,
  };
}
