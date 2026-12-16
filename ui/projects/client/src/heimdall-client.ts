import {
  DPoPState,
  ErrorResponse,
  IndexedDbDPoPStore,
  InMemoryWebStorage,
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
  private renewal?: Promise<User>;
  private readonly listeners: ((tokens: HeimdallTokens) => void)[] = [];

  constructor(
    private readonly config: HeimdallConfig,
    private readonly create: (config: HeimdallConfig) => Promise<UserManager> = createManager,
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
    return accountOf(this.announce(await manager.signinPopup(toArgs(options))));
  }

  /**
   * Finishes a sign-in when the page URL holds the answer of Heimdall. Call it once when the app
   * starts, before routing. In a popup window it reports to the opener and returns `'popup'`; the
   * app must then do nothing more.
   */
  async handleRedirect(
    url: string = window.location.href,
  ): Promise<HeimdallAccount | 'popup' | null> {
    const at = new URL(url);
    const answer =
      at.searchParams.has('state') && (at.searchParams.has('code') || at.searchParams.has('error'));
    if (!answer || at.origin + at.pathname !== new URL(this.config.redirectUri).href) {
      return null;
    }
    const manager = await this.ready();
    if (window.opener && window.name === POPUP_NAME) {
      await manager.signinPopupCallback(url);
      return 'popup';
    }
    return accountOf(this.announce(await manager.signinRedirectCallback(url)));
  }

  /**
   * An access token that is valid now. It renews with the refresh token when it must. It never
   * opens a page.
   * @throws {InteractionRequiredError} The user must sign in again.
   */
  async acquireTokenSilent(options: { forceRefresh?: boolean } = {}): Promise<string> {
    const manager = await this.ready();
    const user = await manager.getUser();
    if (!user) {
      throw new InteractionRequiredError();
    }
    const fresh = (user.expires_in ?? 0) > RENEW_WITHIN_SECONDS;
    if (fresh && !options.forceRefresh) {
      return user.access_token;
    }
    // Without a refresh token, the library would try an iframe.
    if (!user.refresh_token) {
      throw new InteractionRequiredError();
    }
    return (await this.renew(manager)).access_token;
  }

  /** Revokes the refresh token, then ends the session at Heimdall (RP-initiated logout). */
  async logout(): Promise<void> {
    const manager = await this.ready();
    try {
      // First, so the family ends even when the user does not confirm at Heimdall.
      await manager.revokeTokens(['refresh_token']);
    } catch {
      // The sign-out at Heimdall revokes the family too.
    }
    await manager.signoutRedirect();
  }

  /** Drops every token in memory without a call to Heimdall. */
  async clearSession(): Promise<void> {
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

  async getTokens(): Promise<HeimdallTokens | null> {
    const user = await (await this.ready()).getUser();
    return user ? tokensOf(user) : null;
  }

  /** A DPoP proof for one request with the access token (RFC 9449, section 7). */
  async dpopProof(method: string, url: string, accessToken: string): Promise<string> {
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

  private ready(): Promise<UserManager> {
    this.manager ??= this.create(this.config);
    return this.manager;
  }

  /** All callers share one refresh request, because a refresh token works once. */
  private renew(manager: UserManager): Promise<User> {
    this.renewal ??= this.refresh(manager).finally(() => (this.renewal = undefined));
    return this.renewal;
  }

  private async refresh(manager: UserManager): Promise<User> {
    try {
      return this.announce((await manager.signinSilent()) ?? undefined);
    } catch (error) {
      // Only invalid_grant ends the session. A network error or 429 leaves the token unused.
      if (error instanceof ErrorResponse && error.error === 'invalid_grant') {
        await manager.removeUser();
        throw new InteractionRequiredError();
      }
      throw error;
    }
  }

  private announce(user: User | undefined): User {
    if (!user) {
      throw new InteractionRequiredError();
    }
    const tokens = tokensOf(user);
    this.listeners.forEach((listener) => listener(tokens));
    return user;
  }
}

function toArgs(options: LoginOptions): { prompt?: string; login_hint?: string } {
  return { prompt: options.prompt, login_hint: options.loginHint };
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
