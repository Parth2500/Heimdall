import { Injectable, inject, signal } from '@angular/core';
import { HeimdallClient, LoginOptions } from 'heimdall-client';
import { HeimdallDiscovery } from './discovery';
import { RefreshTokenHistory } from './refresh-token-history';

/**
 * A flag in sessionStorage that says "the user was signed in before this reload". It holds no
 * token and no claim. With it, a reload goes back to /authorize at once (U10), and Heimdall
 * answers with a new code while its session cookie is valid.
 */
export const RESUME_FLAG = 'heimdall-demo.resume';

/**
 * A flag in sessionStorage that survives the trip to Heimdall's `end_session_endpoint` and back.
 * It holds no token. The home page then says that the Heimdall session ended.
 */
export const SIGNED_OUT_FLAG = 'heimdall-demo.signed-out';

export type SessionState = 'starting' | 'signed-out' | 'signed-in' | 'redirecting';

/** The OAuth `error` codes that the demo names. Any other value shows as `unknown_error` (U6). */
export const KNOWN_ERRORS: readonly string[] = [
  'access_denied',
  'invalid_request',
  'invalid_scope',
  'unauthorized_client',
  'unsupported_response_type',
  'server_error',
  'temporarily_unavailable',
  'login_required',
  'consent_required',
];

export function knownErrorOrUnknown(code: string | null): string | null {
  if (code === null) {
    return null;
  }
  return KNOWN_ERRORS.includes(code) ? code : 'unknown_error';
}

/** The sign-in state of the demo, on top of the library. */
@Injectable({ providedIn: 'root' })
export class DemoSession {
  private readonly client = inject(HeimdallClient);
  private readonly history = inject(RefreshTokenHistory);
  private readonly discovery = inject(HeimdallDiscovery);
  private readonly stateSignal = signal<SessionState>('starting');
  private readonly errorSignal = signal<string | null>(null);

  readonly state = this.stateSignal.asReadonly();
  /** An OAuth error code from the last sign-in attempt, from the fixed list only. */
  readonly error = this.errorSignal.asReadonly();
  /** Goes up by one each time the client gets new tokens. Pages read the tokens again then. */
  readonly tokenVersion = signal(0);
  /** True after the user signed out of Heimdall from this page. The home page says so. */
  readonly signedOutHere = signal(false);
  /** True when the last sign-in could not read Heimdall's discovery document. */
  readonly unreachable = signal(false);
  /** True in the window of a popup sign-in. It has nothing to show. */
  readonly inPopup = signal(false);

  /** Runs once when the application starts. It finishes a callback when the URL holds one. */
  async start(url: string): Promise<void> {
    this.client.onTokens((tokens) => {
      void this.history.record(tokens.refreshToken);
      this.tokenVersion.update((v) => v + 1);
    });

    // The authorization response puts `error` in the query when the user denies consent.
    this.errorSignal.set(knownErrorOrUnknown(new URL(url).searchParams.get('error')));

    let account;
    try {
      account = await this.client.handleRedirect(url);
    } catch {
      this.errorSignal.update((code) => code ?? 'unknown_error');
      this.stateSignal.set('signed-out');
      return;
    }

    if (account === 'popup') {
      // The opener finishes the sign-in. This window must do nothing more.
      this.inPopup.set(true);
      return;
    }

    if (sessionStorage.getItem(SIGNED_OUT_FLAG) !== null) {
      sessionStorage.removeItem(SIGNED_OUT_FLAG);
      this.signedOutHere.set(true);
    }

    if (account) {
      this.signedIn();
      return;
    }

    if (sessionStorage.getItem(RESUME_FLAG) !== null && this.errorSignal() === null) {
      // Remove the flag first. If Heimdall sends an error back, the next load does not loop.
      sessionStorage.removeItem(RESUME_FLAG);
      await this.signIn();
      return;
    }

    this.stateSignal.set('signed-out');
  }

  /**
   * Sends the browser to /authorize. The demo checks discovery first and says what went wrong.
   * In development the usual cause is a certificate that the browser has not accepted yet.
   */
  async signIn(options: LoginOptions = {}): Promise<void> {
    this.stateSignal.set('redirecting');
    this.errorSignal.set(null);
    this.signedOutHere.set(false);
    this.unreachable.set(false);
    try {
      await this.discovery.endpoints();
      await this.client.loginRedirect(options);
    } catch {
      this.unreachable.set(true);
      this.stateSignal.set('signed-out');
    }
  }

  /** Signs in through a popup window. This page stays. */
  async signInWithPopup(): Promise<void> {
    this.errorSignal.set(null);
    this.signedOutHere.set(false);
    try {
      await this.client.loginPopup();
      this.signedIn();
    } catch {
      // The user closed the window, the browser blocked it, or Heimdall refused.
      this.errorSignal.set('unknown_error');
    }
  }

  /** Signs in again and lets the user choose the account (`prompt=select_account`, #41). */
  switchAccount(): Promise<void> {
    return this.signIn({ prompt: 'select_account' });
  }

  /** Asks for new tokens now. The library sends the refresh token. */
  async refreshNow(): Promise<void> {
    await this.client.acquireTokenSilent({ forceRefresh: true });
  }

  /**
   * Revokes the refresh token and ends the session at Heimdall (#40). Heimdall sends the browser
   * back here.
   */
  async signOut(): Promise<void> {
    sessionStorage.removeItem(RESUME_FLAG);
    sessionStorage.setItem(SIGNED_OUT_FLAG, '1');
    this.history.clear();
    this.stateSignal.set('redirecting');
    await this.client.logout();
  }

  /** Drops every token in memory without a call to Heimdall. */
  endLocally(): void {
    sessionStorage.removeItem(RESUME_FLAG);
    void this.client.clearSession();
    this.history.clear();
    this.stateSignal.set('signed-out');
  }

  private signedIn(): void {
    sessionStorage.setItem(RESUME_FLAG, '1');
    this.stateSignal.set('signed-in');
  }
}
