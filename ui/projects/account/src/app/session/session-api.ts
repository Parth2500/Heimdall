import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, firstValueFrom } from 'rxjs';

/** The session API of Heimdall (`/session/v1`). Same origin and relative URLs only (U7). */
export const SESSION_API = '/session/v1';

/** What the consent page shows. Every value comes from the stored request on the server (U5). */
export interface ConsentPrompt {
  readonly client_id: string;
  readonly client_name: string;
  readonly scopes: readonly string[];
  readonly redirect_host: string;
  /** The requested scopes that an earlier approval covers (D69). Empty for a first request. */
  readonly already_allowed: readonly string[];
}

/** One app that a signed-in account allowed (D74). */
export interface AllowedApp {
  readonly client_id: string;
  readonly client_name: string;
  readonly scopes: readonly string[];
  /** Unix seconds. */
  readonly granted_at: number;
}

/** The allowed apps of one signed-in account of this browser. */
export interface AccountApps {
  readonly sid: string;
  readonly email: string;
  readonly apps: readonly AllowedApp[];
}

export interface Passkey {
  readonly id: string;
  readonly name: string;
  /** Unix seconds. */
  readonly created_at: number;
  /** Unix seconds, or null before the first sign-in. */
  readonly last_used_at: number | null;
}

/** The passkeys of one signed-in account of this browser. */
export interface AccountPasskeys {
  readonly sid: string;
  readonly email: string;
  readonly passkeys: readonly Passkey[];
}

/** One live session of an account, on any device (D98). */
export interface UserSession {
  readonly sid: string;
  /** True for this browser. */
  readonly current: boolean;
  /** Such as "Firefox on Windows". Null when Heimdall does not know the browser. */
  readonly device: string | null;
  readonly method: 'password' | 'passkey';
  /** Unix seconds. */
  readonly auth_time: number;
  /** Unix seconds. */
  readonly last_seen_at: number;
}

/** The sessions of one signed-in account of this browser. */
export interface AccountSessions {
  readonly sid: string;
  readonly email: string;
  readonly sessions: readonly UserSession[];
  /** The sign-ins that are over here while an app still holds a refresh token from them (D99). */
  readonly apps_from_earlier_sign_ins: number;
}

/** The options for the browser, and the ID of the challenge that they hold. */
export interface PasskeyChallenge {
  readonly challenge_id: string;
  readonly options: unknown;
}

/** One account of this browser. */
export interface Account {
  readonly sid: string;
  readonly email: string;
  readonly state: 'signed_in' | 'signed_out';
}

/** The accounts of this browser, and what the stored request names (D55). */
export interface Accounts {
  readonly accounts: readonly Account[];
  readonly can_add: boolean;
  readonly client_name?: string | null;
  readonly login_hint?: string | null;
  /** The listed account that must enter its password again. */
  readonly sign_in_sid?: string | null;
  /** False when the tenant closed sign-up (D63). The page then shows no sign-up link. */
  readonly can_register?: boolean;
  /** False when this deployment cannot send a code to a new address (D108). */
  readonly can_change_email?: boolean;
}

/** A failed call: the HTTP status, the `error` code of the body, and `Retry-After` in seconds. */
export class SessionApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string | null,
    readonly retryAfterSeconds: number | null,
  ) {
    super(`Session API error ${status} ${code ?? ''}`.trim());
  }

  static from(error: unknown): SessionApiError {
    if (!(error instanceof HttpErrorResponse)) {
      return new SessionApiError(0, null, null);
    }
    const body = error.error as { error?: unknown } | null;
    const code = typeof body?.error === 'string' ? body.error : null;
    const retry = Number.parseInt(error.headers?.get('Retry-After') ?? '', 10);
    return new SessionApiError(
      error.status,
      code,
      Number.isFinite(retry) && retry >= 0 ? retry : null,
    );
  }
}

@Injectable({ providedIn: 'root' })
export class SessionApi {
  private readonly http = inject(HttpClient);

  /**
   * Sets the antiforgery cookie. Angular then copies it into the `X-XSRF-TOKEN` header of each
   * POST (double submit).
   */
  csrf(): Promise<void> {
    return this.call(this.http.get<void>(`${SESSION_API}/csrf`));
  }

  login(email: string, password: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/login`, { email, password }));
  }

  /** Starts a sign-up. The answer is the same for every address (D59). The cookie is set by the server. */
  signUp(name: string, email: string, requestId: string): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/signup`, { name, email, request_id: requestId }),
    );
  }

  /** Starts a password reset. The answer is the same for every address (D59). */
  reset(email: string, requestId: string): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/reset`, { email, request_id: requestId }),
    );
  }

  /** Checks the code of the challenge cookie. */
  challengeCode(code: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/challenge/code`, { code }));
  }

  /** Sets the password, finishes the sign-up or the reset, and signs the user in. */
  challengePassword(password: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/challenge/password`, { password }));
  }

  accounts(requestId?: string): Promise<Accounts> {
    return this.call(
      this.http.get<Accounts>(`${SESSION_API}/accounts`, {
        params: requestId ? { request_id: requestId } : {},
      }),
    );
  }

  /** Records the account that the user chose for a stored request (D52). */
  select(requestId: string, sid: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/select`, { request_id: requestId, sid }));
  }

  /** Removes one signed-out account from this browser. */
  forget(sid: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/forget`, { sid }));
  }

  /** The apps of each signed-in account of this browser (D73, D74). */
  consents(): Promise<{ readonly accounts: readonly AccountApps[] }> {
    return this.call(
      this.http.get<{ readonly accounts: readonly AccountApps[] }>(`${SESSION_API}/consents`),
    );
  }

  /** Removes the access of one app for one signed-in account. It ends the tokens of that app (D71). */
  removeApp(sid: string, clientId: string): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/consents/revoke`, { sid, client_id: clientId }),
    );
  }

  /** The sessions of each signed-in account of this browser, on every device (D98). */
  sessions(): Promise<{ readonly accounts: readonly AccountSessions[] }> {
    return this.call(
      this.http.get<{ readonly accounts: readonly AccountSessions[] }>(`${SESSION_API}/sessions`),
    );
  }

  /** Ends one session of the account `sid`, with its tokens (D100). */
  endSession(sid: string, endSid: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/sessions/end`, { sid, end_sid: endSid }));
  }

  /** Ends every session of the account, with the tokens of every sign-in (D99). */
  endAllSessions(sid: string, keepCurrent: boolean): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/sessions/end-all`, { sid, keep_current: keepCurrent }),
    );
  }

  /** Changes the password. Every other session ends, and this browser gets a new one (D106). */
  changePassword(sid: string, currentPassword: string, newPassword: string): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/password`, {
        sid,
        current_password: currentPassword,
        new_password: newPassword,
      }),
    );
  }

  /** Sends a code to the new address. The answer is the same for every address (D107). */
  startEmailChange(sid: string, password: string, newEmail: string): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/email`, { sid, password, new_email: newEmail }),
    );
  }

  confirmEmailChange(sid: string, code: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/email/confirm`, { sid, code }));
  }

  consentPrompt(requestId: string): Promise<ConsentPrompt> {
    return this.call(
      this.http.get<ConsentPrompt>(`${SESSION_API}/consent`, { params: { request_id: requestId } }),
    );
  }

  /**
   * Ends one account, or every account for a null `sid`, after the user confirms (D31). The page sends back only the sealed
   * value that Heimdall gave it (U17). The answer names where the browser goes next.
   */
  logout(
    logoutRequest: string | null,
    sid: string | null,
  ): Promise<{ readonly redirect_to: string }> {
    return this.call(
      this.http.post<{ readonly redirect_to: string }>(`${SESSION_API}/logout`, {
        logout_request: logoutRequest,
        sid,
      }),
    );
  }

  /** The passkeys of each signed-in account of this browser. */
  passkeys(): Promise<{ readonly accounts: readonly AccountPasskeys[] }> {
    return this.call(
      this.http.get<{ readonly accounts: readonly AccountPasskeys[] }>(`${SESSION_API}/passkeys`),
    );
  }

  /** Starts a registration. Heimdall refuses it when the sign-in is not recent (D85). */
  passkeyOptions(sid: string): Promise<PasskeyChallenge> {
    return this.call(this.http.post<PasskeyChallenge>(`${SESSION_API}/passkeys/options`, { sid }));
  }

  addPasskey(sid: string, challengeId: string, name: string, credential: unknown): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/passkeys`, {
        sid,
        challenge_id: challengeId,
        name,
        credential,
      }),
    );
  }

  removePasskey(sid: string, id: string): Promise<void> {
    return this.call(this.http.post<void>(`${SESSION_API}/passkeys/remove`, { sid, id }));
  }

  passkeyLoginOptions(): Promise<PasskeyChallenge> {
    return this.call(this.http.post<PasskeyChallenge>(`${SESSION_API}/passkey-login/options`, {}));
  }

  /** With a `sid`, the passkey must belong to that account (D90). */
  passkeyLogin(challengeId: string, credential: unknown, sid: string | null): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/passkey-login`, {
        challenge_id: challengeId,
        credential,
        sid,
      }),
    );
  }

  /** Sends the decision only. The server knows the client and the scopes (U5). */
  decide(requestId: string, approve: boolean): Promise<void> {
    return this.call(
      this.http.post<void>(`${SESSION_API}/consent`, { request_id: requestId, approve }),
    );
  }

  private async call<T>(request: Observable<T>): Promise<T> {
    try {
      return await firstValueFrom(request);
    } catch (e) {
      throw SessionApiError.from(e);
    }
  }
}
