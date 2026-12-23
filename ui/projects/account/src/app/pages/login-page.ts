import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { CardState, HdIcon } from 'ui-kit';
import { ActivatedRoute } from '@angular/router';
import { SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation, requestIdOrNull, resumePath } from '../session/flow';
import { WebAuthn } from '../session/webauthn';
import { PageFrame } from './page-frame';
import { NoSignInStatement, NoSignInText } from './no-sign-in-text';

type Field = 'email' | 'password';

interface Problem {
  readonly message: string;
  /** The field that the message is about, or null for the whole form. */
  readonly field: Field | null;
  /** True when Heimdall refused the attempt. The card then shows the refused state. */
  readonly refused?: boolean;
}

/**
 * The login page (U4, U18). It asks for the email, then for the password, and signs in with one
 * call. The email step calls nothing, so it cannot show whether an account exists. It reads only
 * `request_id` from the URL. The picker passes an email in the navigation state, never in the URL.
 */
@Component({
  selector: 'acct-login-page',
  imports: [PageFrame, NoSignInStatement, NoSignInText, HdIcon],
  template: `
    <acct-page [state]="cardState()">
      <div hdStatement>
        @if (requestId) {
          <h1 class="hd-title">{{ title() }}</h1>
          <p class="hd-subtitle">to continue to {{ clientName() ?? 'the app that asked' }}</p>
        } @else {
          <acct-no-sign-in-statement />
        }
      </div>

      @if (requestId; as id) {
        @if (!ready()) {
          <p class="hd-muted" role="status">Loading.</p>
        }

        @if (problem(); as p) {
          <div class="hd-problem" role="alert" tabindex="-1" #problemBox>
            <hd-icon class="hd-problem__icon" name="alert" />
            <p class="hd-problem__title">There is a problem</p>
            <p>
              @if (p.field) {
                <a [href]="'#' + p.field" (click)="focusField($event, p.field)">{{ p.message }}</a>
              } @else {
                {{ p.message }}
              }
            </p>
          </div>
        }

        @if (ready()) {
          <form class="hd-stack" novalidate (submit)="submit($event, id)">
            @if (step() === 'email') {
              <div class="hd-field">
                <label class="hd-label" for="email">Email address</label>
                @if (problem()?.field === 'email') {
                  <p class="hd-field-error" id="email-error">
                    <span class="hd-visually-hidden">Error:</span> {{ problem()?.message }}
                  </p>
                }
                <input
                  class="hd-input"
                  #emailInput
                  id="email"
                  name="email"
                  type="email"
                  autocomplete="username"
                  spellcheck="false"
                  autocapitalize="none"
                  required
                  [attr.aria-invalid]="problem()?.field === 'email' ? 'true' : null"
                  [attr.aria-describedby]="problem()?.field === 'email' ? 'email-error' : null"
                  [value]="email()"
                  (input)="email.set(value($event))"
                />
              </div>
            } @else {
              <p>
                <strong>{{ email() }}</strong>
                @if (fixed()) {
                  <a class="hd-link" [href]="'/account/select-account?request_id=' + id">
                    Switch account
                  </a>
                } @else {
                  <button type="button" class="hd-link" (click)="changeEmail()">
                    Change email
                  </button>
                }
              </p>
              <input type="email" name="email" autocomplete="username" hidden [value]="email()" />

              <div class="hd-field">
                <label class="hd-label" for="password">Password</label>
                @if (problem()?.field === 'password') {
                  <p class="hd-field-error" id="password-error">
                    <span class="hd-visually-hidden">Error:</span> {{ problem()?.message }}
                  </p>
                }
                <div class="hd-input-wrap">
                  <input
                    class="hd-input"
                    #passwordInput
                    id="password"
                    name="password"
                    [type]="showPassword() ? 'text' : 'password'"
                    autocomplete="current-password"
                    required
                    [attr.aria-invalid]="problem()?.field === 'password' ? 'true' : null"
                    [attr.aria-describedby]="
                      problem()?.field === 'password' ? 'password-error' : null
                    "
                    [value]="password()"
                    (input)="password.set(value($event))"
                  />
                  <!-- A toggle button: the name stays "Show password", aria-pressed says if it is shown. -->
                  <button
                    type="button"
                    class="hd-input-toggle"
                    aria-label="Show password"
                    [attr.aria-pressed]="showPassword()"
                    aria-controls="password"
                    (click)="showPassword.set(!showPassword())"
                  >
                    <hd-icon [name]="showPassword() ? 'eye-off' : 'eye'" />
                  </button>
                </div>
              </div>
            }

            <button class="hd-button hd-button--block" type="submit" [attr.aria-disabled]="busy()">
              {{ step() === 'email' ? 'Continue' : busy() ? 'Signing in' : 'Sign in' }}
            </button>
          </form>

          @if (passkeys && (step() === 'email' || confirming())) {
            <button
              class="hd-button hd-button--secondary hd-button--block"
              type="button"
              [attr.aria-disabled]="busy()"
              (click)="usePasskey(id)"
            >
              Use a passkey
            </button>
          }

          @if (step() === 'password') {
            <p>
              <a class="hd-link" [href]="'/account/reset?request_id=' + id">Forgot password?</a>
            </p>
          } @else if (canRegister()) {
            <p>
              New here?
              <a class="hd-link" [href]="'/account/signup?request_id=' + id">Create an account</a>
            </p>
          }
        }

        <p class="hd-note">
          After you sign in, Heimdall sends you back to the app that asked. Heimdall never asks for
          your password on another site.
        </p>
      } @else {
        <acct-no-sign-in-text />
      }
    </acct-page>
  `,
})
export class LoginPage {
  private readonly api = inject(SessionApi);
  private readonly navigation = inject(BrowserNavigation);
  private readonly webAuthn = inject(WebAuthn);
  protected readonly passkeys = this.webAuthn.supported();
  /** The account that "Confirm it is you" names. The passkey must belong to it (D90). */
  private confirmSid: string | null = null;
  private readonly problemBox = viewChild<ElementRef<HTMLElement>>('problemBox');
  private readonly emailInput = viewChild<ElementRef<HTMLInputElement>>('emailInput');
  private readonly passwordInput = viewChild<ElementRef<HTMLInputElement>>('passwordInput');

  protected readonly requestId = requestIdOrNull(
    inject(ActivatedRoute).snapshot.queryParamMap.get('request_id'),
  );
  protected readonly email = signal('');
  protected readonly password = signal('');
  protected readonly showPassword = signal(false);
  protected readonly busy = signal(false);
  protected readonly problem = signal<Problem | null>(null);
  private readonly crossing = signal(false);
  protected readonly ready = signal(false);
  protected readonly step = signal<Field>('email');
  /** True when the email comes from a listed account, so the page does not edit it. */
  protected readonly fixed = signal(false);
  private readonly confirming = signal(false);
  protected readonly clientName = signal<string | null>(null);
  /** False when the tenant closed sign-up (D63): the page then shows no sign-up link. */
  protected readonly canRegister = signal(false);

  protected readonly title = computed(() => {
    if (this.step() === 'email') {
      return 'Sign in';
    }
    return this.confirming() ? 'Confirm it is you' : 'Enter your password';
  });

  constructor() {
    void this.load();
  }

  /** The card shows the attempt: checking, refused, or crossing to the app. */
  protected readonly cardState = computed<CardState>(() => {
    if (this.crossing()) {
      return 'crossing';
    }
    if (this.busy()) {
      return 'busy';
    }
    return this.problem()?.refused ? 'refused' : 'idle';
  });

  private async load(): Promise<void> {
    if (!this.requestId) {
      return;
    }
    // Set by the account picker. Only a hint for the form: Heimdall still checks the password.
    const state = (history.state ?? {}) as { email?: unknown; another?: unknown };
    const list = await this.api.accounts(this.requestId).catch(() => null);
    this.clientName.set(list?.client_name ?? null);
    this.canRegister.set(list?.can_register === true);

    const named = list?.accounts.find((a) => a.sid === list.sign_in_sid);
    const known = typeof state.email === 'string' ? state.email : null;
    const email = known ?? (state.another ? null : named?.email);
    if (email) {
      this.email.set(email);
      this.fixed.set(true);
      this.confirming.set(known === null && named?.state === 'signed_in');
      this.confirmSid = this.confirming() ? (named?.sid ?? null) : null;
      this.step.set('password');
    } else if (!state.another) {
      this.email.set(list?.login_hint ?? '');
    }
    this.ready.set(true);
  }

  protected changeEmail(): void {
    this.password.set('');
    this.problem.set(null);
    this.step.set('email');
    this.focusLater(() => this.emailInput());
  }

  private focusLater(element: () => ElementRef<HTMLElement> | undefined): void {
    queueMicrotask(() => setTimeout(() => element()?.nativeElement.focus()));
  }

  protected async submit(event: Event, requestId: string): Promise<void> {
    event.preventDefault();
    if (this.busy()) {
      return;
    }

    const missing = this.missingField();
    if (missing) {
      this.show(missing);
      return;
    }

    if (this.step() === 'email') {
      this.problem.set(null);
      this.step.set('password');
      this.focusLater(() => this.passwordInput());
      return;
    }

    this.busy.set(true);
    this.problem.set(null);
    try {
      await this.api.login(this.email().trim(), this.password());
      this.crossing.set(true);
      this.navigation.assign(resumePath(requestId));
    } catch (e) {
      // A failed attempt clears the password, also in the DOM: the bound value may not have
      // changed since the last render.
      this.password.set('');
      const input = this.passwordInput()?.nativeElement;
      if (input) {
        input.value = '';
      }
      this.show({ message: messageFor(e), field: null, refused: isRefusal(e) });
      this.busy.set(false);
    }
  }

  protected async usePasskey(requestId: string): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    try {
      const started = await this.api.passkeyLoginOptions();
      const credential = await this.webAuthn.get(started.options);
      await this.api.passkeyLogin(started.challenge_id, credential, this.confirmSid);
      this.crossing.set(true);
      this.navigation.assign(resumePath(requestId));
    } catch (e) {
      this.show({ message: passkeyMessageFor(e), field: null, refused: isRefusal(e) });
      this.busy.set(false);
    }
  }

  protected value(event: Event): string {
    return (event.target as HTMLInputElement).value;
  }

  protected focusField(event: Event, field: Field): void {
    event.preventDefault();
    document.getElementById(field)?.focus();
  }

  private missingField(): Problem | null {
    if (this.email().trim() === '') {
      return { message: 'Enter your email address.', field: 'email' };
    }
    if (this.step() === 'password' && this.password() === '') {
      return { message: 'Enter your password.', field: 'password' };
    }
    return null;
  }

  /** Shows the problem and moves focus to it, so a screen reader reads it first (U12). */
  private show(problem: Problem): void {
    this.problem.set(problem);
    this.focusLater(() => this.problemBox());
  }
}

/** A refusal is Heimdall's answer to the attempt: wrong credentials (401) or throttled (429). */
export function isRefusal(error: unknown): boolean {
  return error instanceof SessionApiError && (error.status === 401 || error.status === 429);
}

/** A browser error means that no passkey was used: the user cancelled, or has none here. */
function passkeyMessageFor(error: unknown): string {
  if (!(error instanceof SessionApiError)) {
    return 'No passkey was used. Try again, or use your password.';
  }
  return error.status === 401 ? 'Heimdall did not accept this passkey.' : messageFor(error);
}

/** The texts of the U4 state table. The same text for an unknown account and a wrong password. */
export function messageFor(error: unknown): string {
  const e = error instanceof SessionApiError ? error : new SessionApiError(0, null, null);
  switch (e.status) {
    case 401:
      return 'The email or the password is not correct.';
    case 409:
      return 'This browser already has five signed-in accounts. Sign out of one, then try again.';
    case 429:
      return e.retryAfterSeconds !== null
        ? `Too many attempts from this network. Try again in ${e.retryAfterSeconds} seconds.`
        : 'Too many attempts from this network. Try again later.';
    case 503:
      return 'Heimdall is busy. Try again in a few seconds.';
    case 0:
      return 'Heimdall did not answer. Check your connection, then try again.';
    default:
      return 'The page could not send the form. Reload the page, then try again.';
  }
}
