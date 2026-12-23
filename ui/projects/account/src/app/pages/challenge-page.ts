import {
  Component,
  DestroyRef,
  ElementRef,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { CardState, HdIcon } from 'ui-kit';
import { SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation, requestIdOrNull, resumePath } from '../session/flow';
import { PageFrame } from './page-frame';
import { NoSignInStatement, NoSignInText } from './no-sign-in-text';

/** Sign-up and password reset share three steps: details, the email code, the password (D57 to D67). */
export type Purpose = 'signup' | 'reset';
type Step = 'start' | 'code' | 'password';
type Field = 'name' | 'email' | 'code' | 'password';

interface Problem {
  readonly message: string;
  readonly field: Field | null;
  readonly refused?: boolean;
}

const RESEND_SECONDS = 60;
const MIN_LENGTH = 12;
const MAX_LENGTH = 128;

/** "p•••@acme.test": the page shows where the code went, not the whole address. */
export function maskEmail(email: string): string {
  const at = email.lastIndexOf('@');
  return at < 1 ? email : `${Array.from(email)[0]}•••${email.slice(at)}`;
}

/** The characters as a user sees them, as the server counts them (D14). */
export function characterCount(value: string): number {
  if (typeof Intl !== 'undefined' && 'Segmenter' in Intl) {
    let count = 0;
    for (const _ of new Intl.Segmenter().segment(value)) {
      count++;
    }
    return count;
  }
  return Array.from(value).length;
}

/**
 * The sign-up page and the reset page. The route data `purpose` picks the texts and the endpoint. Each start answers the same
 * for every address (D59), so the page never learns whether an account exists. It reads only `request_id` from the URL (U4).
 */
@Component({
  selector: 'acct-challenge-page',
  imports: [PageFrame, NoSignInStatement, NoSignInText, HdIcon],
  template: `
    <acct-page [state]="cardState()">
      <div hdStatement>
        @if (requestId) {
          <h1 class="hd-title" tabindex="-1" #heading>{{ title() }}</h1>
          <p class="hd-subtitle">{{ subtitle() }}</p>
        } @else {
          <acct-no-sign-in-statement />
        }
      </div>

      @if (requestId; as id) {
        @if (signup) {
          <ol class="hd-steps" aria-label="Steps">
            @for (s of steps; track s.step; let i = $index) {
              <li
                [attr.aria-current]="step() === s.step ? 'step' : null"
                [attr.data-done]="stepIndex() > i ? '' : null"
              >
                0{{ i + 1 }} {{ s.label }}
              </li>
            }
          </ol>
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

        <form class="hd-stack" novalidate (submit)="submit($event, id)">
          @switch (step()) {
            @case ('start') {
              @if (signup) {
                <div class="hd-field">
                  <label class="hd-label" for="name">Your name</label>
                  @if (problem()?.field === 'name') {
                    <p class="hd-field-error" id="name-error">
                      <span class="hd-visually-hidden">Error:</span> {{ problem()?.message }}
                    </p>
                  }
                  <input
                    class="hd-input"
                    #nameInput
                    id="name"
                    name="name"
                    type="text"
                    autocomplete="name"
                    maxlength="100"
                    required
                    [attr.aria-invalid]="problem()?.field === 'name' ? 'true' : null"
                    [attr.aria-describedby]="
                      problem()?.field === 'name' ? 'name-error name-hint' : 'name-hint'
                    "
                    [value]="name()"
                    (input)="name.set(value($event))"
                  />
                  <p class="hd-hint" id="name-hint">Apps that you allow can see this name.</p>
                </div>
              }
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
                  [attr.aria-describedby]="
                    problem()?.field === 'email' ? 'email-error email-hint' : 'email-hint'
                  "
                  [value]="email()"
                  (input)="email.set(value($event))"
                />
                @if (signup) {
                  <p class="hd-hint" id="email-hint">
                    We send a code to this address to confirm that it is yours.
                  </p>
                } @else {
                  <p class="hd-hint" id="email-hint">
                    If an account exists for this address, we send a code to reset the password.
                  </p>
                }
              </div>
            }
            @case ('code') {
              <div class="hd-field">
                <label class="hd-label" for="code">Code</label>
                @if (problem()?.field === 'code') {
                  <p class="hd-field-error" id="code-error">
                    <span class="hd-visually-hidden">Error:</span> {{ problem()?.message }}
                  </p>
                }
                <input
                  class="hd-input hd-input--code"
                  #codeInput
                  id="code"
                  name="code"
                  type="text"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  maxlength="6"
                  spellcheck="false"
                  required
                  [attr.aria-invalid]="problem()?.field === 'code' ? 'true' : null"
                  [attr.aria-describedby]="
                    problem()?.field === 'code' ? 'code-error code-hint' : 'code-hint'
                  "
                  [value]="code()"
                  (input)="onCode($event)"
                />
                <p class="hd-hint" id="code-hint">
                  6 digits. You can paste the whole code at once.
                </p>
              </div>
            }
            @case ('password') {
              <div class="hd-field">
                <div class="hd-field-head">
                  <label class="hd-label" for="password">
                    {{ signup ? 'New password' : 'New password' }}
                  </label>
                  <span class="hd-counter" aria-hidden="true">{{ length() }} / 128</span>
                </div>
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
                    autocomplete="new-password"
                    required
                    [attr.aria-invalid]="problem()?.field === 'password' ? 'true' : null"
                    [attr.aria-describedby]="
                      problem()?.field === 'password' ? 'password-error rules' : 'rules'
                    "
                    [value]="password()"
                    (input)="password.set(value($event))"
                  />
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
              <ul class="hd-checklist" id="rules">
                <li [attr.data-done]="longEnough() ? '' : null">
                  <hd-icon [name]="longEnough() ? 'check' : 'circle'" />
                  <span>
                    {{ minLength }} or more characters
                    <span class="hd-visually-hidden">{{
                      longEnough() ? '(done)' : '(not done)'
                    }}</span>
                  </span>
                </li>
                <li>
                  <hd-icon name="circle" />
                  <span>Not in a known data breach. Heimdall checks this when you continue.</span>
                </li>
                <li>
                  <hd-icon name="alert" />
                  <span>No other rules. A long phrase that you can remember works well.</span>
                </li>
              </ul>
            }
          }

          <button class="hd-button hd-button--block" type="submit" [attr.aria-disabled]="busy()">
            {{ buttonText() }}
          </button>
        </form>

        @if (step() === 'start') {
          <p class="hd-note">
            @if (signup) {
              Already have an account?
            }
            <a class="hd-link" [href]="'/account/login?request_id=' + id">
              {{ signup ? 'Sign in' : 'Back to sign in' }}
            </a>
          </p>
        }

        @if (step() === 'code') {
          <p class="hd-note">
            @if (resendIn() > 0) {
              Send a new code in <span class="hd-code">{{ resendLabel() }}</span>.
            } @else {
              <button type="button" class="hd-link" (click)="resend(id)">Send a new code</button>
            }
            <button type="button" class="hd-link" (click)="useAnotherEmail()">
              Use another email
            </button>
          </p>
          <p class="hd-hint">
            No email? Check your spam folder. Heimdall never asks you to send this code to anyone.
          </p>
        }
      } @else {
        <acct-no-sign-in-text />
      }
    </acct-page>
  `,
})
export class ChallengePage {
  private readonly api = inject(SessionApi);
  private readonly navigation = inject(BrowserNavigation);
  private readonly timer = signal<ReturnType<typeof setInterval> | null>(null);
  private readonly problemBox = viewChild<ElementRef<HTMLElement>>('problemBox');
  private readonly heading = viewChild<ElementRef<HTMLElement>>('heading');
  private readonly nameInput = viewChild<ElementRef<HTMLInputElement>>('nameInput');
  private readonly emailInput = viewChild<ElementRef<HTMLInputElement>>('emailInput');
  private readonly codeInput = viewChild<ElementRef<HTMLInputElement>>('codeInput');
  private readonly passwordInput = viewChild<ElementRef<HTMLInputElement>>('passwordInput');

  protected readonly requestId = requestIdOrNull(
    inject(ActivatedRoute).snapshot.queryParamMap.get('request_id'),
  );
  protected readonly signup =
    (inject(ActivatedRoute).snapshot.data['purpose'] as Purpose | undefined) !== 'reset';
  protected readonly steps = [
    { step: 'start', label: 'Details' },
    { step: 'code', label: 'Email code' },
    { step: 'password', label: 'Password' },
  ] as const;
  protected readonly minLength = MIN_LENGTH;

  protected readonly step = signal<Step>('start');
  protected readonly name = signal('');
  protected readonly email = signal('');
  protected readonly code = signal('');
  protected readonly password = signal('');
  protected readonly showPassword = signal(false);
  protected readonly busy = signal(false);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly resendIn = signal(0);
  private readonly crossing = signal(false);

  protected readonly stepIndex = computed(() =>
    this.steps.findIndex((s) => s.step === this.step()),
  );
  protected readonly length = computed(() => characterCount(this.password()));
  protected readonly longEnough = computed(() => this.length() >= MIN_LENGTH);
  protected readonly resendLabel = computed(
    () => `${Math.floor(this.resendIn() / 60)}:${String(this.resendIn() % 60).padStart(2, '0')}`,
  );

  protected readonly cardState = computed<CardState>(() => {
    if (this.crossing()) {
      return 'crossing';
    }
    if (this.busy()) {
      return 'busy';
    }
    return this.problem()?.refused ? 'refused' : 'idle';
  });

  protected readonly title = computed(() => {
    switch (this.step()) {
      case 'code':
        return 'Check your email';
      case 'password':
        return this.signup ? 'Set a password' : 'Choose a new password';
      default:
        return this.signup ? 'Create your account' : 'Reset your password';
    }
  });

  protected readonly subtitle = computed(() => {
    switch (this.step()) {
      case 'code':
        return `Enter the 6-digit code that we sent to ${maskEmail(this.email().trim())}. The code expires in 10 minutes.`;
      case 'password':
        return `for ${this.email().trim()}`;
      default:
        return this.signup
          ? 'to continue to the app that asked'
          : 'Enter the email for your account.';
    }
  });

  protected readonly buttonText = computed(() => {
    const busy = this.busy();
    switch (this.step()) {
      case 'code':
        return busy ? 'Checking' : 'Verify';
      case 'password':
        return busy ? 'Saving' : this.signup ? 'Create account' : 'Save password';
      default:
        return busy ? 'Sending' : this.signup ? 'Continue' : 'Send code';
    }
  });

  constructor() {
    inject(DestroyRef).onDestroy(() => this.stopTimer());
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

    this.busy.set(true);
    this.problem.set(null);
    try {
      switch (this.step()) {
        case 'start':
          await this.start(requestId);
          this.moveTo('code', () => this.codeInput());
          this.startTimer();
          break;
        case 'code':
          await this.api.challengeCode(this.code());
          this.moveTo('password', () => this.passwordInput());
          break;
        case 'password':
          await this.api.challengePassword(this.password());
          this.crossing.set(true);
          this.navigation.assign(resumePath(requestId));
          break;
      }
    } catch (e) {
      this.fail(e);
    } finally {
      this.busy.set(false);
    }
  }

  private start(requestId: string): Promise<void> {
    const email = this.email().trim();
    return this.signup
      ? this.api.signUp(this.name().trim(), email, requestId)
      : this.api.reset(email, requestId);
  }

  protected async resend(requestId: string): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    try {
      await this.start(requestId);
      this.code.set('');
      this.startTimer();
    } catch (e) {
      this.fail(e);
    } finally {
      this.busy.set(false);
    }
  }

  protected useAnotherEmail(): void {
    this.stopTimer();
    this.code.set('');
    this.problem.set(null);
    this.moveTo('start', () => (this.signup ? this.nameInput() : this.emailInput()));
  }

  /** Keeps the digits only, so a pasted "481 2 90" works. */
  protected onCode(event: Event): void {
    const input = event.target as HTMLInputElement;
    const digits = input.value.replace(/\D/g, '').slice(0, 6);
    input.value = digits;
    this.code.set(digits);
  }

  protected value(event: Event): string {
    return (event.target as HTMLInputElement).value;
  }

  protected focusField(event: Event, field: Field): void {
    event.preventDefault();
    document.getElementById(field)?.focus();
  }

  private missingField(): Problem | null {
    switch (this.step()) {
      case 'start':
        if (this.signup && this.name().trim() === '') {
          return { message: 'Enter your name.', field: 'name' };
        }
        return this.email().trim() === ''
          ? { message: 'Enter your email address.', field: 'email' }
          : null;
      case 'code':
        return this.code().length !== 6
          ? { message: 'Enter the 6-digit code.', field: 'code' }
          : null;
      case 'password':
        if (this.password() === '') {
          return { message: 'Enter a password.', field: 'password' };
        }
        return this.length() < MIN_LENGTH
          ? {
              message: `The password must have at least ${MIN_LENGTH} characters.`,
              field: 'password',
            }
          : this.length() > MAX_LENGTH
            ? {
                message: `The password must have at most ${MAX_LENGTH} characters.`,
                field: 'password',
              }
            : null;
    }
  }

  private fail(error: unknown): void {
    const e = error instanceof SessionApiError ? error : new SessionApiError(0, null, null);
    const step = this.step();
    if (step === 'password') {
      this.password.set('');
      const input = this.passwordInput()?.nativeElement;
      if (input) {
        input.value = '';
      }
    }
    if (step === 'code') {
      this.code.set('');
      const input = this.codeInput()?.nativeElement;
      if (input) {
        input.value = '';
      }
    }

    // The challenge is gone (expired, used up, or never verified): the user starts again.
    if (step === 'password' && e.status === 400 && e.code === 'invalid_request') {
      this.stopTimer();
      this.moveTo('start', () => (this.signup ? this.nameInput() : this.emailInput()));
      this.show({ message: 'This request has expired. Start again.', field: null });
      return;
    }
    this.show({
      message: messageFor(e, step),
      field: fieldFor(e, step),
      refused: e.status === 429 || (step === 'code' && e.status === 400),
    });
  }

  private moveTo(step: Step, target: () => ElementRef<HTMLElement> | undefined): void {
    this.step.set(step);
    this.problem.set(null);
    this.focusLater(target);
  }

  private startTimer(): void {
    this.stopTimer();
    this.resendIn.set(RESEND_SECONDS);
    this.timer.set(
      setInterval(() => {
        this.resendIn.update((n) => Math.max(0, n - 1));
        if (this.resendIn() === 0) {
          this.stopTimer();
        }
      }, 1000),
    );
  }

  private stopTimer(): void {
    const id = this.timer();
    if (id !== null) {
      clearInterval(id);
      this.timer.set(null);
    }
    this.resendIn.set(0);
  }

  private focusLater(element: () => ElementRef<HTMLElement> | undefined): void {
    queueMicrotask(() => setTimeout(() => (element() ?? this.heading())?.nativeElement.focus()));
  }

  /** Shows the problem and moves focus to it, so a screen reader reads it first (U12). */
  private show(problem: Problem): void {
    this.problem.set(problem);
    this.focusLater(() => this.problemBox());
  }
}

function fieldFor(error: SessionApiError, step: Step): Field | null {
  if (step === 'code' && error.status === 400) {
    return 'code';
  }
  if (
    step === 'password' &&
    (error.code === 'invalid_password' || error.code === 'breached_password')
  ) {
    return 'password';
  }
  return null;
}

/** The texts of each step. A wrong code, an expired code, and a used-up challenge have one text (D59). */
export function messageFor(error: SessionApiError, step: Step): string {
  if (error.status === 403 && error.code === 'registration_closed') {
    return 'This service does not accept new accounts.';
  }
  if (error.status === 409 && error.code === 'session_limit') {
    return 'Your password is saved, but this browser already has five signed-in accounts. Sign out of one, then sign in.';
  }
  if (error.status === 429) {
    return error.retryAfterSeconds !== null
      ? `Too many attempts from this network. Try again in ${error.retryAfterSeconds} seconds.`
      : 'Too many attempts from this network. Try again later.';
  }
  if (error.status === 503) {
    return step === 'password'
      ? 'Heimdall could not check the password now. Try again in a few seconds.'
      : 'Heimdall is busy. Try again in a few seconds.';
  }
  if (error.status === 0) {
    return 'Heimdall did not answer. Check your connection, then try again.';
  }
  if (error.status === 400) {
    switch (step) {
      case 'start':
        return 'Check your details, then try again. If the problem stays, go back to the app and start again.';
      case 'code':
        return 'The code is not correct, or it has expired. Check the code, or ask for a new one.';
      case 'password':
        if (error.code === 'breached_password') {
          return 'This password appears in a known data breach. Choose a different password.';
        }
        if (error.code === 'invalid_password') {
          return `The password must have between ${MIN_LENGTH} and ${MAX_LENGTH} characters.`;
        }
    }
  }
  return 'The page could not send the form. Reload the page, then try again.';
}
