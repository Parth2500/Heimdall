import {
  Component,
  ElementRef,
  computed,
  inject,
  signal,
  viewChild,
  WritableSignal,
} from '@angular/core';
import { CardState, HdIcon } from 'ui-kit';
import { Account, SessionApi, SessionApiError } from '../session/session-api';
import { characterCount } from './challenge-page';
import { PageFrame } from './page-frame';

/** The open form. `code` follows `email`: the user enters the code from the new mailbox. */
type Form = 'password' | 'email' | 'code';
type Field = 'current' | 'new-password' | 'new-email' | 'code';

interface Problem {
  readonly message: string;
  readonly field: Field | null;
}

const MIN_LENGTH = 12;
const MAX_LENGTH = 128;

/**
 * Password and email of each signed-in account of this browser (U22, D105 to D108). Both changes need the current
 * password in the same form, also right after a sign-in.
 */
@Component({
  selector: 'acct-security-page',
  imports: [PageFrame, HdIcon],
  template: `
    <acct-page [state]="cardState()" hostLabel="You are signed in at">
      <div hdStatement>
        <h1 class="hd-title">{{ title() }}</h1>
        <p class="hd-subtitle">{{ subtitle() }}</p>
      </div>

      @if (problem(); as p) {
        <div class="hd-problem" role="alert" tabindex="-1" #problemBox>
          <hd-icon class="hd-problem__icon" name="alert" />
          <p class="hd-problem__title">There is a problem</p>
          <p>
            @if (p.field; as field) {
              <a [href]="'#' + field" (click)="focusField($event, field)">{{ p.message }}</a>
            } @else {
              {{ p.message }}
            }
          </p>
        </div>
      }
      <p class="hd-small" role="status" tabindex="-1" #doneBox>{{ done() }}</p>

      @if (open(); as o) {
        <form class="hd-stack" novalidate (submit)="submit($event)">
          @if (o.form !== 'code') {
            <input
              type="email"
              name="username"
              autocomplete="username"
              hidden
              [value]="o.account.email"
            />
          }
          @if (o.form === 'email') {
            <div class="hd-field">
              <label class="hd-label" for="new-email">New email address</label>
              <input
                class="hd-input"
                #first
                id="new-email"
                name="new-email"
                type="email"
                autocomplete="email"
                spellcheck="false"
                autocapitalize="none"
                required
                aria-describedby="new-email-hint"
                [attr.aria-invalid]="problem()?.field === 'new-email' ? 'true' : null"
                [value]="newEmail()"
                (input)="newEmail.set(value($event))"
              />
              <p class="hd-hint" id="new-email-hint">
                We send a code to this address to confirm that it is yours.
              </p>
            </div>
          }
          @if (o.form === 'code') {
            <div class="hd-field">
              <label class="hd-label" for="code">Code</label>
              <input
                class="hd-input hd-input--code"
                #first
                id="code"
                name="code"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                maxlength="6"
                spellcheck="false"
                required
                aria-describedby="code-hint"
                [attr.aria-invalid]="problem()?.field === 'code' ? 'true' : null"
                [value]="code()"
                (input)="onCode($event)"
              />
              <p class="hd-hint" id="code-hint">
                6 digits. Heimdall never asks you to send this code to anyone.
              </p>
            </div>
          } @else {
            <div class="hd-field">
              <label class="hd-label" for="current">Current password</label>
              <input
                class="hd-input"
                #first
                id="current"
                name="current"
                type="password"
                autocomplete="current-password"
                required
                [attr.aria-invalid]="problem()?.field === 'current' ? 'true' : null"
                [value]="current()"
                (input)="current.set(value($event))"
              />
            </div>
          }
          @if (o.form === 'password') {
            <div class="hd-field">
              <label class="hd-label" for="new-password">New password</label>
              <div class="hd-input-wrap">
                <input
                  class="hd-input"
                  id="new-password"
                  name="new-password"
                  [type]="showPassword() ? 'text' : 'password'"
                  autocomplete="new-password"
                  required
                  aria-describedby="new-password-hint"
                  [attr.aria-invalid]="problem()?.field === 'new-password' ? 'true' : null"
                  [value]="newPassword()"
                  (input)="newPassword.set(value($event))"
                />
                <button
                  type="button"
                  class="hd-input-toggle"
                  aria-label="Show new password"
                  aria-controls="new-password"
                  [attr.aria-pressed]="showPassword()"
                  (click)="showPassword.set(!showPassword())"
                >
                  <hd-icon [name]="showPassword() ? 'eye-off' : 'eye'" />
                </button>
              </div>
              <p class="hd-hint" id="new-password-hint">
                At least 12 characters, and not in a known data breach. A long phrase works well.
              </p>
            </div>
            <p class="hd-small hd-muted">
              This signs you out on every other device, and ends the access that apps have now. You
              stay signed in here.
            </p>
          }
          <button class="hd-button hd-button--block" type="submit" [attr.aria-disabled]="busy()">
            {{ button() }}
          </button>
          <button type="button" class="hd-link cancel" (click)="cancel()">Cancel</button>
        </form>
      } @else if (accounts(); as list) {
        @if (list.length === 0) {
          <p class="hd-lead">
            No account is signed in on this browser. Sign in through an app, then come back.
          </p>
        }
        @for (account of list; track account.sid) {
          <section class="account" [attr.aria-labelledby]="'a-' + account.sid">
            <h2 class="hd-heading email" [id]="'a-' + account.sid">{{ account.email }}</h2>
            <div class="hd-stack">
              <button
                class="hd-button hd-button--secondary password"
                type="button"
                [attr.aria-label]="label('Change password', account, list.length)"
                (click)="start('password', account)"
              >
                Change password
              </button>
              @if (canChangeEmail()) {
                <button
                  class="hd-button hd-button--secondary change-email"
                  type="button"
                  [attr.aria-label]="label('Change email address', account, list.length)"
                  (click)="start('email', account)"
                >
                  Change email address
                </button>
              }
            </div>
          </section>
        }
        @if (list.length > 0) {
          @if (!canChangeEmail()) {
            <p class="hd-small hd-muted">
              You cannot change your email address here, because this service does not send email.
            </p>
          }
          <p class="hd-note">
            <a class="hd-link" href="/account/passkeys">Passkeys</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/sessions">Devices and sessions</a>
          </p>
        }
      } @else if (loadFailed()) {
        <button class="hd-button hd-button--block" type="button" (click)="load()">Try again</button>
      } @else {
        <p class="hd-muted" role="status">Loading.</p>
      }
    </acct-page>
  `,
  styles: `
    .account {
      margin-top: var(--hd-3);
    }

    .email {
      margin-bottom: var(--hd-3);
      overflow-wrap: anywhere;
    }
  `,
})
export class SecurityPage {
  private readonly api = inject(SessionApi);
  private readonly problemBox = viewChild<ElementRef<HTMLElement>>('problemBox');
  private readonly doneBox = viewChild.required<ElementRef<HTMLElement>>('doneBox');
  private readonly first = viewChild<ElementRef<HTMLInputElement>>('first');

  protected readonly accounts = signal<readonly Account[] | null>(null);
  protected readonly canChangeEmail = signal(false);
  protected readonly open = signal<{ readonly form: Form; readonly account: Account } | null>(null);
  protected readonly current = signal('');
  protected readonly newPassword = signal('');
  protected readonly newEmail = signal('');
  protected readonly code = signal('');
  protected readonly showPassword = signal(false);
  protected readonly busy = signal(false);
  protected readonly problem = signal<Problem | null>(null);
  protected readonly done = signal('');
  protected readonly loadFailed = signal(false);
  protected readonly cardState = computed<CardState>(() =>
    this.busy() || (this.accounts() === null && !this.loadFailed()) ? 'busy' : 'idle',
  );

  protected readonly title = computed(() => {
    switch (this.open()?.form) {
      case 'password':
        return 'Change your password';
      case 'email':
        return 'Change your email address';
      case 'code':
        return 'Check your new mailbox';
      default:
        return 'Password and email';
    }
  });

  protected readonly subtitle = computed(() => {
    const open = this.open();
    if (open === null) {
      return 'What you use to sign in.';
    }
    return open.form === 'code'
      ? `Enter the 6-digit code that we sent to ${this.newEmail().trim()}. The code expires in 10 minutes.`
      : `for ${open.account.email}`;
  });

  protected readonly button = computed(() => {
    switch (this.open()?.form) {
      case 'password':
        return this.busy() ? 'Saving' : 'Save password';
      case 'email':
        return this.busy() ? 'Sending' : 'Send code';
      default:
        return this.busy() ? 'Checking' : 'Confirm new address';
    }
  });

  constructor() {
    void this.load();
  }

  protected async load(): Promise<void> {
    this.loadFailed.set(false);
    this.problem.set(null);
    try {
      const answer = await this.api.accounts();
      this.accounts.set(answer.accounts.filter((a) => a.state === 'signed_in'));
      this.canChangeEmail.set(answer.can_change_email === true);
    } catch {
      this.accounts.set(null);
      this.loadFailed.set(true);
      this.show({
        message: 'Heimdall could not read your accounts. Check your connection, then try again.',
        field: null,
      });
    }
  }

  /** With several accounts, the buttons need the account in their name. */
  protected label(text: string, account: Account, accounts: number): string | null {
    return accounts > 1 ? `${text} of ${account.email}` : null;
  }

  protected start(form: Form, account: Account): void {
    this.done.set('');
    this.problem.set(null);
    this.open.set({ form, account });
    this.focusLater(() => this.first());
  }

  protected cancel(): void {
    this.close();
    this.focusLater(() => this.doneBox());
  }

  protected async submit(event: Event): Promise<void> {
    event.preventDefault();
    const open = this.open();
    if (this.busy() || open === null) {
      return;
    }
    const missing = this.missing(open.form);
    if (missing) {
      this.show(missing);
      return;
    }

    this.busy.set(true);
    this.problem.set(null);
    try {
      const sid = open.account.sid;
      switch (open.form) {
        case 'password':
          await this.api.changePassword(sid, this.current(), this.newPassword());
          await this.finish(
            'Your password is changed. Every other device is signed out. Your passkeys still work: look at them, and remove any that you do not recognize.',
          );
          break;
        case 'email':
          await this.api.startEmailChange(sid, this.current(), this.newEmail().trim());
          this.current.set('');
          this.start('code', open.account);
          break;
        case 'code':
          await this.api.confirmEmailChange(sid, this.code());
          await this.finish(
            `Your email address is now ${this.newEmail().trim()}. Use it to sign in.`,
          );
          break;
      }
    } catch (e) {
      const error = e instanceof SessionApiError ? e : new SessionApiError(0, null, null);
      if (error.code === 'invalid_credentials') {
        this.empty('current', this.current);
      }
      if (open.form === 'code') {
        this.empty('code', this.code);
      }
      this.show(problemFor(error, open.form));
    } finally {
      this.busy.set(false);
    }
  }

  /** Keeps the digits only, so a pasted "481 290" works. */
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

  /** Empties the field itself too: a binding whose value did not change since the last render writes nothing. */
  private empty(field: Field, value: WritableSignal<string>): void {
    value.set('');
    const input = document.getElementById(field) as HTMLInputElement | null;
    if (input) {
      input.value = '';
    }
  }

  private missing(form: Form): Problem | null {
    if (form === 'code') {
      return this.code().length === 6
        ? null
        : { message: 'Enter the 6-digit code.', field: 'code' };
    }
    if (form === 'email' && this.newEmail().trim() === '') {
      return { message: 'Enter the new email address.', field: 'new-email' };
    }
    if (this.current() === '') {
      return { message: 'Enter your current password.', field: 'current' };
    }
    const length = characterCount(this.newPassword());
    return form === 'password' && (length < MIN_LENGTH || length > MAX_LENGTH)
      ? { message: LENGTH_MESSAGE, field: 'new-password' }
      : null;
  }

  /** Shows the new list and the result. A password change gives this browser a new session, so the list has a new `sid`. */
  private async finish(message: string): Promise<void> {
    this.close();
    this.done.set(message);
    await this.load();
    this.focusLater(() => this.problemBox() ?? this.doneBox());
  }

  /** No password stays in the page after its form. */
  private close(): void {
    this.open.set(null);
    this.problem.set(null);
    this.current.set('');
    this.newPassword.set('');
    this.newEmail.set('');
    this.code.set('');
    this.showPassword.set(false);
  }

  /** Shows the problem and moves focus to it, so a screen reader reads it first (U12). */
  private show(problem: Problem): void {
    this.problem.set(problem);
    this.focusLater(() => this.problemBox());
  }

  private focusLater(element: () => ElementRef<HTMLElement> | undefined): void {
    queueMicrotask(() => setTimeout(() => element()?.nativeElement.focus()));
  }
}

const LENGTH_MESSAGE = `The new password must have between ${MIN_LENGTH} and ${MAX_LENGTH} characters.`;

function problemFor(error: SessionApiError, form: Form): Problem {
  switch (error.code) {
    case 'invalid_credentials':
      return {
        message:
          'The current password is not correct. After several wrong passwords, wait a few minutes.',
        field: 'current',
      };
    case 'invalid_password':
      return { message: LENGTH_MESSAGE, field: 'new-password' };
    case 'same_password':
      return { message: 'The new password is the same as the current one.', field: 'new-password' };
    case 'breached_password':
      return {
        message: 'This password appears in a known data breach. Choose a different password.',
        field: 'new-password',
      };
    case 'same_email':
      return { message: 'This is already the address of your account.', field: 'new-email' };
    case 'email_unavailable':
      return {
        message: 'This service does not send email, so you cannot change the address here.',
        field: null,
      };
  }
  if (error.status === 429) {
    return { message: 'Too many attempts from this network. Try again later.', field: null };
  }
  if (error.status === 503) {
    return { message: 'Heimdall is busy. Try again in a few seconds.', field: null };
  }
  if (error.status === 0) {
    return {
      message: 'Heimdall did not answer. Check your connection, then try again.',
      field: null,
    };
  }
  if (error.status === 400 && form === 'code') {
    return {
      message:
        'The code is not correct, or it has expired. Check the code, or cancel and start again.',
      field: 'code',
    };
  }
  if (error.status === 400 && form === 'email') {
    return {
      message: 'Check the new address. If it is right, reload the page and try again.',
      field: 'new-email',
    };
  }
  return {
    message: 'Heimdall did not make the change. Reload the page, then try again.',
    field: null,
  };
}
