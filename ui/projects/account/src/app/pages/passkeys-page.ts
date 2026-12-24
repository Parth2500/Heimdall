import { DatePipe } from '@angular/common';
import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { CardState, HdIcon } from 'ui-kit';
import { AccountPasskeys, Passkey, SessionApi, SessionApiError } from '../session/session-api';
import { WebAuthn } from '../session/webauthn';
import { PageFrame } from './page-frame';

/** An error that is not from Heimdall is from the browser: it made no passkey. */
function changeMessageFor(error: unknown): string {
  if (!(error instanceof SessionApiError)) {
    return (error as { name?: string } | null)?.name === 'InvalidStateError'
      ? 'This device already has a passkey for this account.'
      : 'No passkey was made. Try again.';
  }
  if (error.code === 'passkey_limit') {
    return 'You have 10 passkeys. Remove one, then try again.';
  }
  return error.status === 429
    ? 'Too many attempts from this network. Try again in a minute.'
    : 'Heimdall did not make the change. Try again.';
}

/**
 * The passkeys of each signed-in account (#31, D85, D86). A change needs a recent sign-in. When
 * Heimdall asks for one, the page takes the password here and signs the same account in again.
 */
@Component({
  selector: 'acct-passkeys-page',
  imports: [PageFrame, HdIcon, DatePipe],
  template: `
    <acct-page [state]="cardState()" hostLabel="You are signed in at">
      <div hdStatement>
        <h1 class="hd-title">Passkeys</h1>
        <p class="hd-subtitle">A passkey signs you in without your password.</p>
      </div>

      @if (problem(); as message) {
        <div class="hd-problem" role="alert" tabindex="-1" #problemBox>
          <hd-icon class="hd-problem__icon" name="alert" />
          <p class="hd-problem__title">There is a problem</p>
          <p>{{ message }}</p>
        </div>
      }
      <p class="hd-small" role="status">{{ done() }}</p>

      @if (confirming(); as account) {
        <form class="hd-stack" novalidate (submit)="confirm($event, account)">
          <p>
            Enter the password of <strong>{{ account.email }}</strong> to continue.
          </p>
          <input type="email" name="email" autocomplete="username" hidden [value]="account.email" />
          <div class="hd-field">
            <label class="hd-label" for="password">Password</label>
            <input
              class="hd-input"
              #passwordInput
              id="password"
              name="password"
              type="password"
              autocomplete="current-password"
              required
              [value]="password()"
              (input)="password.set(value($event))"
            />
          </div>
          <button class="hd-button hd-button--block" type="submit" [attr.aria-disabled]="busy()">
            Confirm
          </button>
          <button type="button" class="hd-link" (click)="confirming.set(null)">Cancel</button>
        </form>
      } @else if (accounts(); as list) {
        @if (list.length === 0) {
          <p class="hd-lead">
            No account is signed in on this browser. Sign in through an app, then come back.
          </p>
        }
        @for (account of list; track account.sid) {
          <section class="account" [attr.aria-labelledby]="'a-' + account.sid">
            <h2
              [class]="list.length > 1 ? 'hd-heading' : 'hd-visually-hidden'"
              [id]="'a-' + account.sid"
            >
              {{ account.email }}
            </h2>
            @if (account.passkeys.length === 0) {
              <p class="hd-muted">{{ account.email }} has no passkey.</p>
            } @else {
              <ul class="hd-rows">
                @for (passkey of account.passkeys; track passkey.id) {
                  <li class="hd-row">
                    <div class="hd-row__text">
                      <span class="name">{{ passkey.name }}</span>
                      <span class="hd-small hd-muted">
                        Added {{ passkey.created_at * 1000 | date: 'longDate' }}.
                        @if (passkey.last_used_at; as used) {
                          Last used {{ used * 1000 | date: 'longDate' }}.
                        } @else {
                          Not used yet.
                        }
                      </span>
                    </div>
                    <button
                      class="hd-link remove"
                      type="button"
                      [attr.aria-label]="'Remove ' + passkey.name"
                      [attr.aria-disabled]="busy()"
                      (click)="remove(account, passkey)"
                    >
                      Remove
                    </button>
                  </li>
                }
              </ul>
            }

            @if (supported) {
              <form class="hd-stack" novalidate (submit)="add($event, account, name)">
                <div class="hd-field">
                  <label class="hd-label" [for]="'n-' + account.sid">Name of the new passkey</label>
                  <input
                    class="hd-input"
                    #name
                    [id]="'n-' + account.sid"
                    maxlength="64"
                    autocomplete="off"
                    required
                  />
                </div>
                <button
                  class="hd-button hd-button--secondary"
                  type="submit"
                  [attr.aria-label]="list.length > 1 ? 'Add a passkey for ' + account.email : null"
                  [attr.aria-disabled]="busy()"
                >
                  Add a passkey
                </button>
              </form>
            } @else {
              <p class="hd-muted">This browser cannot add a passkey.</p>
            }
          </section>
        }
        <p class="hd-note">
          <a class="hd-link" href="/account/apps">Apps with access</a>
          {{ ' · ' }}
          <a class="hd-link" href="/account/sessions">Devices and sessions</a>
          {{ ' · ' }}
          <a class="hd-link" href="/account/security">Password and email</a>
        </p>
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

    .account form {
      margin-top: var(--hd-4);
    }

    .name {
      overflow-wrap: anywhere;
      font-weight: 600;
    }
  `,
})
export class PasskeysPage {
  private readonly api = inject(SessionApi);
  private readonly webAuthn = inject(WebAuthn);
  private readonly problemBox = viewChild<ElementRef<HTMLElement>>('problemBox');
  private readonly passwordInput = viewChild<ElementRef<HTMLInputElement>>('passwordInput');

  protected readonly supported = this.webAuthn.supported();
  protected readonly accounts = signal<readonly AccountPasskeys[] | null>(null);
  protected readonly busy = signal(false);
  protected readonly problem = signal<string | null>(null);
  protected readonly done = signal('');
  protected readonly loadFailed = signal(false);
  /** The account that must enter its password before a change. */
  protected readonly confirming = signal<AccountPasskeys | null>(null);
  protected readonly password = signal('');
  protected readonly cardState = computed<CardState>(() =>
    this.busy() || (this.accounts() === null && !this.loadFailed()) ? 'busy' : 'idle',
  );

  constructor() {
    void this.load();
  }

  protected async load(): Promise<void> {
    this.loadFailed.set(false);
    try {
      this.accounts.set((await this.api.passkeys()).accounts);
    } catch {
      this.loadFailed.set(true);
      this.show('Heimdall could not read your passkeys. Check your connection, then try again.');
    }
  }

  protected async add(
    event: Event,
    account: AccountPasskeys,
    input: HTMLInputElement,
  ): Promise<void> {
    event.preventDefault();
    const name = input.value.trim();
    if (name === '') {
      this.show('Enter a name for the passkey.');
      return;
    }
    await this.change(account, 'Passkey added.', async () => {
      const started = await this.api.passkeyOptions(account.sid);
      const credential = await this.webAuthn.create(started.options);
      await this.api.addPasskey(account.sid, started.challenge_id, name, credential);
      input.value = '';
    });
  }

  protected remove(account: AccountPasskeys, passkey: Passkey): Promise<void> {
    return this.change(account, 'Passkey removed.', () =>
      this.api.removePasskey(account.sid, passkey.id),
    );
  }

  protected async confirm(event: Event, account: AccountPasskeys): Promise<void> {
    event.preventDefault();
    if (this.busy() || this.password() === '') {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    try {
      await this.api.login(account.email, this.password());
      this.confirming.set(null);
      // The sign-in keeps the sid, but the list is read again in case it did not.
      await this.load();
      this.done.set('Confirmed. Make your change again.');
    } catch (e) {
      const status = e instanceof SessionApiError ? e.status : 0;
      this.show(
        status === 401
          ? 'The password is not correct.'
          : 'Heimdall did not confirm your password. Try again later.',
      );
    } finally {
      this.password.set('');
      this.busy.set(false);
    }
  }

  protected value(event: Event): string {
    return (event.target as HTMLInputElement).value;
  }

  private async change(
    account: AccountPasskeys,
    message: string,
    action: () => Promise<void>,
  ): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    this.done.set('');
    try {
      await action();
      await this.load();
      this.done.set(message);
    } catch (e) {
      const code = e instanceof SessionApiError ? e.code : null;
      if (code === 'reauthentication_required') {
        this.confirming.set(account);
        this.focusLater(() => this.passwordInput());
      } else {
        this.show(changeMessageFor(e));
      }
    } finally {
      this.busy.set(false);
    }
  }

  private focusLater(element: () => ElementRef<HTMLElement> | undefined): void {
    queueMicrotask(() => setTimeout(() => element()?.nativeElement.focus()));
  }

  /** Shows the problem and moves focus to it, so a screen reader reads it first (U12). */
  private show(message: string): void {
    this.problem.set(message);
    this.focusLater(() => this.problemBox());
  }
}
