import { DatePipe } from '@angular/common';
import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { CardState, HdIcon } from 'ui-kit';
import { AccountSessions, SessionApi, UserSession } from '../session/session-api';
import { PageFrame } from './page-frame';

/**
 * Devices and sessions (U21, D98 to D100). It lists where each signed-in account of this browser is signed in.
 * The user ends one session, every other session, or all of them. Each works at once: the user only signs in again.
 */
@Component({
  selector: 'acct-sessions-page',
  imports: [PageFrame, HdIcon, DatePipe],
  template: `
    <acct-page [state]="cardState()" hostLabel="You are signed in at">
      <div hdStatement>
        <h1 class="hd-title">Devices and sessions</h1>
        <p class="hd-subtitle">Sign out of anything that you do not recognize.</p>
      </div>

      @if (problem(); as message) {
        <div class="hd-problem" role="alert" tabindex="-1" #problemBox>
          <hd-icon class="hd-problem__icon" name="alert" />
          <p class="hd-problem__title">There is a problem</p>
          <p>{{ message }}</p>
        </div>
      }
      <p class="hd-small" role="status" tabindex="-1" #doneBox>{{ done() }}</p>

      @if (accounts(); as list) {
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
            <ul class="hd-rows">
              @for (session of account.sessions; track session.sid) {
                <li class="hd-row">
                  <div class="hd-row__text">
                    <span class="name">{{ name(session) }}</span>
                    <span class="hd-small hd-muted">
                      @if (session.current) {
                        This device.
                      } @else {
                        Last active {{ session.last_seen_at * 1000 | date: 'medium' }}.
                      }
                      Signed in {{ session.auth_time * 1000 | date: 'medium' }} with a
                      {{ session.method }}.
                    </span>
                  </div>
                  @if (!session.current) {
                    <button
                      class="hd-link end"
                      type="button"
                      [attr.aria-label]="'Sign out ' + name(session)"
                      [attr.aria-disabled]="busy()"
                      (click)="end(account, session)"
                    >
                      Sign out
                    </button>
                  }
                </li>
              }
            </ul>

            @if (account.apps_from_earlier_sign_ins > 0) {
              <p class="hd-small earlier">
                Apps still have access from
                {{
                  account.apps_from_earlier_sign_ins === 1
                    ? '1 earlier sign-in'
                    : account.apps_from_earlier_sign_ins + ' earlier sign-ins'
                }}
                that ended here. The buttons below end that access too.
              </p>
            }

            <div class="hd-stack all">
              @if (account.sessions.length > 1 || account.apps_from_earlier_sign_ins > 0) {
                <button
                  class="hd-button hd-button--secondary others"
                  type="button"
                  [attr.aria-label]="label('Sign out of all other sessions', account, list.length)"
                  [attr.aria-disabled]="busy()"
                  (click)="endAll(account, true)"
                >
                  Sign out of all other sessions
                </button>
              }
              <button
                class="hd-button hd-button--secondary everywhere"
                type="button"
                [attr.aria-label]="label('Sign out everywhere', account, list.length)"
                [attr.aria-disabled]="busy()"
                (click)="endAll(account, false)"
              >
                Sign out everywhere
              </button>
            </div>
          </section>
        }
        @if (list.length > 0) {
          <p class="hd-small hd-muted">
            A sign-out also ends the access of the apps that you used on that device. An app can
            work for a few more minutes. If you do not recognize a session, change your password
            too.
          </p>
          <p class="hd-note">
            <a class="hd-link" href="/account/apps">Apps with access</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/passkeys">Passkeys</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/security">Password and email</a>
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

    .name {
      overflow-wrap: anywhere;
      font-weight: 600;
    }

    .earlier,
    .all {
      margin-top: var(--hd-4);
    }
  `,
})
export class SessionsPage {
  private readonly api = inject(SessionApi);
  private readonly problemBox = viewChild<ElementRef<HTMLElement>>('problemBox');
  private readonly doneBox = viewChild.required<ElementRef<HTMLElement>>('doneBox');

  protected readonly accounts = signal<readonly AccountSessions[] | null>(null);
  protected readonly busy = signal(false);
  protected readonly problem = signal<string | null>(null);
  protected readonly done = signal('');
  protected readonly loadFailed = signal(false);
  protected readonly cardState = computed<CardState>(() =>
    this.busy() || (this.accounts() === null && !this.loadFailed()) ? 'busy' : 'idle',
  );

  constructor() {
    void this.load();
  }

  protected async load(): Promise<void> {
    this.loadFailed.set(false);
    this.problem.set(null);
    try {
      this.accounts.set((await this.api.sessions()).accounts);
    } catch {
      // An old list must not stay on the page: it could show a session that is over, or hide a new one.
      this.accounts.set(null);
      this.loadFailed.set(true);
      this.show('Heimdall could not read your sessions. Check your connection, then try again.');
    }
  }

  protected name(session: UserSession): string {
    return session.device ?? 'Unknown browser';
  }

  /** With several accounts, the buttons need the account in their name. */
  protected label(text: string, account: AccountSessions, accounts: number): string | null {
    return accounts > 1 ? `${text} for ${account.email}` : null;
  }

  protected end(account: AccountSessions, session: UserSession): Promise<void> {
    return this.change(`${this.name(session)} is signed out.`, () =>
      this.api.endSession(account.sid, session.sid),
    );
  }

  protected endAll(account: AccountSessions, keepCurrent: boolean): Promise<void> {
    return this.change(
      keepCurrent
        ? `${account.email} is signed out of all other sessions.`
        : `${account.email} is signed out everywhere.`,
      () => this.api.endAllSessions(account.sid, keepCurrent),
    );
  }

  private async change(message: string, action: () => Promise<void>): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    this.done.set('');
    try {
      await action();
      this.done.set(message);
      await this.load();
      // The pressed button is gone, so the focus goes to the result (U12).
      this.focusLater(() => this.problemBox() ?? this.doneBox());
    } catch {
      // The session can end while the page is open, so the page also shows the new list.
      await this.load();
      if (!this.loadFailed()) {
        this.show('Heimdall did not sign out that session. Look at the list, then try again.');
      }
    } finally {
      this.busy.set(false);
    }
  }

  /** Shows the problem and moves focus to it, so a screen reader reads it first (U12). */
  private show(message: string): void {
    this.problem.set(message);
    this.focusLater(() => this.problemBox());
  }

  private focusLater(element: () => ElementRef<HTMLElement> | undefined): void {
    queueMicrotask(() => setTimeout(() => element()?.nativeElement.focus()));
  }
}
