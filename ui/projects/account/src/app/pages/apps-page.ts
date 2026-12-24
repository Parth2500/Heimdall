import { DatePipe } from '@angular/common';
import { Component, computed, inject, signal } from '@angular/core';
import { CardState, HdIcon } from 'ui-kit';
import { AccountApps, SessionApi } from '../session/session-api';
import { PageFrame } from './page-frame';

/**
 * Apps with access (U20, D74). One list for each signed-in account of the browser. "Remove access" works at once:
 * the app only asks again. The user is chosen by the `sid` from the server's own list (D73).
 */
@Component({
  selector: 'acct-apps-page',
  imports: [PageFrame, HdIcon, DatePipe],
  template: `
    <acct-page [state]="cardState()" hostLabel="You are signed in at">
      <div hdStatement>
        <h1 class="hd-title">Apps with access</h1>
        <p class="hd-subtitle">Apps that you allowed to use your account.</p>
      </div>

      @if (problem(); as message) {
        <div class="hd-problem" role="alert">
          <hd-icon class="hd-problem__icon" name="alert" />
          <p class="hd-problem__title">There is a problem</p>
          <p>{{ message }}</p>
        </div>
      }

      @if (accounts(); as list) {
        @if (list.length === 0) {
          <p class="hd-lead">
            No account is signed in on this browser. Sign in through an app, then come back.
          </p>
        }
        @for (account of list; track account.sid) {
          <section class="account" [attr.aria-labelledby]="'a-' + account.sid">
            @if (list.length > 1) {
              <h2 class="hd-heading" [id]="'a-' + account.sid">{{ account.email }}</h2>
            } @else {
              <h2 class="hd-visually-hidden" [id]="'a-' + account.sid">{{ account.email }}</h2>
            }
            @if (account.apps.length === 0) {
              <p class="hd-muted">No app has access to {{ account.email }}.</p>
            } @else {
              <ul class="apps">
                @for (app of account.apps; track app.client_id) {
                  <li class="app">
                    <div class="app__text">
                      <p class="app__name">
                        {{ app.client_name }} <code class="app__id">{{ app.client_id }}</code>
                      </p>
                      <p class="hd-small hd-muted">
                        Allowed {{ app.granted_at * 1000 | date: 'longDate' }}
                      </p>
                      <ul class="chips" aria-label="Allowed scopes">
                        @for (scope of app.scopes; track scope) {
                          <li>
                            <code>{{ scope }}</code>
                          </li>
                        }
                      </ul>
                    </div>
                    <button
                      class="hd-button hd-button--secondary remove"
                      type="button"
                      [attr.aria-label]="'Remove access for ' + app.client_name"
                      [attr.aria-disabled]="busy()"
                      (click)="remove(account, app.client_id)"
                    >
                      Remove access
                    </button>
                  </li>
                }
              </ul>
            }
          </section>
        }
        @if (list.length > 0) {
          <p class="hd-small hd-muted">
            Remove access ends the tokens of the app, so it cannot get new access. The next time you
            use the app, it asks you again.
          </p>
          <p class="hd-note">
            <a class="hd-link" href="/account/passkeys">Passkeys</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/sessions">Devices and sessions</a>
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
    .apps {
      list-style: none;
      margin: var(--hd-2) 0 0;
      padding: 0;
      border-top: 2px solid var(--hd-ink);
    }

    .app {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-start;
      justify-content: space-between;
      gap: var(--hd-3);
      padding-block: var(--hd-3);
      border-bottom: 1px solid var(--hd-line);
    }

    .app__text {
      flex: 1 1 12rem;
      min-width: 0;
    }

    .app__name {
      margin: 0;
      font-weight: 600;
      overflow-wrap: anywhere;
    }

    .app__id {
      margin-left: var(--hd-2);
      font-size: 0.8125rem;
      font-weight: 400;
      color: var(--hd-muted);
    }

    .chips {
      display: flex;
      flex-wrap: wrap;
      gap: var(--hd-2);
      list-style: none;
      margin: var(--hd-2) 0 0;
      padding: 0;
    }

    .chips code {
      padding: 0.125rem var(--hd-2);
      border: 1px solid var(--hd-line);
      border-radius: var(--hd-radius);
      font-size: 0.8125rem;
    }

    .remove {
      flex: 0 0 auto;
    }
  `,
})
export class AppsPage {
  private readonly api = inject(SessionApi);

  protected readonly accounts = signal<readonly AccountApps[] | null>(null);
  protected readonly busy = signal(false);
  protected readonly problem = signal<string | null>(null);
  protected readonly loadFailed = signal(false);
  protected readonly cardState = computed<CardState>(() =>
    this.busy() || (this.accounts() === null && !this.loadFailed()) ? 'busy' : 'idle',
  );

  constructor() {
    void this.load();
  }

  protected async load(): Promise<void> {
    this.loadFailed.set(false);
    try {
      this.accounts.set((await this.api.consents()).accounts);
    } catch {
      this.loadFailed.set(true);
      this.problem.set('Heimdall could not read your apps. Check your connection, then try again.');
    }
  }

  protected async remove(account: AccountApps, clientId: string): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    try {
      await this.api.removeApp(account.sid, clientId);
      await this.load();
    } catch {
      this.problem.set('Heimdall did not remove the access. Try again.');
    } finally {
      this.busy.set(false);
    }
  }
}
