import { Component, computed, inject, signal } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';
import { CardState, HdIcon } from 'ui-kit';
import { Account, Accounts, SessionApi } from '../session/session-api';
import { BrowserNavigation, requestIdOrNull, resumePath } from '../session/flow';
import { PageFrame } from './page-frame';
import { NoSignInStatement, NoSignInText } from './no-sign-in-text';

/**
 * The account picker (U18). A signed-in account is selected for the stored request. A signed-out
 * account goes to its password step. The email travels in the navigation state, not in the URL (U4).
 */
@Component({
  selector: 'acct-select-account-page',
  imports: [PageFrame, NoSignInStatement, NoSignInText, HdIcon],
  template: `
    <acct-page [state]="cardState()">
      <div hdStatement>
        @if (requestId) {
          <h1 class="hd-title">Choose an account</h1>
          <p class="hd-subtitle">
            to continue to {{ list()?.client_name ?? 'the app that asked' }}
          </p>
        } @else {
          <acct-no-sign-in-statement />
        }
      </div>

      @if (requestId) {
        @if (problem(); as message) {
          <div class="hd-problem" role="alert">
            <hd-icon class="hd-problem__icon" name="alert" />
            <p class="hd-problem__title">There is a problem</p>
            <p>{{ message }}</p>
          </div>
        }

        @if (list(); as l) {
          <ul class="hd-rows">
            @for (account of l.accounts; track account.sid) {
              <li class="hd-row">
                <button
                  class="hd-row__text"
                  type="button"
                  [attr.aria-disabled]="busy()"
                  (click)="choose(account)"
                >
                  <span>{{ account.email }}</span>
                  {{ ' ' }}
                  <span class="hd-small hd-muted">
                    {{ account.state === 'signed_in' ? 'Signed in' : 'Signed out' }}
                  </span>
                </button>
                @if (account.state === 'signed_out') {
                  <button
                    class="hd-link"
                    type="button"
                    [attr.aria-label]="'Forget ' + account.email"
                    [attr.aria-disabled]="busy()"
                    (click)="forget(account)"
                  >
                    Forget
                  </button>
                }
              </li>
            }
          </ul>

          @if (l.can_add) {
            <button class="hd-button hd-button--secondary" type="button" (click)="another()">
              Use another account
            </button>
          } @else {
            <p class="hd-small">
              This browser holds five signed-in accounts. Sign out of one to add another.
            </p>
          }
          <p class="hd-note">
            <a class="hd-link" href="/account/apps">Apps with access</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/passkeys">Passkeys</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/sessions">Devices and sessions</a>
            {{ ' · ' }}
            <a class="hd-link" href="/account/security">Password and email</a>
            {{ ' · ' }}
            <a class="hd-link" [href]="'/account/logout?request_id=' + requestId">Sign out</a>
          </p>
        } @else if (problem()) {
          <button class="hd-button hd-button--block" type="button" (click)="retry()">
            Try again
          </button>
        } @else {
          <p class="hd-muted" role="status">Loading.</p>
        }
      } @else {
        <acct-no-sign-in-text />
      }
    </acct-page>
  `,
})
export class SelectAccountPage {
  private readonly api = inject(SessionApi);
  private readonly navigation = inject(BrowserNavigation);
  private readonly router = inject(Router);

  protected readonly requestId = requestIdOrNull(
    inject(ActivatedRoute).snapshot.queryParamMap.get('request_id'),
  );
  protected readonly list = signal<Accounts | null>(null);
  protected readonly busy = signal(false);
  protected readonly problem = signal<string | null>(null);
  private readonly crossing = signal(false);

  protected readonly cardState = computed<CardState>(() =>
    this.crossing() ? 'crossing' : this.busy() ? 'busy' : 'idle',
  );

  constructor() {
    void this.load();
  }

  protected retry(): Promise<void> {
    this.problem.set(null);
    return this.load();
  }

  private async load(): Promise<void> {
    if (!this.requestId) {
      return;
    }
    try {
      const list = await this.api.accounts(this.requestId);
      if (list.accounts.length === 0) {
        await this.toLogin({}, true);
        return;
      }
      this.list.set(list);
    } catch {
      this.problem.set('Heimdall could not read your accounts.');
    }
  }

  protected async choose(account: Account): Promise<void> {
    const requestId = this.requestId;
    if (!requestId || this.busy()) {
      return;
    }
    if (account.state === 'signed_out') {
      await this.toLogin({ email: account.email });
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    try {
      await this.api.select(requestId, account.sid);
      this.crossing.set(true);
      this.navigation.assign(resumePath(requestId));
    } catch {
      // The session can end while the page is open, or the app can ask for another user.
      this.problem.set(
        'Heimdall could not use that account. Choose another, or start again at the app.',
      );
      this.busy.set(false);
      await this.load();
    }
  }

  protected async forget(account: Account): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(null);
    try {
      await this.api.forget(account.sid);
      await this.load();
    } catch {
      this.problem.set('Heimdall could not forget that account. Try again.');
    }
    this.busy.set(false);
  }

  protected another(): Promise<boolean> {
    return this.toLogin({ another: true });
  }

  private toLogin(state: object, replaceUrl = false): Promise<boolean> {
    return this.router.navigate(['/login'], {
      queryParams: { request_id: this.requestId },
      state,
      ...(replaceUrl ? { replaceUrl } : {}),
    });
  }
}
