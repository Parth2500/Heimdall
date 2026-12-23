import { Component, computed, inject, signal } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { CardState, HdIcon } from 'ui-kit';
import { Account, SessionApi } from '../session/session-api';
import {
  BrowserNavigation,
  isSafeDestination,
  logoutRequestOrNull,
  requestIdOrNull,
} from '../session/flow';
import { PageFrame } from './page-frame';

/**
 * The sign-out confirmation (D31, U17). Heimdall sends the browser here when a sign-out request
 * does not prove that it comes from an app of this session. Only the click ends the session, so a
 * link on another site cannot sign the user out.
 */
@Component({
  selector: 'acct-logout-page',
  imports: [PageFrame, HdIcon],
  template: `
    <acct-page [state]="cardState()">
      <div hdStatement>
        <h1 class="hd-title">Sign out of Heimdall?</h1>
        @if (logoutRequest) {
          <p class="hd-subtitle">An app asked to end your Heimdall session.</p>
        }
      </div>

      <p class="hd-lead">
        When you sign out, Heimdall ends your session on this browser. Apps that you signed in to
        through this session lose access. The next sign-in asks for your password.
      </p>

      @if (problem()) {
        <div class="hd-problem" role="alert">
          <hd-icon class="hd-problem__icon" name="alert" />
          <p class="hd-problem__title">There is a problem</p>
          <p>Heimdall did not sign you out. Check your connection, then try again.</p>
        </div>
      }

      @if (ended(); as email) {
        <p role="status">{{ email }} is signed out.</p>
      }

      @if ((live()?.length ?? 0) > 1) {
        <ul class="hd-rows">
          @for (account of live(); track account.sid) {
            <li class="hd-row">
              <span class="hd-row__text">{{ account.email }}</span>
              <button
                class="hd-link"
                type="button"
                [attr.aria-label]="'Sign out ' + account.email"
                [attr.aria-disabled]="busy()"
                (click)="signOut(account)"
              >
                Sign out
              </button>
            </li>
          }
        </ul>
      }

      <!-- Signing out of everything needs no list, so a failed or slow list never blocks it. -->
      <div class="hd-actions">
        <button
          class="hd-button hd-button--block"
          type="button"
          [attr.aria-disabled]="busy()"
          (click)="signOut(null)"
        >
          {{ allLabel() }}
        </button>
      </div>
      @if (pickerPath) {
        <p class="hd-small">
          <a class="hd-link" [href]="pickerPath">Back to choosing an account</a>
        </p>
      } @else {
        <p class="hd-small hd-muted">To stay signed in, close this tab.</p>
      }
    </acct-page>
  `,
})
export class LogoutPage {
  private readonly api = inject(SessionApi);
  private readonly navigation = inject(BrowserNavigation);

  /** Sent back unchanged. The page never reads a return address from its URL (U4). */
  protected readonly logoutRequest = logoutRequestOrNull(
    inject(ActivatedRoute).snapshot.queryParamMap.get('logout_request'),
  );

  /**
   * The sign-in in progress, when the account picker sent the user here (#140). It only chooses where the page
   * goes next. A sign-out that an app asked for (logout_request) goes where Heimdall says.
   */
  protected readonly requestId = this.logoutRequest
    ? null
    : requestIdOrNull(inject(ActivatedRoute).snapshot.queryParamMap.get('request_id'));
  protected readonly pickerPath = this.requestId
    ? `/account/select-account?request_id=${this.requestId}`
    : null;

  protected readonly busy = signal(false);
  protected readonly problem = signal(false);
  private readonly done = signal(false);
  /** The signed-in accounts, or null when Heimdall has not answered. */
  protected readonly live = signal<readonly Account[] | null>(null);
  protected readonly ended = signal<string | null>(null);
  protected readonly allLabel = computed(() => {
    const accounts = this.live();
    if (!accounts) {
      return 'Sign out of all accounts';
    }
    return accounts.length > 1 ? 'Sign out of all' : 'Sign out';
  });

  constructor() {
    void this.load();
  }

  private async load(): Promise<void> {
    const list = await this.api.accounts().catch(() => null);
    this.live.set(list?.accounts.filter((a) => a.state === 'signed_in') ?? null);
  }

  protected readonly cardState = computed<CardState>(() =>
    this.done() ? 'crossing' : this.busy() ? 'busy' : 'idle',
  );

  protected async signOut(account: Account | null): Promise<void> {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.problem.set(false);
    try {
      const result = await this.api.logout(this.logoutRequest, account?.sid ?? null);
      if (account && (this.live()?.length ?? 0) > 1) {
        // Other accounts stay signed in, so the signed-out page would be wrong.
        this.ended.set(account.email);
        await this.load();
        this.busy.set(false);
        return;
      }
      this.done.set(true);
      // The picker lists the signed-out accounts, so the user can sign in again without losing the request.
      this.navigation.assign(
        this.pickerPath ??
          (isSafeDestination(result?.redirect_to) ? result.redirect_to : '/account/signed-out'),
      );
    } catch {
      this.busy.set(false);
      this.problem.set(true);
    }
  }
}
