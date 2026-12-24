import { Component, DestroyRef, computed, inject, resource, signal } from '@angular/core';
import { HeimdallClient } from 'heimdall-client';
import { decodeJwt } from 'jose';
import { HEIMDALL_ISSUER, SAMPLE_API } from '../auth/auth.config';
import { DemoSession } from '../auth/demo-session';
import { ClaimsTable } from './claims-table';

function claimsOf(jwt: string | undefined): Record<string, unknown> | null {
  return jwt ? decodeJwt(jwt) : null;
}

/** The signed-out screen and the signed-in screen of U11. */
@Component({
  selector: 'demo-home-page',
  host: { class: 'hd-stack page' },
  imports: [ClaimsTable],
  template: `
    @if (session.state() === 'signed-in') {
      <h1 class="hd-title">Signed in</h1>

      <section aria-labelledby="expiry-heading">
        <h2 class="hd-heading" id="expiry-heading">Access token</h2>
        @if (secondsLeft() !== null) {
          <p>
            It expires in <strong>{{ secondsLeft() }} s</strong>. The library refreshes it in the
            last 30 seconds.
          </p>
        } @else {
          <p>The access token has no expiry claim that the demo can read.</p>
        }
      </section>

      <section aria-labelledby="claims-heading">
        <h2 class="hd-heading" id="claims-heading">ID token claims</h2>
        <p>The client library verified the signature with a key from the Heimdall JWKS.</p>
        @if (idClaims(); as claims) {
          <demo-claims-table [claims]="claims" caption="Decoded ID token payload" />
        }
      </section>
    } @else {
      <h1 class="hd-title">Sign in with Heimdall</h1>
      <p>
        This client is a public client. It uses the authorization code flow with PKCE (S256) against
        <code>{{ issuer }}</code>. It keeps its tokens in memory only.
      </p>
      @if (session.error(); as error) {
        <p role="alert" class="hd-problem">
          Heimdall did not sign you in. The error code is <code>{{ error }}</code>.
        </p>
      }
      @if (session.unreachable()) {
        <div role="alert" class="hd-problem">
          <p class="hd-problem__title">The demo cannot reach Heimdall</p>
          @if (isPublic) {
            <p>Heimdall runs on a personal computer, which may be off now. Try again later.</p>
          } @else {
            <p>
              Heimdall may not be running, or your browser has not accepted its development
              certificate. Open
              <a [href]="discoveryUrl" target="_blank" rel="noopener"
                >Heimdall's discovery document</a
              >
              in a new tab, accept the certificate, then try again.
            </p>
          }
        </div>
      }
      @if (session.signedOutHere()) {
        <p role="status" class="hd-note">
          You signed out of Heimdall. Heimdall ended its session and revoked the tokens of that
          sign-in, so the next sign-in asks for your password.
        </p>
      }
      <button class="hd-button" type="button" (click)="session.signIn()">
        Sign in with Heimdall
      </button>
      <button
        class="hd-button hd-button--secondary"
        type="button"
        (click)="session.signInWithPopup()"
      >
        Sign in with a popup
      </button>
    }
  `,
})
export class HomePage {
  protected readonly session = inject(DemoSession);
  private readonly client = inject(HeimdallClient);
  protected readonly issuer = HEIMDALL_ISSUER;
  /** Only the public demo has no sample API. */
  protected readonly isPublic = SAMPLE_API === null;
  protected readonly discoveryUrl = `${HEIMDALL_ISSUER}/.well-known/openid-configuration`;

  private readonly tokens = resource({
    params: () => (this.session.state() === 'signed-in' ? this.session.tokenVersion() : undefined),
    loader: () => this.client.getTokens(),
  });

  protected readonly idClaims = computed(() => claimsOf(this.tokens.value()?.idToken));
  private readonly accessClaims = computed(() => claimsOf(this.tokens.value()?.accessToken));

  private readonly now = signal(Date.now());

  /** Seconds until the access token's `exp`, or null when the token has no number there. */
  protected readonly secondsLeft = computed(() => {
    const exp = this.accessClaims()?.['exp'];
    return typeof exp === 'number' ? Math.max(0, Math.floor(exp - this.now() / 1000)) : null;
  });

  constructor() {
    const timer = setInterval(() => {
      this.now.set(Date.now());
      // It renews in the last 30 seconds only. A failure shows at the next request.
      if (this.session.state() === 'signed-in') {
        void this.client.acquireTokenSilent().catch(() => undefined);
      }
    }, 1000);
    inject(DestroyRef).onDestroy(() => clearInterval(timer));
  }
}
