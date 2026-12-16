import { HttpContextToken, HttpInterceptorFn } from '@angular/common/http';
import {
  EnvironmentProviders,
  InjectionToken,
  inject,
  makeEnvironmentProviders,
} from '@angular/core';
import { CanActivateFn } from '@angular/router';
import { from, switchMap } from 'rxjs';
import { HeimdallClient, HeimdallConfig } from './heimdall-client';

/** The URLs that get the access token. A request to another URL never gets it. */
export const PROTECTED_URLS = new InjectionToken<readonly string[]>('heimdall protected URLs');

/** Set it on a request that must go without the token. */
export const NO_TOKEN = new HttpContextToken<boolean>(() => false);

export function provideHeimdall(
  config: HeimdallConfig,
  protectedUrls: readonly string[] = [],
): EnvironmentProviders {
  return makeEnvironmentProviders([
    { provide: HeimdallClient, useFactory: () => new HeimdallClient(config) },
    { provide: PROTECTED_URLS, useValue: protectedUrls },
  ]);
}

/** Lets a signed-in user through. It sends any other user to Heimdall. */
export const heimdallGuard: CanActivateFn = async () => {
  const client = inject(HeimdallClient);
  if ((await client.getAccounts()).length > 0) {
    return true;
  }
  await client.loginRedirect();
  return false;
};

/** True when `url` is `allowed` or below it. A longer host or path name does not match. */
export function isProtected(url: string, allowed: readonly string[], base: string): boolean {
  const at = new URL(url, base);
  return allowed.some((entry) => {
    const root = new URL(entry, base);
    const path = root.pathname.endsWith('/') ? root.pathname : root.pathname + '/';
    return (
      at.origin === root.origin && (at.pathname === root.pathname || at.pathname.startsWith(path))
    );
  });
}

/** Adds `Authorization: DPoP` and a proof to requests for the protected URLs. */
export const heimdallInterceptor: HttpInterceptorFn = (request, next) => {
  const allowed = inject(PROTECTED_URLS);
  if (request.context.get(NO_TOKEN) || !isProtected(request.url, allowed, location.origin)) {
    return next(request);
  }
  const client = inject(HeimdallClient);
  const url = new URL(request.url, location.origin).href;
  return from(
    client.acquireTokenSilent().then(async (token) => ({
      Authorization: `DPoP ${token}`,
      DPoP: await client.dpopProof(request.method, url, token),
    })),
  ).pipe(switchMap((headers) => next(request.clone({ setHeaders: headers }))));
};
