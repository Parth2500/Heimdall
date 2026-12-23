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

/** A URL that gets an access token. With `resource`, the token is for that API (RFC 8707). */
export type ProtectedUrl = string | { readonly url: string; readonly resource: string };

/** The URLs that get an access token. A request to another URL never gets one. */
export const PROTECTED_URLS = new InjectionToken<readonly ProtectedUrl[]>(
  'heimdall protected URLs',
);

/** Set it on a request that must go without the token. */
export const NO_TOKEN = new HttpContextToken<boolean>(() => false);

export function provideHeimdall(
  config: HeimdallConfig,
  protectedUrls: readonly ProtectedUrl[] = [],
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

/** The entry of `allowed` that `url` is, or is below. A longer host or path name does not match. */
export function protectionOf(
  url: string,
  allowed: readonly ProtectedUrl[],
  base: string,
): ProtectedUrl | undefined {
  const at = new URL(url, base);
  return allowed.find((entry) => {
    const root = new URL(typeof entry === 'string' ? entry : entry.url, base);
    const path = root.pathname.endsWith('/') ? root.pathname : root.pathname + '/';
    return (
      at.origin === root.origin && (at.pathname === root.pathname || at.pathname.startsWith(path))
    );
  });
}

/** Adds `Authorization: DPoP` and a proof to requests for the protected URLs. */
export const heimdallInterceptor: HttpInterceptorFn = (request, next) => {
  const allowed = inject(PROTECTED_URLS);
  const entry = protectionOf(request.url, allowed, location.origin);
  if (request.context.get(NO_TOKEN) || entry === undefined) {
    return next(request);
  }
  const resource = typeof entry === 'string' ? undefined : entry.resource;
  const client = inject(HeimdallClient);
  const url = new URL(request.url, location.origin).href;
  return from(
    client.acquireTokenSilent({ resource }).then(async (token) => ({
      Authorization: `DPoP ${token}`,
      DPoP: await client.dpopProof(request.method, url, token),
    })),
  ).pipe(switchMap((headers) => next(request.clone({ setHeaders: headers }))));
};
