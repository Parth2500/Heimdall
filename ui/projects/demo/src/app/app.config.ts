import { provideHttpClient, withInterceptors } from '@angular/common/http';
import {
  ApplicationConfig,
  inject,
  provideAppInitializer,
  provideBrowserGlobalErrorListeners,
} from '@angular/core';
import { provideRouter } from '@angular/router';
import { heimdallInterceptor, provideHeimdall } from 'heimdall-client/angular';
import { routes } from './app.routes';
import { SAMPLE_API, USERINFO_URL, demoAuthConfig } from './auth/auth.config';
import { DemoSession } from './auth/demo-session';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideHttpClient(withInterceptors([heimdallInterceptor])),
    provideHeimdall(demoAuthConfig(window.location.origin), [
      { url: USERINFO_URL, resource: USERINFO_URL },
      ...(SAMPLE_API ? [{ url: SAMPLE_API, resource: SAMPLE_API }] : []),
    ]),
    // The callback must finish before the router reads the URL.
    provideAppInitializer(() => inject(DemoSession).start(window.location.href)),
    provideRouter(routes),
  ],
};
