import { Routes } from '@angular/router';
import { AppsPage } from './pages/apps-page';
import { ChallengePage } from './pages/challenge-page';
import { ConsentPage } from './pages/consent-page';
import { ErrorPage } from './pages/error-page';
import { LoginPage } from './pages/login-page';
import { LogoutPage } from './pages/logout-page';
import { PasskeysPage } from './pages/passkeys-page';
import { SecurityPage } from './pages/security-page';
import { SelectAccountPage } from './pages/select-account-page';
import { SessionsPage } from './pages/sessions-page';
import { SignedOutPage } from './pages/signed-out-page';

/** The paths that Heimdall serves under /account/ (U2, U17). */
export const routes: Routes = [
  { path: 'login', component: LoginPage, title: 'Sign in · Heimdall' },
  {
    path: 'signup',
    component: ChallengePage,
    data: { purpose: 'signup' },
    title: 'Create an account · Heimdall',
  },
  {
    path: 'reset',
    component: ChallengePage,
    data: { purpose: 'reset' },
    title: 'Reset your password · Heimdall',
  },
  { path: 'select-account', component: SelectAccountPage, title: 'Choose an account · Heimdall' },
  { path: 'consent', component: ConsentPage, title: 'Allow access · Heimdall' },
  { path: 'apps', component: AppsPage, title: 'Apps with access · Heimdall' },
  { path: 'passkeys', component: PasskeysPage, title: 'Passkeys · Heimdall' },
  { path: 'sessions', component: SessionsPage, title: 'Devices and sessions · Heimdall' },
  { path: 'security', component: SecurityPage, title: 'Password and email · Heimdall' },
  { path: 'error', component: ErrorPage, title: 'Sign-in error · Heimdall' },
  { path: 'logout', component: LogoutPage, title: 'Sign out · Heimdall' },
  { path: 'signed-out', component: SignedOutPage, title: 'Heimdall' },
  { path: '**', redirectTo: 'signed-out' },
];
