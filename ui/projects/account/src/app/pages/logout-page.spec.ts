import { TestBed } from '@angular/core/testing';
import { SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { REQUEST_ID, fakeNavigation, routeWith, text } from '../testing';
import { LogoutPage } from './logout-page';

async function render(
  api: Partial<SessionApi>,
  query: Record<string, string> = { logout_request: 'CfDJ8sealed_value-1' },
) {
  const navigation = fakeNavigation();
  TestBed.configureTestingModule({
    providers: [
      routeWith(query),
      {
        provide: SessionApi,
        useValue: { accounts: vi.fn().mockResolvedValue({ accounts: [] }), ...api },
      },
      { provide: BrowserNavigation, useValue: navigation },
    ],
  });
  const fixture = TestBed.createComponent(LogoutPage);
  await fixture.whenStable();
  return { fixture, root: fixture.nativeElement as HTMLElement, navigation };
}

function signOutButton(root: HTMLElement): HTMLButtonElement {
  return Array.from(root.querySelectorAll('button')).find(
    (b) => b.textContent?.trim() === 'Sign out',
  )!;
}

describe('LogoutPage', () => {
  it('asks first and ends nothing on load', async () => {
    const logout = vi.fn();
    const { root } = await render({ logout });

    expect(root.querySelector('h1')?.textContent).toBe('Sign out of Heimdall?');
    expect(text(root)).toContain('To stay signed in, close this tab.');
    expect(logout).not.toHaveBeenCalled();
  });

  it('names an app as the asker only when an app asked', async () => {
    const { root } = await render({ logout: vi.fn() }, {});

    expect(text(root)).not.toContain('An app asked');
  });

  it('sends back only the sealed value, then goes where Heimdall says', async () => {
    const logout = vi
      .fn()
      .mockResolvedValue({ redirect_to: 'https://app.example.com/bye?state=s1' });
    const { fixture, root, navigation } = await render({ logout });

    signOutButton(root).click();
    await fixture.whenStable();

    expect(logout).toHaveBeenCalledWith('CfDJ8sealed_value-1', null);
    expect(navigation.assign).toHaveBeenCalledWith('https://app.example.com/bye?state=s1');
  });

  it('sends no value when the address has none or a malformed one', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: '/account/signed-out?logout=done' });
    const { fixture, root, navigation } = await render(
      { logout },
      { logout_request: 'https://evil.example.com/' },
    );

    signOutButton(root).click();
    await fixture.whenStable();

    expect(logout).toHaveBeenCalledWith(null, null);
    expect(navigation.assign).toHaveBeenCalledWith('/account/signed-out?logout=done');
  });

  it('never follows a script address', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: 'javascript:alert(1)' });
    const { fixture, root, navigation } = await render({ logout });

    signOutButton(root).click();
    await fixture.whenStable();

    expect(navigation.assign).toHaveBeenCalledWith('/account/signed-out');
  });

  it('shows a problem and stays when the call fails', async () => {
    const logout = vi.fn().mockRejectedValue(new SessionApiError(0, null, null));
    const { fixture, root, navigation } = await render({ logout });

    signOutButton(root).click();
    await fixture.whenStable();

    expect(text(root)).toContain('Heimdall did not sign you out.');
    expect(navigation.assign).not.toHaveBeenCalled();
    expect(signOutButton(root).getAttribute('aria-disabled')).toBe('false');
  });

  it('sends one request for a double click', async () => {
    let finish: (value: { redirect_to: string }) => void = () => undefined;
    const logout = vi.fn().mockReturnValue(new Promise((resolve) => (finish = resolve)));
    const { fixture, root } = await render({ logout });

    signOutButton(root).click();
    signOutButton(root).click();
    finish({ redirect_to: '/account/signed-out?logout=done' });
    await fixture.whenStable();

    expect(logout).toHaveBeenCalledTimes(1);
  });

  it('returns to the account picker with the request after a sign-out from the picker (#140)', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: '/account/signed-out?logout=done' });
    const { fixture, root, navigation } = await render({ logout }, { request_id: REQUEST_ID });
    expect(root.querySelector<HTMLAnchorElement>('a.hd-link')?.getAttribute('href')).toBe(
      `/account/select-account?request_id=${REQUEST_ID}`,
    );

    signOutButton(root).click();
    await fixture.whenStable();

    expect(navigation.assign).toHaveBeenCalledWith(
      `/account/select-account?request_id=${REQUEST_ID}`,
    );
  });

  it('ignores a request_id when an app asked for the sign-out', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: 'https://app.example.com/bye' });
    const { fixture, root, navigation } = await render(
      { logout },
      { logout_request: 'CfDJ8sealed_value-1', request_id: REQUEST_ID },
    );
    expect(root.querySelector('a.hd-link')).toBeNull();

    signOutButton(root).click();
    await fixture.whenStable();

    expect(navigation.assign).toHaveBeenCalledWith('https://app.example.com/bye');
  });

  const two = () =>
    vi.fn().mockResolvedValue({
      accounts: [
        { sid: 'sid-a', email: 'alice@acme.localhost', state: 'signed_in' },
        { sid: 'sid-b', email: 'bob@acme.localhost', state: 'signed_in' },
        { sid: 'sid-c', email: 'gone@acme.localhost', state: 'signed_out' },
      ],
    });

  it('lets the user end one of several accounts', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: '/account/signed-out?logout=done' });
    const { fixture, root } = await render({ logout, accounts: two() });
    expect(text(root)).not.toContain('gone@acme.localhost');

    root.querySelector<HTMLButtonElement>('[aria-label="Sign out bob@acme.localhost"]')!.click();
    await fixture.whenStable();

    expect(logout).toHaveBeenCalledWith('CfDJ8sealed_value-1', 'sid-b');
  });

  it('lets the user end every account', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: '/account/signed-out?logout=done' });
    const { fixture, root } = await render({ logout, accounts: two() });

    Array.from(root.querySelectorAll('button'))
      .find((b) => b.textContent?.trim() === 'Sign out of all')!
      .click();
    await fixture.whenStable();

    expect(logout).toHaveBeenCalledWith('CfDJ8sealed_value-1', null);
  });

  it('can still sign out of everything when the account list fails', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: '/account/signed-out?logout=done' });
    const accounts = vi.fn().mockRejectedValue(new SessionApiError(0, null, null));
    const { fixture, root } = await render({ logout, accounts });

    Array.from(root.querySelectorAll('button'))
      .find((b) => b.textContent?.trim() === 'Sign out of all accounts')!
      .click();
    await fixture.whenStable();

    expect(logout).toHaveBeenCalledWith('CfDJ8sealed_value-1', null);
  });

  it('stays and says so while another account is signed in', async () => {
    const logout = vi.fn().mockResolvedValue({ redirect_to: '/account/signed-out?logout=done' });
    const accounts = two();
    const { fixture, root, navigation } = await render({ logout, accounts });

    root.querySelector<HTMLButtonElement>('[aria-label="Sign out bob@acme.localhost"]')!.click();
    await fixture.whenStable();

    expect(navigation.assign).not.toHaveBeenCalled();
    expect(accounts).toHaveBeenCalledTimes(2);
    expect(root.querySelector('[role=status]')?.textContent).toContain(
      'bob@acme.localhost is signed out.',
    );
  });
});
