import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { Accounts, SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { REQUEST_ID, fakeNavigation, routeWith, text } from '../testing';
import { SelectAccountPage } from './select-account-page';

const LIST: Accounts = {
  accounts: [
    { sid: 'sid-a', email: 'alice@acme.localhost', state: 'signed_in' },
    { sid: 'sid-b', email: 'bob@acme.localhost', state: 'signed_out' },
  ],
  can_add: true,
  client_name: 'Huginn',
  login_hint: null,
  sign_in_sid: null,
};

async function render(
  api: Partial<SessionApi> = {},
  query: Record<string, string> = { request_id: REQUEST_ID },
) {
  const navigation = fakeNavigation();
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      routeWith(query),
      {
        provide: SessionApi,
        useValue: { accounts: vi.fn().mockResolvedValue(LIST), ...api },
      },
      { provide: BrowserNavigation, useValue: navigation },
    ],
  });
  const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
  const fixture = TestBed.createComponent(SelectAccountPage);
  await fixture.whenStable();
  const root = fixture.nativeElement as HTMLElement;
  const click = async (label: string) => {
    Array.from(root.querySelectorAll('button'))
      .find((b) => (b.getAttribute('aria-label') ?? b.textContent ?? '').trim().startsWith(label))!
      .click();
    await fixture.whenStable();
  };
  return { root, navigation, navigate, click };
}

const toLogin = (state: object) => [['/login'], { queryParams: { request_id: REQUEST_ID }, state }];

describe('SelectAccountPage', () => {
  it('keeps the request in the sign-out link (#140)', async () => {
    const { root } = await render();

    const link = Array.from(root.querySelectorAll('a')).find(
      (a) => a.textContent?.trim() === 'Sign out',
    );
    expect(link?.getAttribute('href')).toBe(`/account/logout?request_id=${REQUEST_ID}`);
  });

  it('lists each account with its state and names the client', async () => {
    const { root } = await render();

    expect(root.querySelector('h1')?.textContent?.trim()).toBe('Choose an account');
    expect(text(root)).toContain('to continue to Huginn');
    expect(text(root)).toContain('alice@acme.localhost Signed in');
    expect(text(root)).toContain('bob@acme.localhost Signed out');
    expect(root.querySelector('button button')).toBeNull();
  });

  it('selects a signed-in account, then goes to the resume path', async () => {
    const select = vi.fn().mockResolvedValue(undefined);
    const { click, navigation } = await render({ select });

    await click('alice@acme.localhost');

    expect(select).toHaveBeenCalledWith(REQUEST_ID, 'sid-a');
    expect(navigation.assign).toHaveBeenCalledWith(
      `/oauth/v1/authorize/resume?request_id=${REQUEST_ID}`,
    );
  });

  it('sends a signed-out account to its password step without a select', async () => {
    const select = vi.fn();
    const { click, navigate } = await render({ select });

    await click('bob@acme.localhost');

    expect(select).not.toHaveBeenCalled();
    expect(navigate.mock.calls[0]).toEqual(toLogin({ email: 'bob@acme.localhost' }));
  });

  it('forgets a signed-out account and reads the list again', async () => {
    const forget = vi.fn().mockResolvedValue(undefined);
    const accounts = vi.fn().mockResolvedValue(LIST);
    const { root, click } = await render({ forget, accounts });
    expect(root.querySelector('[aria-label="Forget alice@acme.localhost"]')).toBeNull();

    await click('Forget bob@acme.localhost');

    expect(forget).toHaveBeenCalledWith('sid-b');
    expect(accounts).toHaveBeenCalledTimes(2);
  });

  it('adds another account, unless the list is full', async () => {
    const { click, navigate } = await render();
    await click('Use another account');
    expect(navigate.mock.calls[0]).toEqual(toLogin({ another: true }));

    TestBed.resetTestingModule();
    const full = vi.fn().mockResolvedValue({ ...LIST, can_add: false });
    const { root } = await render({ accounts: full });
    expect(text(root)).not.toContain('Use another account');
    expect(text(root)).toContain('Sign out of one to add another');
  });

  it('goes to the sign-in page when the list is empty', async () => {
    const accounts = vi.fn().mockResolvedValue({ ...LIST, accounts: [] });
    const { navigate } = await render({ accounts });

    expect(navigate.mock.calls[0][0]).toEqual(['/login']);
  });

  it('shows a problem when the choice is refused', async () => {
    const select = vi.fn().mockRejectedValue(new SessionApiError(400, 'invalid_request', null));
    const { root, click, navigation } = await render({ select });

    await click('alice@acme.localhost');

    expect(root.querySelector('[role=alert]')?.textContent).toContain('could not use that account');
    expect(navigation.assign).not.toHaveBeenCalled();
  });

  it('drops the problem when the retry works', async () => {
    const accounts = vi
      .fn()
      .mockRejectedValueOnce(new SessionApiError(0, null, null))
      .mockResolvedValue(LIST);
    const { root, click } = await render({ accounts });

    await click('Try again');

    expect(text(root)).toContain('alice@acme.localhost');
    expect(root.querySelector('[role=alert]')).toBeNull();
  });

  it('calls nothing without a valid request_id', async () => {
    const accounts = vi.fn();
    const { root } = await render({ accounts }, {});

    expect(text(root)).toContain('No sign-in in progress');
    expect(accounts).not.toHaveBeenCalled();
  });
});
