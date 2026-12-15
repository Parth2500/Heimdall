import { ComponentFixture, TestBed } from '@angular/core/testing';
import { Accounts, SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { REQUEST_ID, fakeNavigation, routeWith, text } from '../testing';
import { LoginPage, isRefusal, messageFor } from './login-page';

const NO_ACCOUNTS: Accounts = {
  accounts: [],
  can_add: true,
  client_name: null,
  login_hint: null,
  sign_in_sid: null,
};

const ALICE = { sid: 'sid-a', email: 'alice@acme.localhost', state: 'signed_in' } as const;

async function render(
  query: Record<string, string>,
  login = vi.fn(),
  accounts: Partial<Accounts> = {},
  state: Record<string, unknown> = {},
) {
  history.replaceState(state, '');
  const navigation = fakeNavigation();
  TestBed.configureTestingModule({
    providers: [
      routeWith(query),
      {
        provide: SessionApi,
        useValue: { login, accounts: vi.fn().mockResolvedValue({ ...NO_ACCOUNTS, ...accounts }) },
      },
      { provide: BrowserNavigation, useValue: navigation },
    ],
  });
  const fixture = TestBed.createComponent(LoginPage);
  await fixture.whenStable();
  return { fixture, root: fixture.nativeElement as HTMLElement, navigation, login };
}

function type(root: HTMLElement, id: string, value: string) {
  const input = root.querySelector<HTMLInputElement>(`#${id}`)!;
  input.value = value;
  input.dispatchEvent(new Event('input'));
}

async function send(fixture: ComponentFixture<LoginPage>) {
  (fixture.nativeElement as HTMLElement).querySelector('form')!.dispatchEvent(new Event('submit'));
  await fixture.whenStable();
}

/** Takes the email step, then types the password. */
async function fill(fixture: ComponentFixture<LoginPage>, email: string, password: string) {
  const root = fixture.nativeElement as HTMLElement;
  type(root, 'email', email);
  await send(fixture);
  type(root, 'password', password);
}

const heading = (root: HTMLElement) => root.querySelector('h1')?.textContent?.trim();

describe('LoginPage', () => {
  it('links to sign-up only when the tenant allows it, and to reset on the password step', async () => {
    const open = await render({ request_id: REQUEST_ID }, vi.fn(), { can_register: true });
    const signUp = open.root.querySelector<HTMLAnchorElement>('a[href^="/account/signup"]');
    expect(signUp?.getAttribute('href')).toBe(`/account/signup?request_id=${REQUEST_ID}`);
    expect(open.root.querySelector('a[href^="/account/reset"]')).toBeNull();
    await fill(open.fixture, 'alice@acme.localhost', '');
    expect(open.root.querySelector('a[href^="/account/reset"]')?.getAttribute('href')).toBe(
      `/account/reset?request_id=${REQUEST_ID}`,
    );
    expect(open.root.querySelector('a[href^="/account/signup"]')).toBeNull();
  });

  it('shows no sign-up link when the tenant closed sign-up', async () => {
    TestBed.resetTestingModule();
    const { root } = await render({ request_id: REQUEST_ID }, vi.fn(), { can_register: false });

    expect(root.querySelector('a[href^="/account/signup"]')).toBeNull();
  });

  it('shows no form without a valid request_id', async () => {
    const { root } = await render({ request_id: 'https://evil.example' });

    expect(root.querySelector('form')).toBeNull();
    expect(text(root)).toContain('No sign-in in progress');
  });

  it('shows the host and the address bar check', async () => {
    const { root } = await render({ request_id: REQUEST_ID });

    const host = root.querySelector('.host')!;
    expect(host.textContent).toContain('You are on');
    expect(host.querySelector('.host__name')?.textContent).toBe('acme.localhost:7200');
    expect(host.textContent).toContain('Check that your address bar shows the same host.');
  });

  it('shows the password with an eye toggle inside the field', async () => {
    const { fixture, root } = await render({ request_id: REQUEST_ID });
    await fill(fixture, 'alice@acme.localhost', '');
    const toggle = root.querySelector<HTMLButtonElement>('.hd-input-toggle')!;
    expect(toggle.getAttribute('aria-label')).toBe('Show password');
    expect(toggle.getAttribute('aria-pressed')).toBe('false');

    toggle.click();
    await fixture.whenStable();

    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    expect(root.querySelector('#password')?.getAttribute('type')).toBe('text');
  });

  it('asks for the email first, then for the password, without a call in between', async () => {
    const { fixture, root, login } = await render({ request_id: REQUEST_ID });
    expect(heading(root)).toBe('Sign in');
    expect(root.querySelector('#password')).toBeNull();

    type(root, 'email', 'alice@acme.localhost');
    await send(fixture);

    expect(heading(root)).toBe('Enter your password');
    expect(root.querySelector('#password')).not.toBeNull();
    expect(root.querySelector<HTMLInputElement>('input[autocomplete=username]')!.value).toBe(
      'alice@acme.localhost',
    );
    expect(login).not.toHaveBeenCalled();
  });

  it('asks for the email when the email step is empty', async () => {
    const { fixture, root } = await render({ request_id: REQUEST_ID });

    await send(fixture);

    expect(root.querySelector('[role=alert]')?.textContent).toContain('Enter your email address.');
    expect(root.querySelector('#email')?.getAttribute('aria-invalid')).toBe('true');
    // A missing field is not a refusal: Heimdall did not answer anything yet.
    expect(root.querySelector('hd-card')?.getAttribute('data-state')).toBe('idle');
  });

  it('fills the email from login_hint and names the client', async () => {
    const { root } = await render({ request_id: REQUEST_ID }, vi.fn(), {
      login_hint: 'alice@acme.localhost',
      client_name: 'Huginn',
    });

    expect(root.querySelector<HTMLInputElement>('#email')!.value).toBe('alice@acme.localhost');
    expect(text(root)).toContain('to continue to Huginn');
  });

  it('asks a signed-in account that the request names to confirm with its password', async () => {
    const { root } = await render({ request_id: REQUEST_ID }, vi.fn(), {
      accounts: [ALICE],
      sign_in_sid: 'sid-a',
    });

    expect(heading(root)).toBe('Confirm it is you');
    expect(root.querySelector('#email')).toBeNull();
    expect(text(root)).toContain('alice@acme.localhost');
    expect(root.querySelector('a.hd-link')?.getAttribute('href')).toBe(
      `/account/select-account?request_id=${REQUEST_ID}`,
    );
  });

  it('opens the password step for the email that the picker passed', async () => {
    const { root } = await render(
      { request_id: REQUEST_ID },
      vi.fn(),
      {},
      { email: 'bob@acme.localhost' },
    );

    expect(heading(root)).toBe('Enter your password');
    expect(text(root)).toContain('bob@acme.localhost');
  });

  it('starts empty for another account, also when the request names one', async () => {
    const { root } = await render(
      { request_id: REQUEST_ID },
      vi.fn(),
      { accounts: [ALICE], sign_in_sid: 'sid-a', login_hint: 'alice@acme.localhost' },
      { another: true },
    );

    expect(heading(root)).toBe('Sign in');
    expect(root.querySelector<HTMLInputElement>('#email')!.value).toBe('');
  });

  it('sends the browser only to the resume path after sign-in', async () => {
    const { fixture, root, navigation, login } = await render(
      { request_id: REQUEST_ID, return_to: 'https://evil.example' },
      vi.fn().mockResolvedValue(undefined),
    );
    await fill(fixture, ' alice@acme.localhost ', 'correct horse');

    await send(fixture);

    expect(login).toHaveBeenCalledWith('alice@acme.localhost', 'correct horse');
    expect(navigation.assign).toHaveBeenCalledWith(
      `/oauth/v1/authorize/resume?request_id=${REQUEST_ID}`,
    );
    expect(root.querySelector('hd-card')?.getAttribute('data-state')).toBe('crossing');
  });

  it('shows one generic text for wrong credentials and clears the password', async () => {
    const { fixture, root } = await render(
      { request_id: REQUEST_ID },
      vi.fn().mockRejectedValue(new SessionApiError(401, 'invalid_credentials', null)),
    );
    await fill(fixture, 'alice@acme.localhost', 'wrong');

    await send(fixture);

    expect(root.querySelector('[role=alert]')?.textContent).toContain(
      'The email or the password is not correct.',
    );
    expect(root.querySelector<HTMLInputElement>('#password')!.value).toBe('');
    expect(root.querySelector('hd-card')?.getAttribute('data-state')).toBe('refused');
  });

  it('shows no guard fire when Heimdall did not answer', async () => {
    const { fixture, root } = await render(
      { request_id: REQUEST_ID },
      vi.fn().mockRejectedValue(new SessionApiError(0, null, null)),
    );
    await fill(fixture, 'alice@acme.localhost', 'secret');

    await send(fixture);

    expect(root.querySelector('[role=alert]')).not.toBeNull();
    expect(root.querySelector('hd-card')?.getAttribute('data-state')).toBe('idle');
  });
});

describe('isRefusal', () => {
  it('is true only for wrong credentials and the throttle', () => {
    expect(isRefusal(new SessionApiError(401, null, null))).toBe(true);
    expect(isRefusal(new SessionApiError(429, null, 30))).toBe(true);
    expect(isRefusal(new SessionApiError(503, null, null))).toBe(false);
    expect(isRefusal(new SessionApiError(0, null, null))).toBe(false);
    expect(isRefusal(new Error('network'))).toBe(false);
  });
});

describe('messageFor', () => {
  it('says that the account list is full', () => {
    const full = new SessionApiError(409, 'session_limit', null);

    expect(messageFor(full)).toContain('five signed-in accounts');
    expect(isRefusal(full)).toBe(false);
  });

  it('names the wait from Retry-After and never says locked', () => {
    const message = messageFor(new SessionApiError(429, null, 30));

    expect(message).toBe('Too many attempts from this network. Try again in 30 seconds.');
    expect(message.toLowerCase()).not.toContain('lock');
  });

  it('has a text for a busy server and for no answer', () => {
    expect(messageFor(new SessionApiError(503, 'temporarily_unavailable', null))).toContain('busy');
    expect(messageFor(new Error('offline'))).toContain('did not answer');
  });
});
