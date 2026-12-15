import { ComponentFixture, TestBed } from '@angular/core/testing';
import { SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { REQUEST_ID, fakeNavigation, routeWith, text } from '../testing';
import { ChallengePage, characterCount, maskEmail, messageFor, Purpose } from './challenge-page';

function api(overrides: Record<string, unknown> = {}) {
  return {
    signUp: vi.fn().mockResolvedValue(undefined),
    reset: vi.fn().mockResolvedValue(undefined),
    challengeCode: vi.fn().mockResolvedValue(undefined),
    challengePassword: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

async function render(
  purpose: Purpose,
  session = api(),
  query: Record<string, string> = { request_id: REQUEST_ID },
) {
  const navigation = fakeNavigation();
  TestBed.configureTestingModule({
    providers: [
      routeWith(query, { purpose }),
      { provide: SessionApi, useValue: session },
      { provide: BrowserNavigation, useValue: navigation },
    ],
  });
  const fixture = TestBed.createComponent(ChallengePage);
  await fixture.whenStable();
  return { fixture, root: fixture.nativeElement as HTMLElement, navigation, session };
}

function type(root: HTMLElement, id: string, value: string) {
  const input = root.querySelector<HTMLInputElement>(`#${id}`)!;
  input.value = value;
  input.dispatchEvent(new Event('input'));
}

async function send(fixture: ComponentFixture<ChallengePage>) {
  (fixture.nativeElement as HTMLElement).querySelector('form')!.dispatchEvent(new Event('submit'));
  await fixture.whenStable();
}

const heading = (root: HTMLElement) => root.querySelector('h1')?.textContent?.trim();

/** Takes the sign-up through its first two steps. */
async function toPassword(fixture: ComponentFixture<ChallengePage>, root: HTMLElement) {
  type(root, 'name', 'Ada Lovelace');
  type(root, 'email', 'ada@acme.test');
  await send(fixture);
  type(root, 'code', '481290');
  await send(fixture);
}

describe('ChallengePage', () => {
  afterEach(() => vi.useRealTimers());

  it('shows no form without a valid request_id', async () => {
    const { root } = await render('signup', api(), { request_id: 'https://evil.example' });

    expect(root.querySelector('form')).toBeNull();
    expect(text(root)).toContain('No sign-in in progress');
  });

  it('asks for a name and an email at sign-up, with the three steps', async () => {
    const { root } = await render('signup');

    expect(heading(root)).toBe('Create your account');
    expect(root.querySelector('#name')).not.toBeNull();
    expect(root.querySelector('#email')).not.toBeNull();
    expect(root.querySelector('[aria-current="step"]')?.textContent).toContain('Details');
    expect(root.querySelector('#terms')).toBeNull();
  });

  it('asks for the email only at reset, with no step list', async () => {
    const { root } = await render('reset');

    expect(heading(root)).toBe('Reset your password');
    expect(root.querySelector('#name')).toBeNull();
    expect(root.querySelector('.hd-steps')).toBeNull();
    expect(root.querySelector('a.hd-link')?.getAttribute('href')).toBe(
      `/account/login?request_id=${REQUEST_ID}`,
    );
  });

  it('names each missing field and starts nothing', async () => {
    const { fixture, root, session } = await render('signup');

    await send(fixture);
    expect(text(root)).toContain('Enter your name.');
    type(root, 'name', 'Ada');
    await send(fixture);
    expect(text(root)).toContain('Enter your email address.');
    expect(session.signUp).not.toHaveBeenCalled();
  });

  it('starts a sign-up with the stored request and moves to the code', async () => {
    const { fixture, root, session } = await render('signup');

    type(root, 'name', ' Ada Lovelace ');
    type(root, 'email', ' ada@acme.test ');
    await send(fixture);

    expect(session.signUp).toHaveBeenCalledWith('Ada Lovelace', 'ada@acme.test', REQUEST_ID);
    expect(heading(root)).toBe('Check your email');
    expect(text(root)).toContain('a•••@acme.test');
    expect(root.querySelector('#code')?.getAttribute('autocomplete')).toBe('one-time-code');
  });

  it('starts a reset and says the same for every address', async () => {
    const { fixture, root, session } = await render('reset');

    type(root, 'email', 'nobody@acme.test');
    await send(fixture);

    expect(session.reset).toHaveBeenCalledWith('nobody@acme.test', REQUEST_ID);
    expect(heading(root)).toBe('Check your email');
  });

  it('keeps only digits of a pasted code and needs six', async () => {
    const { fixture, root, session } = await render('reset');
    type(root, 'email', 'ada@acme.test');
    await send(fixture);

    type(root, 'code', '481 29');
    await send(fixture);
    expect(session.challengeCode).not.toHaveBeenCalled();
    expect(text(root)).toContain('Enter the 6-digit code.');

    type(root, 'code', '481 290 77');
    await send(fixture);
    expect(session.challengeCode).toHaveBeenCalledWith('481290');
  });

  it('says one thing for a wrong, expired, or used-up code and clears the field', async () => {
    const challengeCode = vi
      .fn()
      .mockRejectedValue(new SessionApiError(400, 'invalid_request', null));
    const { fixture, root } = await render('signup', api({ challengeCode }));
    type(root, 'name', 'Ada');
    type(root, 'email', 'ada@acme.test');
    await send(fixture);

    type(root, 'code', '000000');
    await send(fixture);

    expect(text(root)).toContain('The code is not correct, or it has expired.');
    expect(root.querySelector<HTMLInputElement>('#code')!.value).toBe('');
    expect(root.querySelector('#code')?.getAttribute('aria-invalid')).toBe('true');
  });

  it('counts characters as the server does and lists the rules', async () => {
    const { fixture, root } = await render('signup');
    await toPassword(fixture, root);

    type(root, 'password', 'correct horse');
    fixture.detectChanges();

    expect(heading(root)).toBe('Set a password');
    expect(text(root)).toContain('13 / 128');
    expect(text(root)).toContain('12 or more characters (done)');
    expect(text(root)).toContain('Not in a known data breach');
    expect(root.querySelector('#password')?.getAttribute('autocomplete')).toBe('new-password');
    expect(root.querySelector('input[type="checkbox"]')).toBeNull();
  });

  it('refuses a short password before it calls Heimdall', async () => {
    const { fixture, root, session } = await render('signup');
    await toPassword(fixture, root);

    type(root, 'password', 'short');
    await send(fixture);

    expect(text(root)).toContain('The password must have at least 12 characters.');
    expect(session.challengePassword).not.toHaveBeenCalled();
  });

  it('crosses back to the stored request after the password is saved', async () => {
    const { fixture, root, navigation, session } = await render('signup');
    await toPassword(fixture, root);

    type(root, 'password', 'correct horse battery staple');
    await send(fixture);

    expect(session.challengePassword).toHaveBeenCalledWith('correct horse battery staple');
    expect(navigation.assign).toHaveBeenCalledWith(
      `/oauth/v1/authorize/resume?request_id=${REQUEST_ID}`,
    );
  });

  it('refuses a breached password, clears it, and stays on the step', async () => {
    const challengePassword = vi
      .fn()
      .mockRejectedValue(new SessionApiError(400, 'breached_password', null));
    const { fixture, root, navigation } = await render('reset', api({ challengePassword }));
    type(root, 'email', 'ada@acme.test');
    await send(fixture);
    type(root, 'code', '481290');
    await send(fixture);

    type(root, 'password', 'correct horse battery staple');
    await send(fixture);

    expect(text(root)).toContain('This password appears in a known data breach.');
    expect(heading(root)).toBe('Choose a new password');
    expect(root.querySelector<HTMLInputElement>('#password')!.value).toBe('');
    expect(navigation.assign).not.toHaveBeenCalled();
  });

  it('goes back to the first step when the challenge is gone', async () => {
    const challengePassword = vi
      .fn()
      .mockRejectedValue(new SessionApiError(400, 'invalid_request', null));
    const { fixture, root } = await render('signup', api({ challengePassword }));
    await toPassword(fixture, root);

    type(root, 'password', 'correct horse battery staple');
    await send(fixture);

    expect(heading(root)).toBe('Create your account');
    expect(text(root)).toContain('This request has expired. Start again.');
  });

  it('lets the user send a new code only after a minute', async () => {
    const { fixture, root, session } = await render('reset');
    type(root, 'email', 'ada@acme.test');
    vi.useFakeTimers();
    // The running countdown keeps the fixture busy, so the test moves the fake clock and does not wait for it.
    root.querySelector('form')!.dispatchEvent(new Event('submit'));
    await vi.advanceTimersByTimeAsync(0);
    fixture.detectChanges();

    expect(text(root)).toContain('Send a new code in 1:00');
    expect(root.querySelectorAll('button.hd-link').length).toBe(1);

    await vi.advanceTimersByTimeAsync(60_000);
    fixture.detectChanges();
    expect(text(root)).not.toContain('Send a new code in');
    [...root.querySelectorAll<HTMLButtonElement>('button.hd-link')]
      .find((b) => b.textContent?.includes('Send a new code'))!
      .click();
    await vi.advanceTimersByTimeAsync(0);

    expect(session.reset).toHaveBeenCalledTimes(2);
  });

  it('goes back to the details with another email', async () => {
    const { fixture, root } = await render('reset');
    type(root, 'email', 'ada@acme.test');
    await send(fixture);

    [...root.querySelectorAll<HTMLButtonElement>('button.hd-link')]
      .find((b) => b.textContent?.includes('another email'))!
      .click();
    fixture.detectChanges();

    expect(heading(root)).toBe('Reset your password');
  });
});

describe('helpers', () => {
  it('masks the local part of an email', () => {
    expect(maskEmail('parth@acme.test')).toBe('p•••@acme.test');
    expect(maskEmail('nope')).toBe('nope');
  });

  it('counts an emoji and an accented letter once', () => {
    expect(characterCount('a👍é')).toBe(3);
  });

  it('has one text for each failure', () => {
    expect(messageFor(new SessionApiError(403, 'registration_closed', null), 'start')).toContain(
      'does not accept new accounts',
    );
    expect(messageFor(new SessionApiError(429, null, 30), 'start')).toContain('30 seconds');
    expect(
      messageFor(new SessionApiError(503, 'temporarily_unavailable', null), 'password'),
    ).toContain('could not check the password');
    expect(messageFor(new SessionApiError(409, 'session_limit', null), 'password')).toContain(
      'five signed-in accounts',
    );
    expect(messageFor(new SessionApiError(0, null, null), 'code')).toContain('did not answer');
  });
});
