import { TestBed } from '@angular/core/testing';
import { Account, SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { fakeNavigation, text } from '../testing';
import { SecurityPage } from './security-page';

const ALICE: Account = { sid: 'AliceSid', email: 'alice@example.com', state: 'signed_in' };
const BOB: Account = { sid: 'BobSid', email: 'bob@example.com', state: 'signed_in' };
const OUT: Account = { sid: 'OutSid', email: 'out@example.com', state: 'signed_out' };
const PASSWORD = 'correct horse battery staple';

function accounts(list: readonly Account[] = [ALICE], canChangeEmail = true) {
  return vi
    .fn()
    .mockResolvedValue({ accounts: list, can_add: true, can_change_email: canChangeEmail });
}

async function render(api: Partial<SessionApi>) {
  TestBed.configureTestingModule({
    providers: [
      { provide: SessionApi, useValue: api },
      { provide: BrowserNavigation, useValue: fakeNavigation() },
    ],
  });
  const fixture = TestBed.createComponent(SecurityPage);
  document.body.append(fixture.nativeElement);
  const root = fixture.nativeElement as HTMLElement;
  const settled = (expected: string) =>
    vi.waitFor(async () => {
      await fixture.whenStable();
      expect(text(root)).toContain(expected);
    });
  await vi.waitFor(async () => {
    await fixture.whenStable();
    expect(text(root)).not.toContain('Loading.');
  });
  const click = async (selector: string) => {
    (root.querySelector(selector) as HTMLButtonElement).click();
    await fixture.whenStable();
  };
  const type = (id: string, value: string) => {
    const input = root.querySelector(`#${id}`) as HTMLInputElement;
    input.value = value;
    input.dispatchEvent(new Event('input'));
  };
  const submit = () => root.querySelector('form')!.dispatchEvent(new Event('submit'));
  return { root, settled, click, type, submit };
}

describe('SecurityPage', () => {
  it('lists only the signed-in accounts, and names the account on each button', async () => {
    const { root } = await render({ accounts: accounts([ALICE, OUT, BOB]) });

    expect(text(root)).not.toContain(OUT.email);
    const labels = Array.from(root.querySelectorAll('section button')).map((b) =>
      b.getAttribute('aria-label'),
    );
    expect(labels).toEqual([
      'Change password of alice@example.com',
      'Change email address of alice@example.com',
      'Change password of bob@example.com',
      'Change email address of bob@example.com',
    ]);
  });

  it('offers no email change when the service cannot send email', async () => {
    const { root } = await render({ accounts: accounts([ALICE], false) });

    expect(root.querySelector('.change-email')).toBeNull();
    expect(root.querySelector('.password')).not.toBeNull();
    expect(text(root)).toContain('this service does not send email');
  });

  it('shows a sentence when nobody is signed in', async () => {
    const { root } = await render({ accounts: accounts([OUT]) });

    expect(text(root)).toContain('No account is signed in on this browser.');
  });

  it('changes the password, reads the accounts again, and keeps no password in the page', async () => {
    const list = accounts();
    const changePassword = vi.fn().mockResolvedValue(undefined);
    const page = await render({ accounts: list, changePassword });

    await page.click('.password');
    page.type('current', 'old password 123');
    page.type('new-password', PASSWORD);
    page.submit();
    await page.settled('Your password is changed.');

    expect(changePassword).toHaveBeenCalledWith(ALICE.sid, 'old password 123', PASSWORD);
    expect(list).toHaveBeenCalledTimes(2);
    await page.click('.password');
    expect((page.root.querySelector('#current') as HTMLInputElement).value).toBe('');
    expect((page.root.querySelector('#new-password') as HTMLInputElement).value).toBe('');
  });

  it('refuses a short password before it calls Heimdall', async () => {
    const changePassword = vi.fn();
    const page = await render({ accounts: accounts(), changePassword });

    await page.click('.password');
    page.type('current', 'old password 123');
    page.type('new-password', 'too short');
    page.submit();
    await page.settled('must have between 12 and 128 characters');

    expect(changePassword).not.toHaveBeenCalled();
  });

  it.each([
    [401, 'invalid_credentials', 'The current password is not correct.', 'current'],
    [400, 'same_password', 'the same as the current one', 'new-password'],
    [400, 'breached_password', 'a known data breach. Choose', 'new-password'],
    [429, null, 'Too many attempts', null],
    [503, 'temporarily_unavailable', 'Heimdall is busy', null],
    [0, null, 'Heimdall did not answer', null],
    [400, 'invalid_request', 'did not make the change', null],
  ])('explains a refused password change (%s %s)', async (status, code, message, field) => {
    const changePassword = vi.fn().mockRejectedValue(new SessionApiError(status, code, null));
    const page = await render({ accounts: accounts(), changePassword });

    await page.click('.password');
    page.type('current', 'old password 123');
    page.type('new-password', PASSWORD);
    page.submit();
    await page.settled(message);

    const invalid = page.root.querySelector('[aria-invalid="true"]');
    expect(invalid?.id ?? null).toBe(field);
  });

  it('changes the email address with the code from the new mailbox', async () => {
    const startEmailChange = vi.fn().mockResolvedValue(undefined);
    const confirmEmailChange = vi.fn().mockResolvedValue(undefined);
    const page = await render({ accounts: accounts(), startEmailChange, confirmEmailChange });

    await page.click('.change-email');
    page.type('new-email', ' new@example.com ');
    page.type('current', PASSWORD);
    page.submit();
    await page.settled('code that we sent to new@example.com');
    page.type('code', '481 290');
    page.submit();
    await page.settled('Your email address is now new@example.com.');

    expect(startEmailChange).toHaveBeenCalledWith(ALICE.sid, PASSWORD, 'new@example.com');
    expect(confirmEmailChange).toHaveBeenCalledWith(ALICE.sid, '481290');
  });

  it('keeps the code form open after a wrong code', async () => {
    const confirmEmailChange = vi
      .fn()
      .mockRejectedValue(new SessionApiError(400, 'invalid_request', null));
    const page = await render({
      accounts: accounts(),
      startEmailChange: vi.fn().mockResolvedValue(undefined),
      confirmEmailChange,
    });

    await page.click('.change-email');
    page.type('new-email', 'new@example.com');
    page.type('current', PASSWORD);
    page.submit();
    await page.settled('code that we sent to');
    page.type('code', '000000');
    page.submit();
    await page.settled('The code is not correct, or it has expired.');

    expect((page.root.querySelector('#code') as HTMLInputElement).value).toBe('');
  });

  it('shows no list when the accounts cannot be read', async () => {
    const page = await render({
      accounts: vi.fn().mockRejectedValue(new SessionApiError(0, null, null)),
    });

    expect(page.root.querySelector('section')).toBeNull();
    expect(text(page.root)).toContain('Heimdall could not read your accounts.');
  });
});
