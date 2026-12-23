import { TestBed } from '@angular/core/testing';
import { AccountPasskeys, SessionApi, SessionApiError } from '../session/session-api';
import { WebAuthn } from '../session/webauthn';
import { BrowserNavigation } from '../session/flow';
import { fakeNavigation, text } from '../testing';
import { PasskeysPage } from './passkeys-page';

const ALICE: AccountPasskeys = {
  sid: 'AliceSid00000000000000',
  email: 'alice@example.com',
  passkeys: [{ id: 'p1', name: '<b>Laptop</b>', created_at: 1_798_000_000, last_used_at: null }],
};

async function render(api: Partial<SessionApi>, webAuthn: Partial<WebAuthn> = {}) {
  TestBed.configureTestingModule({
    providers: [
      { provide: SessionApi, useValue: api },
      { provide: WebAuthn, useValue: { supported: () => true, ...webAuthn } },
      { provide: BrowserNavigation, useValue: fakeNavigation() },
    ],
  });
  const fixture = TestBed.createComponent(PasskeysPage);
  await vi.waitFor(async () => {
    await fixture.whenStable();
    expect(text(fixture.nativeElement)).not.toContain('Loading.');
  });
  const root = fixture.nativeElement as HTMLElement;
  const settled = (expected: string) =>
    vi.waitFor(async () => {
      await fixture.whenStable();
      expect(text(root)).toContain(expected);
    });
  return { root, settled };
}

function submitName(root: HTMLElement, name: string): void {
  (root.querySelector('input[maxlength]') as HTMLInputElement).value = name;
  (root.querySelector('button[type=submit]') as HTMLButtonElement).click();
}

describe('PasskeysPage', () => {
  it('shows a passkey name as text, with a labeled remove button', async () => {
    const { root } = await render({ passkeys: vi.fn().mockResolvedValue({ accounts: [ALICE] }) });

    expect(root.querySelector('b')).toBeNull();
    expect(text(root)).toContain('Not used yet.');
    expect(root.querySelector('button.remove')?.getAttribute('aria-label')).toBe(
      'Remove <b>Laptop</b>',
    );
  });

  it('adds with the answer of the browser and the trimmed name', async () => {
    const addPasskey = vi.fn().mockResolvedValue(undefined);
    const { root, settled } = await render(
      {
        passkeys: vi.fn().mockResolvedValue({ accounts: [ALICE] }),
        passkeyOptions: vi.fn().mockResolvedValue({ challenge_id: 'c1', options: {} }),
        addPasskey,
      },
      { create: vi.fn().mockResolvedValue('credential') },
    );

    submitName(root, ' Phone ');

    await settled('Passkey added.');
    expect(addPasskey).toHaveBeenCalledWith(ALICE.sid, 'c1', 'Phone', 'credential');
  });

  it('says that the device already has a passkey', async () => {
    const { root, settled } = await render(
      {
        passkeys: vi.fn().mockResolvedValue({ accounts: [ALICE] }),
        passkeyOptions: vi.fn().mockResolvedValue({ challenge_id: 'c1', options: {} }),
      },
      { create: vi.fn().mockRejectedValue(new DOMException('', 'InvalidStateError')) },
    );

    submitName(root, 'Again');

    await settled('This device already has a passkey for this account.');
  });

  it('asks for the password when the sign-in is not recent, then signs that account in', async () => {
    const login = vi.fn().mockResolvedValue(undefined);
    const { root, settled } = await render({
      passkeys: vi.fn().mockResolvedValue({ accounts: [ALICE] }),
      removePasskey: vi
        .fn()
        .mockRejectedValue(new SessionApiError(403, 'reauthentication_required', null)),
      login,
    });

    (root.querySelector('button.remove') as HTMLButtonElement).click();
    await settled('Enter the password of alice@example.com');
    const password = root.querySelector('#password') as HTMLInputElement;
    password.value = 'secret';
    password.dispatchEvent(new Event('input'));
    (root.querySelector('button[type=submit]') as HTMLButtonElement).click();

    await settled('Confirmed.');
    expect(login).toHaveBeenCalledWith('alice@example.com', 'secret');
  });
});
