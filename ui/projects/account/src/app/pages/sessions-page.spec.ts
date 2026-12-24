import { TestBed } from '@angular/core/testing';
import { AccountSessions, SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { fakeNavigation, text } from '../testing';
import { SessionsPage } from './sessions-page';

const HERE = {
  sid: 'AliceSid00000000000000',
  current: true,
  device: 'Firefox on Linux',
  method: 'password',
  auth_time: 1_798_000_000,
  last_seen_at: 1_798_000_000,
} as const;
const PHONE = {
  ...HERE,
  sid: 'PhoneSid00000000000000',
  current: false,
  device: 'Safari on iPhone',
  method: 'passkey',
} as const;
const ALICE: AccountSessions = {
  sid: HERE.sid,
  email: 'alice@example.com',
  sessions: [HERE, PHONE],
  apps_from_earlier_sign_ins: 0,
};
const ALONE: AccountSessions = { ...ALICE, sessions: [HERE] };

function answers(...lists: (readonly AccountSessions[])[]) {
  const sessions = vi.fn();
  lists.forEach((accounts) => sessions.mockResolvedValueOnce({ accounts }));
  return sessions;
}

async function render(api: Partial<SessionApi>) {
  TestBed.configureTestingModule({
    providers: [
      { provide: SessionApi, useValue: api },
      { provide: BrowserNavigation, useValue: fakeNavigation() },
    ],
  });
  const fixture = TestBed.createComponent(SessionsPage);
  document.body.append(fixture.nativeElement);
  const root = fixture.nativeElement as HTMLElement;
  await vi.waitFor(async () => {
    await fixture.whenStable();
    expect(text(root)).not.toContain('Loading.');
  });
  const settled = (expected: string) =>
    vi.waitFor(async () => {
      await fixture.whenStable();
      expect(text(root)).toContain(expected);
    });
  const click = (selector: string) => (root.querySelector(selector) as HTMLButtonElement).click();
  return { root, settled, click };
}

describe('SessionsPage', () => {
  it('lists each device, and offers no sign-out for this one', async () => {
    const { root } = await render({
      sessions: answers([
        { ...ALICE, sessions: [HERE, PHONE, { ...PHONE, sid: 'x', device: null }] },
      ]),
    });

    const rows = Array.from(root.querySelectorAll('li')).map((row) => text(row as HTMLElement));
    expect(rows[0]).toMatch(/^Firefox on Linux This device\. Signed in .* with a password\.$/);
    expect(rows[1]).toMatch(/^Safari on iPhone Last active .* with a passkey\. Sign out$/);
    expect(rows[2]).toContain('Unknown browser');
    const labels = Array.from(root.querySelectorAll('.end')).map((b) =>
      b.getAttribute('aria-label'),
    );
    expect(labels).toEqual(['Sign out Safari on iPhone', 'Sign out Unknown browser']);
  });

  it('ends one session, reads the list again, and moves the focus to the result', async () => {
    const endSession = vi.fn().mockResolvedValue(undefined);
    const { root, settled, click } = await render({
      sessions: answers([ALICE], [ALONE]),
      endSession,
    });

    click('.end');

    await settled('Safari on iPhone is signed out.');
    expect(endSession).toHaveBeenCalledWith(HERE.sid, PHONE.sid);
    await vi.waitFor(() => {
      expect(root.querySelectorAll('li').length).toBe(1);
      expect(document.activeElement?.getAttribute('role')).toBe('status');
    });
  });

  it('keeps this browser for "all other sessions", and ends it for "everywhere"', async () => {
    const endAllSessions = vi.fn().mockResolvedValue(undefined);
    const { root, settled, click } = await render({
      sessions: answers([ALICE], [ALONE], []),
      endAllSessions,
    });

    click('.others');
    await settled('alice@example.com is signed out of all other sessions.');
    await vi.waitFor(() => expect(root.querySelector('.others')).toBeNull());
    expect(endAllSessions).toHaveBeenLastCalledWith(HERE.sid, true);

    await vi.waitFor(() =>
      expect(root.querySelector('.everywhere')?.getAttribute('aria-disabled')).toBe('false'),
    );
    click('.everywhere');
    await settled('alice@example.com is signed out everywhere.');
    await settled('No account is signed in on this browser.');
    expect(endAllSessions).toHaveBeenLastCalledWith(HERE.sid, false);
  });

  it('tells about the apps of earlier sign-ins, and offers to end them', async () => {
    const { root } = await render({
      sessions: answers([{ ...ALONE, apps_from_earlier_sign_ins: 2 }]),
    });

    expect(text(root)).toContain('Apps still have access from 2 earlier sign-ins');
    expect(root.querySelector('.others')).not.toBeNull();
  });

  it('names the account in each button only when the browser holds several', async () => {
    const bob = { ...ALONE, sid: 'BobSid0000000000000000', email: 'bob@example.com' };
    const { root } = await render({ sessions: answers([ALONE, bob]) });

    const labels = Array.from(root.querySelectorAll('.everywhere')).map((b) =>
      b.getAttribute('aria-label'),
    );
    expect(labels).toEqual([
      'Sign out everywhere for alice@example.com',
      'Sign out everywhere for bob@example.com',
    ]);
  });

  it('shows a problem and the new list when a sign-out fails', async () => {
    const { root, settled, click } = await render({
      sessions: answers([ALICE], [ALONE]),
      endSession: vi.fn().mockRejectedValue(new SessionApiError(400, 'invalid_request', null)),
    });

    click('.end');

    await settled('Heimdall did not sign out that session.');
    expect(root.querySelectorAll('li').length).toBe(1);
    expect(text(root)).not.toContain('is signed out.');
  });

  it('offers a retry when the list fails, and clears the problem after it', async () => {
    const sessions = vi
      .fn()
      .mockRejectedValueOnce(new SessionApiError(500, null, null))
      .mockResolvedValue({ accounts: [ALICE] });
    const { root, settled, click } = await render({ sessions });
    expect(text(root)).toContain('Heimdall could not read your sessions.');

    click('.hd-button--block');

    await settled('Safari on iPhone');
    expect(root.querySelector('[role=alert]')).toBeNull();
  });
});
