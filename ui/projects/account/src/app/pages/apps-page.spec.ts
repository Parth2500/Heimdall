import { TestBed } from '@angular/core/testing';
import { AccountApps, SessionApi, SessionApiError } from '../session/session-api';
import { BrowserNavigation } from '../session/flow';
import { fakeNavigation, text } from '../testing';
import { AppsPage } from './apps-page';

const ALICE: AccountApps = {
  sid: 'AliceSid00000000000000',
  email: 'alice@example.com',
  apps: [
    {
      client_id: 'huginn-web',
      client_name: '<b>Huginn</b>',
      scopes: ['openid', 'offline_access'],
      granted_at: 1_798_000_000,
    },
  ],
};

async function render(api: Partial<SessionApi>) {
  TestBed.configureTestingModule({
    providers: [
      { provide: SessionApi, useValue: api },
      { provide: BrowserNavigation, useValue: fakeNavigation() },
    ],
  });
  const fixture = TestBed.createComponent(AppsPage);
  await vi.waitFor(async () => {
    await fixture.whenStable();
    expect(text(fixture.nativeElement)).not.toContain('Loading.');
  });
  return { fixture, root: fixture.nativeElement as HTMLElement };
}

describe('AppsPage', () => {
  it('shows server values as text, the scopes, and a labeled remove button', async () => {
    const { root } = await render({ consents: vi.fn().mockResolvedValue({ accounts: [ALICE] }) });

    expect(root.querySelector('b')).toBeNull();
    expect(text(root)).toContain('<b>Huginn</b>');
    expect(text(root)).toContain('huginn-web');
    expect(text(root)).toContain('Allowed');
    const chips = Array.from(root.querySelectorAll('.chips code')).map((e) => e.textContent);
    expect(chips).toEqual(['openid', 'offline_access']);
    expect(root.querySelector('button.remove')?.getAttribute('aria-label')).toBe(
      'Remove access for <b>Huginn</b>',
    );
  });

  it('removes with the sid of the account and the client, then reads the list again', async () => {
    const consents = vi
      .fn()
      .mockResolvedValueOnce({ accounts: [ALICE] })
      .mockResolvedValueOnce({ accounts: [{ ...ALICE, apps: [] }] });
    const removeApp = vi.fn().mockResolvedValue(undefined);
    const { fixture, root } = await render({ consents, removeApp });

    (root.querySelector('button.remove') as HTMLButtonElement).click();
    await vi.waitFor(async () => {
      await fixture.whenStable();
      expect(text(root)).toContain('No app has access to alice@example.com.');
    });

    expect(removeApp).toHaveBeenCalledWith('AliceSid00000000000000', 'huginn-web');
  });

  it('names the account only when the browser holds several', async () => {
    const bob = { ...ALICE, sid: 'BobSid0000000000000000', email: 'bob@example.com', apps: [] };
    const { root } = await render({
      consents: vi.fn().mockResolvedValue({ accounts: [ALICE, bob] }),
    });

    expect(root.querySelectorAll('h2.hd-heading').length).toBe(2);
    expect(text(root)).toContain('No app has access to bob@example.com.');
  });

  it('says that nobody is signed in', async () => {
    const { root } = await render({ consents: vi.fn().mockResolvedValue({ accounts: [] }) });

    expect(text(root)).toContain('No account is signed in on this browser.');
    expect(root.querySelector('button.remove')).toBeNull();
  });

  it('shows a problem and a retry when the list fails, and a problem when a removal fails', async () => {
    const consents = vi
      .fn()
      .mockRejectedValueOnce(new SessionApiError(500, null, null))
      .mockResolvedValue({ accounts: [ALICE] });
    const removeApp = vi.fn().mockRejectedValue(new SessionApiError(500, null, null));
    const { fixture, root } = await render({ consents, removeApp });
    expect(text(root)).toContain('Heimdall could not read your apps');

    (root.querySelector('button.hd-button--block') as HTMLButtonElement).click();
    await vi.waitFor(async () => {
      await fixture.whenStable();
      expect(root.querySelector('button.remove')).not.toBeNull();
    });
    (root.querySelector('button.remove') as HTMLButtonElement).click();
    await vi.waitFor(async () => {
      await fixture.whenStable();
      expect(text(root)).toContain('Heimdall did not remove the access');
    });
  });
});
