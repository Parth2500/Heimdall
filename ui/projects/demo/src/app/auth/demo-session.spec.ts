import { TestBed } from '@angular/core/testing';
import { HeimdallClient } from 'heimdall-client';
import { HeimdallDiscovery } from './discovery';
import { DemoSession, RESUME_FLAG, SIGNED_OUT_FLAG, knownErrorOrUnknown } from './demo-session';

const APP = 'https://demo.localhost:4300';

describe('knownErrorOrUnknown', () => {
  it('passes a code from the fixed list', () => {
    expect(knownErrorOrUnknown('access_denied')).toBe('access_denied');
  });

  it('replaces any other value, so the page never prints attacker text', () => {
    expect(knownErrorOrUnknown('<script>alert(1)</script>')).toBe('unknown_error');
  });

  it('keeps null as null', () => {
    expect(knownErrorOrUnknown(null)).toBeNull();
  });
});

function fakeClient() {
  return {
    onTokens: vi.fn(),
    handleRedirect: vi.fn().mockResolvedValue(null),
    loginRedirect: vi.fn().mockResolvedValue(undefined),
    loginPopup: vi.fn().mockResolvedValue({ sub: 'u1' }),
    logout: vi.fn().mockResolvedValue(undefined),
  };
}

describe('DemoSession', () => {
  let client: ReturnType<typeof fakeClient>;
  let session: DemoSession;
  let endpoints: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    endpoints = vi.fn().mockResolvedValue({});
    sessionStorage.clear();
    client = fakeClient();
    TestBed.configureTestingModule({
      providers: [
        { provide: HeimdallClient, useValue: client },
        { provide: HeimdallDiscovery, useValue: { endpoints } },
      ],
    });
    session = TestBed.inject(DemoSession);
  });

  it('signs in after a valid callback and sets the resume flag', async () => {
    client.handleRedirect.mockResolvedValue({ sub: 'u1' });

    await session.start(`${APP}/callback?code=c&state=s`);

    expect(session.state()).toBe('signed-in');
    expect(sessionStorage.getItem(RESUME_FLAG)).toBe('1');
  });

  it('does nothing more in the window of a popup', async () => {
    sessionStorage.setItem(RESUME_FLAG, '1');
    client.handleRedirect.mockResolvedValue('popup');

    await session.start(`${APP}/callback?code=c&state=s`);

    expect(session.inPopup()).toBe(true);
    expect(client.loginRedirect).not.toHaveBeenCalled();
  });

  it('goes back to /authorize after a reload when the flag is set', async () => {
    sessionStorage.setItem(RESUME_FLAG, '1');

    await session.start(`${APP}/tokens`);

    expect(client.loginRedirect).toHaveBeenCalledOnce();
    // The flag is gone, so a failed sign-in cannot start a redirect loop.
    expect(sessionStorage.getItem(RESUME_FLAG)).toBeNull();
  });

  it('stays signed out and shows the code when Heimdall sends an error', async () => {
    sessionStorage.setItem(RESUME_FLAG, '1');
    client.handleRedirect.mockRejectedValue(new Error('denied'));

    await session.start(`${APP}/callback?error=access_denied&state=s`);

    expect(client.loginRedirect).not.toHaveBeenCalled();
    expect(session.state()).toBe('signed-out');
    expect(session.error()).toBe('access_denied');
  });

  it('stays signed out on a first visit', async () => {
    await session.start(`${APP}/`);

    expect(client.loginRedirect).not.toHaveBeenCalled();
    expect(session.state()).toBe('signed-out');
  });

  it('says that Heimdall is unreachable instead of waiting forever', async () => {
    endpoints.mockRejectedValue(new Error('certificate not accepted'));

    await session.signIn();

    expect(client.loginRedirect).not.toHaveBeenCalled();
    expect(session.unreachable()).toBe(true);
    expect(session.state()).toBe('signed-out');
  });

  it('asks Heimdall for the account picker to switch account', async () => {
    await session.switchAccount();

    expect(client.loginRedirect).toHaveBeenCalledWith({ prompt: 'select_account' });
  });

  it('is signed in after a popup sign-in', async () => {
    await session.signInWithPopup();

    expect(session.state()).toBe('signed-in');
  });

  it('signs out at Heimdall and allows no reload to sign in again', async () => {
    sessionStorage.setItem(RESUME_FLAG, '1');

    await session.signOut();

    expect(client.logout).toHaveBeenCalledOnce();
    expect(sessionStorage.getItem(RESUME_FLAG)).toBeNull();
    expect(sessionStorage.getItem(SIGNED_OUT_FLAG)).toBe('1');
    expect(session.state()).toBe('redirecting');
  });

  it('says once, after the trip back, that the Heimdall session ended', async () => {
    sessionStorage.setItem(SIGNED_OUT_FLAG, '1');

    await session.start(`${APP}/`);

    expect(session.signedOutHere()).toBe(true);
    expect(sessionStorage.getItem(SIGNED_OUT_FLAG)).toBeNull();
  });
});
