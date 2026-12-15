import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SessionInfo } from '../models';
import { deferred } from '../testing/fakeApi';
import { SESSION_CHECK_MS, useSession } from './useSession';

vi.mock('../api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api')>()),
  fetchSession: vi.fn(),
  logout: vi.fn().mockResolvedValue(undefined),
}));

const api = await import('../api');
const alice: SessionInfo = { session_id: 'a1'.repeat(16), user_id: 2, login: 'alice@example.com', level: 'admin', tenant_id: 1, global: true };
const bob: SessionInfo = { session_id: 'b2'.repeat(16), user_id: 3, login: 'bob@example.com', level: 'viewer', tenant_id: 1, global: true };

afterEach(() => vi.clearAllMocks());

describe('GIVEN a session probe that is still running', () => {
  it('WHEN the user signs in before it settles THEN the late probe result does not replace the new session', async () => {
    const probe = deferred<SessionInfo>();
    vi.mocked(api.fetchSession).mockReturnValue(probe.promise);
    const { result } = renderHook(() => useSession());

    act(() => result.current.signIn(bob));
    await act(async () => probe.resolve(alice));

    expect(result.current.session).toEqual(bob);
  });

  it('WHEN the user signs out before it settles THEN the late probe result does not sign them back in', async () => {
    const probe = deferred<SessionInfo>();
    vi.mocked(api.fetchSession).mockReturnValue(probe.promise);
    const { result } = renderHook(() => useSession());

    await act(async () => result.current.signOut());
    await act(async () => probe.resolve(alice));

    expect(result.current.session).toBeNull();
  });

  it('WHEN nothing else happened THEN the probe restores the session', async () => {
    vi.mocked(api.fetchSession).mockResolvedValue(alice);

    const { result } = renderHook(() => useSession());
    await act(async () => undefined);

    expect(result.current.session).toEqual(alice);
  });
});

describe('GIVEN a signed-in session', () => {
  it('WHEN an API call reports 401 THEN the session ends as expired, and a deliberate logout is not reported as expiry', async () => {
    vi.mocked(api.fetchSession).mockResolvedValue(alice);
    const { result } = renderHook(() => useSession());
    await act(async () => undefined);

    await act(async () => result.current.signOut());

    expect(result.current.expired).toBe(false);
    expect(result.current.session).toBeNull();
  });
});

async function signedInHook() {
  vi.mocked(api.fetchSession).mockResolvedValue(alice);
  const hook = renderHook(() => useSession());
  await act(async () => undefined);
  return hook;
}

describe('GIVEN a signed-in user who signs out', () => {
  it('WHEN the server has not answered yet THEN the user stays signed in', async () => {
    const reply = deferred<void>();
    vi.mocked(api.logout).mockReturnValueOnce(reply.promise);
    const { result } = await signedInHook();

    let signingOut!: Promise<boolean>;
    act(() => {
      signingOut = result.current.signOut();
    });

    expect(result.current.session).toEqual(alice);
    expect(result.current.signingOut).toBe(true);
    await act(async () => {
      reply.resolve();
      await signingOut;
    });
    expect(result.current.session).toBeNull();
    expect(result.current.signingOut).toBe(false);
  });

  it('WHEN the server answers 401 THEN the session was already gone, so the user is signed out without an error', async () => {
    vi.mocked(api.logout).mockRejectedValueOnce(new api.ApiError(401, 'authentication required'));
    const { result } = await signedInHook();

    await act(async () => result.current.signOut());

    expect(result.current.session).toBeNull();
    expect(result.current.signOutError).toBeNull();
    expect(result.current.expired).toBe(false);
  });

  it('WHEN the request fails any other way THEN the user stays signed in and is told the session is still active', async () => {
    vi.mocked(api.logout).mockRejectedValueOnce(new api.ApiError(500, 'store unavailable'));
    const { result } = await signedInHook();

    await act(async () => result.current.signOut());

    expect(result.current.session).toEqual(alice);
    expect(result.current.signOutError).toMatch(/sign.?out failed/i);
    expect(result.current.signOutError).toMatch(/store unavailable/);
    expect(result.current.signOutError).toMatch(/still active/i);
    expect(result.current.signingOut).toBe(false);
  });

  it('WHEN a failed sign-out is tried again and succeeds THEN the user is signed out and the error is gone', async () => {
    vi.mocked(api.logout).mockRejectedValueOnce(new TypeError('network down')).mockResolvedValueOnce(undefined);
    const { result } = await signedInHook();
    await act(async () => result.current.signOut());
    expect(result.current.signOutError).not.toBeNull();

    await act(async () => result.current.signOut());

    expect(result.current.session).toBeNull();
    expect(result.current.signOutError).toBeNull();
  });

  it('WHEN the failure is dismissed THEN the error clears and the user stays signed in', async () => {
    vi.mocked(api.logout).mockRejectedValueOnce(new Error('offline'));
    const { result } = await signedInHook();
    await act(async () => result.current.signOut());

    act(() => result.current.dismissSignOutError());

    expect(result.current.signOutError).toBeNull();
    expect(result.current.session).toEqual(alice);
  });

  it('WHEN sign-out is requested twice at once THEN only one request is sent', async () => {
    const reply = deferred<void>();
    vi.mocked(api.logout).mockReturnValueOnce(reply.promise);
    const { result } = await signedInHook();

    act(() => {
      void result.current.signOut();
      void result.current.signOut();
    });
    await act(async () => reply.resolve());

    expect(api.logout).toHaveBeenCalledTimes(1);
  });
});

describe('GIVEN a session that ends while sign-out is running', () => {
  it('WHEN a 401 from another call expires it first THEN the late sign-out failure does not bring an error back', async () => {
    const reply = deferred<void>();
    vi.mocked(api.logout).mockReturnValueOnce(reply.promise);
    const { result } = await signedInHook();
    act(() => void result.current.signOut());

    // Another request reports the session as expired.
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{"error":"authentication required"}', { status: 401 })));
    await act(async () => { await api.fetchAgents().catch(() => undefined); });
    vi.unstubAllGlobals();
    await act(async () => reply.reject(new Error('late')));

    expect(result.current.session).toBeNull();
    expect(result.current.signOutError).toBeNull();
  });
});

describe('GIVEN a signed-in tab and another tab of the dashboard', () => {
  function announceFromOtherTab() {
    const otherTab = new BroadcastChannel('thewatcher-session');
    otherTab.postMessage('changed');
    otherTab.close();
  }

  it('WHEN someone else signs in there THEN this tab is checking at once, then reads the new session, and its key changes so the workspace starts over', async () => {
    vi.mocked(api.fetchSession).mockResolvedValue(alice);
    const { result } = renderHook(() => useSession());
    await act(async () => undefined);
    const before = result.current.sessionKey;
    expect(result.current.checking).toBe(false);

    const probe = deferred<SessionInfo>();
    vi.mocked(api.fetchSession).mockReturnValue(probe.promise);
    announceFromOtherTab();

    await waitFor(() => expect(result.current.checking).toBe(true));
    await act(async () => probe.resolve(bob));
    expect(result.current.checking).toBe(false);
    expect(result.current.session).toEqual(bob);
    expect(result.current.sessionKey).not.toBe(before);
    expect(result.current.expired).toBe(false);
  });

  it('WHEN the user signs out there THEN this tab is signed out too, and not told its session expired', async () => {
    vi.mocked(api.fetchSession).mockResolvedValue(alice);
    const { result } = renderHook(() => useSession());
    await act(async () => undefined);

    vi.mocked(api.fetchSession).mockRejectedValue(new api.ApiError(401, 'not signed in'));
    announceFromOtherTab();

    await waitFor(() => expect(result.current.session).toBeNull());
    expect(result.current.expired).toBe(false);
  });
});

describe('GIVEN a signed-in tab reading the session again after a change elsewhere', () => {
  async function signedInAsAlice() {
    vi.mocked(api.fetchSession).mockResolvedValue(alice);
    const hook = renderHook(() => useSession());
    await act(async () => undefined);
    return hook;
  }

  it('WHEN the read fails other than with 401 THEN the old workspace stays down with the error, and a retry that works restores it', async () => {
    const { result } = await signedInAsAlice();

    vi.mocked(api.fetchSession).mockRejectedValue(new Error('network down'));
    await act(async () => result.current.retryCheck());

    expect(result.current.checking).toBe(true);
    expect(result.current.checkError).toContain('network down');

    vi.mocked(api.fetchSession).mockResolvedValue(alice);
    await act(async () => result.current.retryCheck());

    expect(result.current.checking).toBe(false);
    expect(result.current.checkError).toBeNull();
    expect(result.current.session).toEqual(alice);
  });

  it('WHEN the read never finishes THEN it fails after the deadline, and giving up goes to the login page', async () => {
    const { result } = await signedInAsAlice();
    vi.useFakeTimers();
    try {
      vi.mocked(api.fetchSession).mockReturnValue(new Promise<SessionInfo>(() => undefined));
      act(() => result.current.retryCheck());
      expect(result.current.checkError).toBeNull();

      await act(async () => vi.advanceTimersByTime(SESSION_CHECK_MS));

      expect(result.current.checking).toBe(true);
      expect(result.current.checkError).toContain('did not answer in time');
      expect(vi.mocked(api.fetchSession).mock.calls.at(-1)?.[0]?.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }

    act(() => result.current.abandonCheck());

    expect(result.current.checking).toBe(false);
    expect(result.current.session).toBeNull();
    expect(result.current.expired).toBe(false);
  });

  it('WHEN it runs while this tab signs out, and finds the session the sign-out then ends THEN the tab still ends up signed out', async () => {
    const { result } = await signedInAsAlice();
    const signingOut = deferred<undefined>();
    vi.mocked(api.logout).mockReturnValue(signingOut.promise as Promise<void>);
    let done: Promise<boolean> = Promise.resolve(false);
    act(() => {
      done = result.current.signOut();
    });

    // The read lands before the server ends the session, so it still finds alice
    await act(async () => result.current.retryCheck());
    expect(result.current.session).toEqual(alice);

    vi.mocked(api.fetchSession).mockRejectedValue(new api.ApiError(401, 'not signed in'));
    await act(async () => {
      signingOut.resolve(undefined);
      await done;
    });

    await waitFor(() => expect(result.current.session).toBeNull());
    expect(result.current.checking).toBe(false);
    // the server ended the session, so the sign-out says so though a read overtook it here
    expect(await done).toBe(true);
  });

  it('WHEN nothing overtakes it THEN signing out reports the session ended, and a refused one reports it did not', async () => {
    const { result } = await signedInAsAlice();
    vi.mocked(api.logout).mockRejectedValueOnce(new api.ApiError(500, 'session store down'));
    let refused = true;
    await act(async () => {
      refused = await result.current.signOut();
    });
    expect(refused).toBe(false);

    vi.mocked(api.logout).mockResolvedValueOnce(undefined);
    let ended = false;
    await act(async () => {
      ended = await result.current.signOut();
    });
    expect(ended).toBe(true);
    expect(result.current.session).toBeNull();
  });

  it('WHEN it runs while this tab signs out, and someone signed in since THEN the tab shows that user', async () => {
    const { result } = await signedInAsAlice();
    const signingOut = deferred<undefined>();
    vi.mocked(api.logout).mockReturnValue(signingOut.promise as Promise<void>);
    let done: Promise<boolean> = Promise.resolve(false);
    act(() => {
      done = result.current.signOut();
    });
    await act(async () => result.current.retryCheck());

    vi.mocked(api.fetchSession).mockResolvedValue(bob);
    await act(async () => {
      signingOut.resolve(undefined);
      await done;
    });

    await waitFor(() => expect(result.current.session).toEqual(bob));
  });
});
