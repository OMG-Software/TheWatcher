import React from 'react';
import { ApiError, errorMessage, fetchSession, logout, markSessionChanged, onSessionChangedElsewhere, onUnauthorized, setSessionId } from '../api';
import type { SessionInfo } from '../models';

/** How long the check that follows another tab's change of session may take, body included, before it counts as failed. */
export const SESSION_CHECK_MS = 10000;

/** What the screen says while the session is read again because another tab (or the server) changed it. */
export const CHECK_NOTE_ELSEWHERE = 'Your session changed in another tab. Checking who is signed in…';
/** What it says while the session is read again because the signed-in user changed their own groups. */
export const CHECK_NOTE_OWN_GROUPS = 'Your groups changed. Checking what you may do now…';

/** `fetchSession`, abandoned (and its request aborted) once `ms` have passed without a whole answer. */
async function fetchSessionWithin(ms: number): Promise<SessionInfo> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error('the server did not answer in time'));
    }, ms);
  });
  try {
    return await Promise.race([fetchSession(controller.signal), late]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Owns the signed-in session: restores it on page load, and returns to the
 * login screen (with `expired` set) when any API call reports 401.
 *
 * `signOut()` keeps the user signed in until the server confirms: a 401 answer means the session
 * was already gone and counts as signed out; any other failure leaves the session active and sets
 * `signOutError`, because the server-side session (and its cookie) may still be valid and a reload
 * would restore it. Call `signOut()` again to retry.
 *
 * When another tab signs in or out, or the server refuses a request because the cookie is now another user's
 * (412), the session is read again, as on page load; `checking` is true meanwhile, so the workspace of the old
 * session is taken down at once instead of polling and acting with the new cookie. That read is bounded
 * (`SESSION_CHECK_MS`): if it fails other than with a 401, `checkError` says why, the workspace stays down, and
 * `retryCheck()` reads again or `abandonCheck()` goes to the login page. `checkNote` says why the session is being
 * read. `sessionKey` changes with every change of session, here or in another tab, so what is keyed by it starts over
 * for the session now in force.
 */
export function useSession() {
  const [session, setSessionState] = React.useState<SessionInfo | null>(null);
  const [expired, setExpired] = React.useState(false);
  const [signingOut, setSigningOut] = React.useState(false);
  const [signOutError, setSignOutError] = React.useState<string | null>(null);
  const activeRef = React.useRef(false); // true while signed in, so late 401s after a deliberate logout are ignored
  const signingOutRef = React.useRef(false); // synchronous guard so two clicks send one request
  const generationRef = React.useRef(0); // bumped on every session change, so a slow startup probe cannot overwrite a newer one
  const rechecksRef = React.useRef(0); // bumped by every read of the session another tab's change started
  const [sessionKey, setSessionKey] = React.useState(0);
  const [checking, setChecking] = React.useState(false);
  const [checkError, setCheckError] = React.useState<string | null>(null);
  const [checkNote, setCheckNote] = React.useState(CHECK_NOTE_ELSEWHERE);

  // The API client names this session in every request from now on. Told here, not in an effect, so the first
  // requests of the workspace mounted for a new session, whose effects run before this hook's, name the new user.
  const sessionIdRef = React.useRef<string | null>(null); // the session on screen, for answers that arrive later
  const setSession = React.useCallback((next: SessionInfo | null) => {
    sessionIdRef.current = next?.session_id ?? null;
    setSessionId(next?.session_id ?? null);
    setSessionState(next);
  }, []);

  // Every change of session also tells the API client, so a 401 from a request that started
  // under the old session cannot end the new one.
  const changeSession = React.useCallback(() => {
    generationRef.current++;
    setSessionKey((key) => key + 1);
    setChecking(false); // a read started for another tab's change no longer counts
    setCheckError(null);
    markSessionChanged();
  }, []);

  // Reads the session again with the old workspace down, as when the cookie changed elsewhere, without telling the
  // other tabs. `note` says why; null keeps the reason already on screen (a retry).
  const startCheck = React.useCallback((note: string | null) => {
    if (note !== null) setCheckNote(note);
    generationRef.current++;
    rechecksRef.current++;
    const generation = generationRef.current;
    setChecking(true);
    setCheckError(null);
    void fetchSessionWithin(SESSION_CHECK_MS)
      .then((restored) => {
        if (generation !== generationRef.current) return;
        activeRef.current = true;
        setSessionKey((key) => key + 1);
        setSignOutError(null);
        setSession(restored);
        setChecking(false);
      })
      .catch((err: unknown) => {
        if (generation !== generationRef.current) return;
        if (err instanceof ApiError && err.status === 401) {
          // No one is signed in now.
          activeRef.current = false;
          setSessionKey((key) => key + 1);
          setExpired(false);
          setSignOutError(null);
          setSession(null);
          setChecking(false);
          return;
        }
        // Who is signed in is unknown: the old workspace stays down, and the user retries or signs in.
        setCheckError(`Could not check who is signed in: ${errorMessage(err, 'the server could not be reached')}.`);
      });
  }, [setSession]);

  // The cookie changed elsewhere: read the session it left.
  const recheck = React.useCallback(() => startCheck(CHECK_NOTE_ELSEWHERE), [startCheck]);
  const retryCheck = React.useCallback(() => startCheck(null), [startCheck]);

  React.useEffect(() => onSessionChangedElsewhere(recheck), [recheck]);

  // Leaves a failed check for the login page, without knowing who the cookie belongs to.
  const abandonCheck = React.useCallback(() => {
    changeSession();
    activeRef.current = false;
    setExpired(false);
    setSignOutError(null);
    setSession(null);
  }, [changeSession, setSession]);

  React.useEffect(() => {
    const generation = generationRef.current;
    void fetchSession()
      .then((restored) => {
        if (generation !== generationRef.current) return;
        activeRef.current = true;
        setSession(restored);
      })
      .catch(() => {
        if (generation === generationRef.current) setSession(null);
      });
  }, [setSession]);

  // Registers the 401 listener now; the returned unsubscribe runs on cleanup.
  React.useEffect(
    () =>
      onUnauthorized(() => {
        if (!activeRef.current) return;
        changeSession();
        activeRef.current = false;
        setExpired(true);
        setSignOutError(null);
        setSession(null);
      }),
    [changeSession, setSession],
  );

  const signIn = React.useCallback(
    (next: SessionInfo) => {
      changeSession();
      activeRef.current = true;
      setExpired(false);
      setSignOutError(null);
      setSession(next);
    },
    [changeSession, setSession],
  );

  // Resolves true once the server has ended the session this sign-out was for, even when another change of
  // session overtook it here; false when it was refused or already under way.
  const signOut = React.useCallback(async (): Promise<boolean> => {
    if (signingOutRef.current) return false;
    signingOutRef.current = true;
    const generation = generationRef.current;
    const rechecks = rechecksRef.current;
    setSigningOut(true);
    setSignOutError(null);
    try {
      await logout();
    } catch (err) {
      // Something else (a 401 elsewhere, a new sign-in) already changed the session: nothing left to report.
      if (generation !== generationRef.current) return false;
      // 401: the server no longer knows the session, which is what signing out wants.
      if (!(err instanceof ApiError && err.status === 401)) {
        setSignOutError(`Sign out failed, and your session is still active: ${errorMessage(err, 'the server could not be reached')}.`);
        return false;
      }
    } finally {
      signingOutRef.current = false;
      setSigningOut(false);
    }
    if (generation !== generationRef.current) {
      // Another tab's change started a read of the session while this sign-out was under way, and that read
      // may have found the session this sign-out has just ended. Read it again now: the login page if no one is
      // signed in, or whoever signed in since.
      if (rechecksRef.current !== rechecks) recheck();
      return true;
    }
    changeSession();
    activeRef.current = false;
    setExpired(false);
    setSession(null);
    return true;
  }, [changeSession, recheck, setSession]);

  const dismissSignOutError = React.useCallback(() => setSignOutError(null), []);

  // The signed-in user changed their own level here (took themself out of the admin group): read the session again
  // and keep it in place with the level the server now gives it, so the dashboard stops offering what that level may
  // not do. Nothing starts over. If that read fails or takes longer than `SESSION_CHECK_MS`, the level on screen is
  // no longer known: the workspace goes down for the bounded check above, which says why and offers a retry, rather
  // than keep offering what the old level allowed. An answer for another session means the cookie changed under this
  // tab (another tab signed in, and its notice was missed or is still on its way): that is read as such a change, with
  // the old workspace down. An answer that comes after a change of session is left to the checks above.
  const reloadSession = React.useCallback(() => {
    const generation = generationRef.current;
    void fetchSessionWithin(SESSION_CHECK_MS)
      .then((restored) => {
        if (generation !== generationRef.current) return;
        if (restored.session_id === sessionIdRef.current) setSession(restored);
        else startCheck(CHECK_NOTE_ELSEWHERE);
      })
      .catch(() => {
        if (generation === generationRef.current) startCheck(CHECK_NOTE_OWN_GROUPS);
      });
  }, [setSession, startCheck]);

  return {
    session,
    sessionKey,
    checking,
    checkError,
    checkNote,
    retryCheck,
    abandonCheck,
    expired,
    signingOut,
    signOutError,
    signIn,
    signOut,
    dismissSignOutError,
    reloadSession,
  };
}
