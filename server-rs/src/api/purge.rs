//! Session purge spacing (`ApiServer::purge_expired_sessions_if_due` of
//! `server/api.cpp`).

use std::sync::atomic::Ordering;

use super::Api;

/// `last_session_purge_done_ms` before the first purge.
pub(crate) const NEVER_PURGED: i64 = i64::MIN;

const PURGE_INTERVAL_MS: i64 = 5 * 60 * 1000;

/// Clears the in-flight flag on every way out of the purge.
struct RunningFlagReset<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for RunningFlagReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Api {
    /// Purges expired sessions at most once every five minutes. Called from
    /// login and session validation, and from the server's periodic job so an
    /// idle server purges too. `now_ms` (wall clock) is only the expiry
    /// cutoff; the spacing runs on the monotonic purge clock from the end of
    /// the last successful purge, so a failure is retried, a slow purge does
    /// not shorten the gap and a wall-clock jump changes nothing. One flag
    /// keeps concurrent callers from purging together.
    pub fn purge_expired_sessions_if_due(&self, now_ms: i64) {
        let due = || {
            let last = self.last_session_purge_done_ms.load(Ordering::SeqCst);
            last == NEVER_PURGED || self.session_purge_clock_ms().saturating_sub(last) >= PURGE_INTERVAL_MS
        };
        if !due() || self.session_purge_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let _reset = RunningFlagReset(&self.session_purge_running);
        // Recheck while holding the flag: another request may have finished a
        // purge between our first check and taking the flag.
        if !due() {
            return;
        }
        match self.store.delete_expired_sessions(now_ms) {
            Ok(removed) => {
                // Stamped when the purge finished, and only if it succeeded.
                self.last_session_purge_done_ms
                    .store(self.session_purge_clock_ms(), Ordering::SeqCst);
                if removed > 0 {
                    log::debug!("Purged {removed} expired session(s)");
                }
            }
            Err(error) => log::warn!("Expired session purge failed: {error}"),
        }
    }
}
