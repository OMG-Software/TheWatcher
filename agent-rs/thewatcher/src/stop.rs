//! One stop request for the whole agent (the Rust counterpart of the C++
//! agent's `std::stop_source` plus `StopRelay`).
//!
//! A signal, a Windows service stop or a `DISCONNECT` command calls
//! [`StopSource::request_stop`]. Every thread holds a [`StopToken`] and either
//! polls [`StopToken::stop_requested`] or sleeps in [`StopToken::wait_for`],
//! which returns as soon as a stop is requested, so enrollment waits and timer
//! loops are interruptible. A stop is never reset: once requested it stays
//! requested, so a stop requested at any moment is never lost.

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
struct Shared {
    stopped: Mutex<bool>,
    changed: Condvar,
}

impl Shared {
    // A poisoned lock only means another thread panicked while holding it; the
    // flag itself is a plain bool and stays meaningful, so keep using it.
    fn lock(&self) -> MutexGuard<'_, bool> {
        self.stopped.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Owns the stop request. Cheap to clone; every clone controls the same stop.
#[derive(Debug, Clone, Default)]
pub struct StopSource {
    shared: Arc<Shared>,
}

/// Observes the stop request of the [`StopSource`] it came from.
#[derive(Debug, Clone)]
pub struct StopToken {
    shared: Arc<Shared>,
}

impl StopSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests a stop and wakes every waiter. Safe from any thread, any
    /// number of times.
    pub fn request_stop(&self) {
        let mut stopped = self.shared.lock();
        *stopped = true;
        self.shared.changed.notify_all();
    }

    pub fn stop_requested(&self) -> bool {
        *self.shared.lock()
    }

    pub fn token(&self) -> StopToken {
        StopToken {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl StopToken {
    pub fn stop_requested(&self) -> bool {
        *self.shared.lock()
    }

    /// Sleeps for up to `timeout`. Returns `true` as soon as a stop is
    /// requested (also when it already was), `false` when the time ran out.
    pub fn wait_for(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut stopped = self.shared.lock();
        // Loop: a condition variable may wake spuriously.
        while !*stopped {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            stopped = self
                .shared
                .changed
                .wait_timeout(stopped, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn given_a_new_source_when_nothing_is_requested_then_no_stop_is_reported() {
        // GIVEN a new stop source and a token from it
        let source = StopSource::new();
        let token = source.token();
        // WHEN nothing requests a stop
        // THEN neither reports one, and a short wait times out
        assert!(!source.stop_requested());
        assert!(!token.stop_requested());
        assert!(!token.wait_for(Duration::from_millis(10)));
    }

    #[test]
    fn given_a_waiting_thread_when_a_stop_is_requested_then_the_wait_returns_early() {
        // GIVEN a thread waiting a long time on a token
        let source = StopSource::new();
        let token = source.token();
        let started = Instant::now();
        let waiter = thread::spawn(move || token.wait_for(Duration::from_secs(30)));
        // WHEN another thread requests a stop
        thread::sleep(Duration::from_millis(20));
        source.request_stop();
        // THEN the wait reports the stop well before its timeout
        assert!(waiter.join().expect("waiter panicked"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn given_a_stop_already_requested_when_a_clone_waits_then_it_returns_at_once() {
        // GIVEN a stop requested before any wait
        let source = StopSource::new();
        source.clone().request_stop();
        // WHEN a token waits
        // THEN it reports the stop immediately, and the stop stays requested
        assert!(source.token().wait_for(Duration::from_secs(30)));
        assert!(source.stop_requested());
    }
}
