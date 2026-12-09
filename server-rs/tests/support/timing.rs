//! Timing helpers for the tests that wait on a worker thread (port of
//! `test_support/timing.hpp`).

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Polls `predicate` until it returns true or `timeout` elapses.
pub fn eventually(mut predicate: impl FnMut() -> bool, timeout: Duration, interval: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        std::thread::sleep(interval);
    }
    predicate()
}

/// A latch a deliverer can block on until the test releases it (the C++
/// tests' `std::promise<void>` with a shared future).
#[derive(Default)]
pub struct Gate {
    released: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    pub fn wait(&self) {
        let mut released = self.released.lock().unwrap_or_else(PoisonError::into_inner);
        while !*released {
            released = self.changed.wait(released).unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub fn release(&self) {
        *self.released.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
    }
}
