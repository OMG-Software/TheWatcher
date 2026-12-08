//! Coordinates foreground startup with the worker thread that runs
//! `Server::run` (port of `server/startup_signal.hpp`).

use std::fmt::Display;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// How startup ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupResult {
    pub started: bool,
    /// Why startup failed; empty when it succeeded.
    pub message: String,
}

/// A latch: the first of [`succeed`](Self::succeed) and [`fail`](Self::fail)
/// decides the result, later calls change nothing, and
/// [`wait`](Self::wait) returns that result, now and on every later call.
#[derive(Default)]
pub struct StartupSignal {
    result: Mutex<Option<StartupResult>>,
    ready: Condvar,
}

impl StartupSignal {
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, Option<StartupResult>> {
        self.result.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Declares the server running.
    pub fn succeed(&self) {
        let mut result = self.state();
        if result.is_some() {
            return;
        }
        *result = Some(StartupResult {
            started: true,
            message: String::new(),
        });
        self.ready.notify_all();
    }

    /// Declares startup failed. The message is what the error displays; an
    /// empty one becomes "unknown startup failure", as in the C++ server.
    pub fn fail(&self, error: &dyn Display) {
        let mut result = self.state();
        if result.is_some() {
            return;
        }
        let mut message = error.to_string();
        if message.is_empty() {
            message = "unknown startup failure".to_string();
        }
        *result = Some(StartupResult {
            started: false,
            message,
        });
        self.ready.notify_all();
    }

    /// Blocks until startup has succeeded or failed.
    pub fn wait(&self) -> StartupResult {
        let mut result = self.state();
        loop {
            if let Some(decided) = result.as_ref() {
                return decided.clone();
            }
            result = self.ready.wait(result).unwrap_or_else(PoisonError::into_inner);
        }
    }
}
