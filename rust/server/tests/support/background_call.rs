//! Runs one call on its own thread so a test can wait for it with a deadline,
//! for example to check that `stop()` or `run()` returns instead of hanging
//! (port of `test_support/background_call.hpp`).

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type Slot<R> = Arc<(Mutex<Option<std::thread::Result<R>>>, Condvar)>;

pub struct BackgroundCall<R> {
    slot: Slot<R>,
    worker: Option<JoinHandle<()>>,
}

impl<R: Send + 'static> BackgroundCall<R> {
    /// Starts `call` at once on a worker thread. A panic it raises is kept
    /// and resumed by [`get`](Self::get).
    pub fn new(call: impl FnOnce() -> R + Send + 'static) -> Self {
        let slot: Slot<R> = Arc::new((Mutex::new(None), Condvar::new()));
        let worker_slot = Arc::clone(&slot);
        let worker = std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
            let (lock, changed) = &*worker_slot;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
            changed.notify_all();
        });
        Self {
            slot,
            worker: Some(worker),
        }
    }

    /// Waits up to `timeout` for the call to finish; true when it has.
    pub fn wait_for(&self, timeout: Duration) -> bool {
        let (lock, changed) = &*self.slot;
        let deadline = Instant::now() + timeout;
        let mut result = lock.lock().unwrap_or_else(PoisonError::into_inner);
        while result.is_none() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            result = changed
                .wait_timeout(result, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }

    /// Waits for the call and returns what it returned, resuming its panic.
    pub fn get(mut self) -> R {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let (lock, _) = &*self.slot;
        let result = lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("the worker stores its result before it ends");
        match result {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}
