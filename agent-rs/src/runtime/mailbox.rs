//! A mutex-guarded work queue with a wake flag, which a worker thread sleeps
//! on (the C++ agent's mutex, `condition_variable_any` and wake flag).

use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Instant;

use thewatcher::stop::StopToken;

#[derive(Debug)]
struct State<T> {
    items: Vec<T>,
    /// Set by `wake` and `post`; cleared when a wait ends, so a wake that
    /// arrives while the worker is busy is not lost.
    woken: bool,
}

/// Work posted to one worker thread, and its wake-up.
#[derive(Debug)]
pub(super) struct Mailbox<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
}

impl<T> Mailbox<T> {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                items: Vec::new(),
                woken: false,
            }),
            changed: Condvar::new(),
        }
    }

    // A panic while holding the lock cannot leave the state inconsistent (each
    // update is one field write), so a poisoned lock is still safe to use.
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queues `item` for the worker and wakes it.
    pub(super) fn post(&self, item: T) {
        let mut state = self.lock();
        state.items.push(item);
        state.woken = true;
        self.changed.notify_all();
    }

    /// Wakes the worker without giving it work (a setting or a stop changed).
    pub(super) fn wake(&self) {
        let mut state = self.lock();
        state.woken = true;
        self.changed.notify_all();
    }

    /// Removes everything posted so far, oldest first.
    pub(super) fn take(&self) -> Vec<T> {
        std::mem::take(&mut self.lock().items)
    }

    /// Sleeps until `deadline`, a post, a wake or a stop, whichever is first.
    /// A stop only ends the wait if its source also called `wake`; the agent's
    /// own stop does.
    pub(super) fn wait_until(&self, deadline: Instant, stop: &StopToken) {
        let mut state = self.lock();
        while !state.woken && state.items.is_empty() && !stop.stop_requested() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            state = self
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        state.woken = false;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use thewatcher::stop::StopSource;

    use super::*;

    #[test]
    fn given_a_sleeping_worker_when_work_is_posted_then_it_wakes_early_and_takes_it() {
        // GIVEN a worker sleeping until a distant deadline
        let mailbox = Arc::new(Mailbox::new());
        let stop = StopSource::new();
        let worker = {
            let mailbox = Arc::clone(&mailbox);
            let token = stop.token();
            thread::spawn(move || {
                let began = Instant::now();
                mailbox.wait_until(began + Duration::from_secs(30), &token);
                (began.elapsed(), mailbox.take())
            })
        };

        // WHEN work is posted
        thread::sleep(Duration::from_millis(20));
        mailbox.post(7);

        // THEN the worker wakes long before its deadline and takes the work
        let (slept, items) = worker.join().expect("worker panicked");
        assert!(slept < Duration::from_secs(5));
        assert_eq!(items, vec![7]);
    }

    #[test]
    fn given_a_wake_before_the_wait_when_the_worker_sleeps_then_it_returns_at_once_and_the_flag_is_spent() {
        // GIVEN a wake that arrived while the worker was busy
        let mailbox = Mailbox::<u8>::new();
        let stop = StopSource::new();
        mailbox.wake();

        // WHEN the worker waits, twice
        let began = Instant::now();
        mailbox.wait_until(began + Duration::from_secs(30), &stop.token());
        let first = began.elapsed();
        let second_began = Instant::now();
        mailbox.wait_until(second_began + Duration::from_millis(60), &stop.token());

        // THEN the first wait is immediate and the second runs to its deadline
        assert!(first < Duration::from_secs(5));
        assert!(second_began.elapsed() >= Duration::from_millis(60));
    }

    #[test]
    fn given_a_stop_already_requested_when_the_worker_waits_then_it_does_not_sleep() {
        // GIVEN a stop that was requested earlier
        let mailbox = Mailbox::<u8>::new();
        let stop = StopSource::new();
        stop.request_stop();

        // WHEN the worker waits for 30 s
        let began = Instant::now();
        mailbox.wait_until(began + Duration::from_secs(30), &stop.token());

        // THEN it returns at once
        assert!(began.elapsed() < Duration::from_secs(5));
    }
}
