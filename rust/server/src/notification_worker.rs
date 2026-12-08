//! Outbound notifications on a dedicated thread (port of
//! `server/notification_worker.{hpp,cpp}`), so a slow or dead webhook cannot
//! stall the data plane (#48).

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::webhook::{WebhookTarget, post_json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NotificationKind {
    #[default]
    AlertWebhook,
    ReportDigest,
}

/// One outbound HTTP POST. The producer validates the URL (`parse_webhook_url`)
/// and builds the payload, so the worker never reads the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub kind: NotificationKind,
    /// Original URL, for log lines only.
    pub url: String,
    pub target: WebhookTarget,
    /// JSON payload.
    pub body: String,
    /// Alert id, or the report's generation time.
    pub tag: i64,
    pub timeout_seconds: i32,
    /// Transport errors and non-2xx responses are retried.
    pub max_attempts: i32,
}

impl Default for Notification {
    fn default() -> Self {
        Self {
            kind: NotificationKind::AlertWebhook,
            url: String::new(),
            target: WebhookTarget::default(),
            body: String::new(),
            tag: 0,
            timeout_seconds: 2,
            max_attempts: 1,
        }
    }
}

/// Outcome of one notification, handed back to the producer's thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryResult {
    pub kind: NotificationKind,
    pub tag: i64,
    pub success: bool,
    /// 0 when the request never got a response.
    pub http_status: i32,
    pub attempts: i32,
}

/// True for any 2xx HTTP status.
pub fn is_success_status(http_status: i32) -> bool {
    (200..300).contains(&http_status)
}

/// POSTs the notification and returns the HTTP status, or 0 when no response
/// arrived (connect failure, timeout). Blocking; used by the worker and by the
/// synchronous "send report now" API.
pub fn deliver_notification(notification: &Notification) -> i32 {
    let timeout = Duration::from_secs(u64::try_from(notification.timeout_seconds).unwrap_or(0));
    post_json(&notification.target, &notification.body, timeout).unwrap_or(0)
}

/// What the worker calls to deliver one attempt; returns the HTTP status or 0.
pub type Deliverer = Box<dyn Fn(&Notification) -> i32 + Send + Sync + 'static>;

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub capacity: usize,
    /// Doubles per attempt.
    pub retry_backoff: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            capacity: 256,
            retry_backoff: Duration::from_millis(1000),
        }
    }
}

#[derive(Default)]
struct State {
    queue: VecDeque<Notification>,
    results: Vec<DeliveryResult>,
    in_flight: usize,
    dropped: usize,
    /// Set (under the lock, then notified) by `Drop`; never reset.
    stopping: bool,
}

struct Shared {
    options: Options,
    deliverer: Deliverer,
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    // A poisoned lock only means a thread panicked while holding it; the
    // queue and counters stay meaningful, so keep using them.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Delivers notifications on a dedicated thread so a slow or dead webhook
/// cannot stall the data plane (#48).
///
/// - [`submit`](Self::submit) never blocks: when the bounded queue is full the
///   notification is dropped and `false` is returned.
/// - Each attempt is bounded by `Notification::timeout_seconds`, and a failed
///   attempt is retried with doubling backoff up to `max_attempts`.
/// - Dropping the worker asks the thread to stop, abandons queued
///   notifications and joins. A request in flight finishes within its timeout.
/// - The worker never touches the store; the producer collects results with
///   [`drain_results`](Self::drain_results) on its own thread.
pub struct NotificationWorker {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Default for NotificationWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationWorker {
    /// A worker with the default options that delivers over HTTP.
    pub fn new() -> Self {
        Self::with_deliverer(Options::default(), Box::new(deliver_notification))
    }

    pub fn with_deliverer(options: Options, deliverer: Deliverer) -> Self {
        let shared = Arc::new(Shared {
            options,
            deliverer,
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
        });
        let thread_shared = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("notification-worker".to_string())
            .spawn(move || run(&thread_shared))
            .map_err(|error| log::error!("Cannot start the notification worker thread: {error}"))
            .ok();
        Self { shared, thread }
    }

    /// Queues a notification. Returns false (and drops it) when the queue is full.
    pub fn submit(&self, notification: Notification) -> bool {
        {
            let mut state = self.shared.lock();
            if state.queue.len() >= self.shared.options.capacity {
                state.dropped += 1;
                log::warn!(
                    "Notification queue full ({}); dropping notification url={}",
                    self.shared.options.capacity,
                    notification.url
                );
                return false;
            }
            state.queue.push_back(notification);
        }
        self.shared.wake.notify_one();
        true
    }

    /// Moves out the results of notifications finished since the last call.
    pub fn drain_results(&self) -> Vec<DeliveryResult> {
        std::mem::take(&mut self.shared.lock().results)
    }

    /// Notifications queued or in flight.
    pub fn pending(&self) -> usize {
        let state = self.shared.lock();
        state.queue.len() + state.in_flight
    }

    /// Notifications dropped because the queue was full.
    pub fn dropped(&self) -> usize {
        self.shared.lock().dropped
    }
}

impl Drop for NotificationWorker {
    fn drop(&mut self) {
        // The flag is set under the lock, so the notify cannot fall between
        // the thread's predicate check and its wait.
        self.shared.lock().stopping = true;
        self.shared.wake.notify_all();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log::warn!("The notification worker thread panicked");
        }
    }
}

fn run(shared: &Shared) {
    loop {
        let next = {
            let mut state = shared.lock();
            while state.queue.is_empty() && !state.stopping {
                state = shared.wake.wait(state).unwrap_or_else(PoisonError::into_inner);
            }
            if state.stopping {
                return;
            }
            let Some(next) = state.queue.pop_front() else {
                continue;
            };
            state.in_flight += 1;
            next
        };

        let mut result = DeliveryResult {
            kind: next.kind,
            tag: next.tag,
            success: false,
            http_status: 0,
            attempts: 1,
        };
        match catch_unwind(AssertUnwindSafe(|| deliver(shared, &next))) {
            Ok(delivered) => result = delivered,
            Err(_) => log::warn!("Notification delivery threw: the deliverer panicked"),
        }

        let mut state = shared.lock();
        state.in_flight -= 1;
        state.results.push(result);
    }
}

fn stopping(shared: &Shared) -> bool {
    shared.lock().stopping
}

/// Tries up to `max_attempts` times, waiting `retry_backoff * 2^n` between
/// tries. A stop request interrupts the wait so shutdown stays prompt.
fn deliver(shared: &Shared, notification: &Notification) -> DeliveryResult {
    let mut result = DeliveryResult {
        kind: notification.kind,
        tag: notification.tag,
        success: false,
        http_status: 0,
        attempts: 0,
    };
    let attempts = notification.max_attempts.max(1);
    let mut backoff = shared.options.retry_backoff;
    let mut attempt = 1;
    while attempt <= attempts && !stopping(shared) {
        result.attempts = attempt;
        result.http_status = (shared.deliverer)(notification);
        result.success = is_success_status(result.http_status);
        if result.success {
            log::debug!(
                "Notification delivered tag={} status={}",
                notification.tag,
                result.http_status
            );
            return result;
        }
        log::warn!(
            "Notification failed tag={} url={} status={} attempt={}/{}",
            notification.tag,
            notification.url,
            result.http_status,
            attempt,
            attempts
        );
        if attempt < attempts {
            let state = shared.lock();
            // Returns early, with `stopping` set, when the worker is dropped.
            let _wait = shared
                .wake
                .wait_timeout_while(state, backoff, |state| !state.stopping)
                .unwrap_or_else(PoisonError::into_inner);
            backoff = backoff.saturating_mul(2);
        }
        attempt += 1;
    }
    result
}
