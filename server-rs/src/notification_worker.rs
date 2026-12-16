//! Outbound notifications on a dedicated thread (port of
//! `server/notification_worker.{hpp,cpp}`), so a slow or dead webhook cannot
//! stall the data plane (#48). Each tenant has its own queue, taken in turn,
//! so one tenant's flood or dead webhook neither fills another's queue nor
//! makes it wait behind its backlog (ADR-0018).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::webhook::{WebhookTarget, mask_webhook_url, post_json};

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
    /// The tenant whose webhook this is (ADR-0018), handed back in its
    /// [`DeliveryResult`].
    pub tenant_id: i64,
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
            tenant_id: 0,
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
    /// The notification's tenant.
    pub tenant_id: i64,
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
    /// Notifications each tenant's queue holds.
    pub capacity: usize,
    /// Notifications all the queues hold together, so many tenants cannot
    /// make the worker hold `capacity` each.
    pub total_capacity: usize,
    /// Doubles per attempt.
    pub retry_backoff: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            capacity: 256,
            total_capacity: 4096,
            retry_backoff: Duration::from_millis(1000),
        }
    }
}

#[derive(Default)]
struct State {
    /// Each tenant's queue. A tenant whose queue empties is removed.
    queues: HashMap<i64, VecDeque<Notification>>,
    /// The tenants with a queued notification, in the order they take turns.
    turns: VecDeque<i64>,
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

impl State {
    /// The next notification: the oldest of the tenant whose turn it is. That
    /// tenant goes to the back of the line if it has more.
    fn take_next(&mut self) -> Option<Notification> {
        let tenant_id = self.turns.pop_front()?;
        let queue = self.queues.get_mut(&tenant_id)?;
        let next = queue.pop_front();
        if queue.is_empty() {
            self.queues.remove(&tenant_id);
        } else {
            self.turns.push_back(tenant_id);
        }
        next
    }

    fn queued(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }

    /// The tenant with the most queued notifications, and how many.
    fn longest_queue(&self) -> Option<(i64, usize)> {
        self.queues
            .iter()
            .map(|(&tenant_id, queue)| (tenant_id, queue.len()))
            .max_by_key(|&(_, len)| len)
    }

    /// Removes `tenant_id`'s oldest queued notification; an emptied queue
    /// leaves the turns.
    fn evict_oldest(&mut self, tenant_id: i64) -> Option<Notification> {
        let queue = self.queues.get_mut(&tenant_id)?;
        let evicted = queue.pop_front();
        if queue.is_empty() {
            self.queues.remove(&tenant_id);
            self.turns.retain(|&waiting| waiting != tenant_id);
        }
        evicted
    }
}

/// Delivers notifications on a dedicated thread so a slow or dead webhook
/// cannot stall the data plane (#48).
///
/// - [`submit`](Self::submit) never blocks: when the tenant's bounded queue is
///   full the notification is dropped and `false` is returned. Other tenants'
///   queues are not affected. When all the queues together are full, the
///   tenant with the longest queue gives up its oldest notification, if that
///   queue is longer than the submitting tenant's; otherwise the new one is
///   dropped. A flood makes room only at its own expense.
/// - The tenants with queued notifications take turns, one notification each.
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

impl NotificationWorker {
    /// A worker with the default options that delivers over HTTP. Fails when
    /// its delivery thread cannot be started.
    pub fn new() -> io::Result<Self> {
        Self::with_deliverer(Options::default(), Box::new(deliver_notification))
    }

    /// Fails when the delivery thread cannot be started: a worker without one
    /// would accept notifications that nobody ever delivers.
    pub fn with_deliverer(options: Options, deliverer: Deliverer) -> io::Result<Self> {
        Self::start(
            options,
            deliverer,
            std::thread::Builder::new().name("notification-worker".to_string()),
        )
    }

    fn start(options: Options, deliverer: Deliverer, thread: std::thread::Builder) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            options,
            deliverer,
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
        });
        let thread_shared = Arc::clone(&shared);
        let thread = thread.spawn(move || run(&thread_shared))?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// Queues a notification in its tenant's queue. Returns false (and drops
    /// it) when that queue is full, or all the queues are and no tenant has a
    /// longer queue to give up a notification; each drop is logged with the
    /// tenant, the notification's kind and tag (an alert webhook's tag is the
    /// alert id) and counted in [`dropped`](Self::dropped). A queued
    /// notification given up for another tenant's also gets a failed
    /// [`DeliveryResult`] (no attempts), as its producer was told it was
    /// queued and waits for one.
    pub fn submit(&self, notification: Notification) -> bool {
        {
            let mut state = self.shared.lock();
            let tenant_id = notification.tenant_id;
            let own = state.queues.get(&tenant_id).map_or(0, VecDeque::len);
            let refusal = if own >= self.shared.options.capacity {
                Some(("Notification queue", self.shared.options.capacity))
            } else if state.queued() >= self.shared.options.total_capacity {
                // Room comes from the longest queue, and only if it is longer
                // than this tenant's: a flood never pushes out another tenant.
                match state.longest_queue().filter(|&(_, len)| len > own) {
                    Some((longest, _)) => {
                        if let Some(evicted) = state.evict_oldest(longest) {
                            state.dropped += 1;
                            log::warn!(
                                "Notification queues full ({}); dropping the oldest of tenant_id={longest}: {:?} notification tag={} url={}",
                                self.shared.options.total_capacity,
                                evicted.kind,
                                evicted.tag,
                                mask_webhook_url(&evicted.url)
                            );
                            state.results.push(DeliveryResult {
                                kind: evicted.kind,
                                tenant_id: evicted.tenant_id,
                                tag: evicted.tag,
                                success: false,
                                http_status: 0,
                                attempts: 0,
                            });
                        }
                        None
                    }
                    None => Some(("Notification queues", self.shared.options.total_capacity)),
                }
            } else {
                None
            };
            if let Some((what, limit)) = refusal {
                state.dropped += 1;
                log::warn!(
                    "{what} of tenant_id={tenant_id} full ({limit}); dropping {:?} notification tag={} url={}",
                    notification.kind,
                    notification.tag,
                    mask_webhook_url(&notification.url)
                );
                return false;
            }
            let queue = state.queues.entry(tenant_id).or_default();
            let first = queue.is_empty();
            queue.push_back(notification);
            if first {
                state.turns.push_back(tenant_id);
            }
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
        state.queued() + state.in_flight
    }

    /// Notifications dropped because their tenant's queue was full.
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
            while state.turns.is_empty() && !state.stopping {
                state = shared.wake.wait(state).unwrap_or_else(PoisonError::into_inner);
            }
            if state.stopping {
                return;
            }
            let Some(next) = state.take_next() else {
                continue;
            };
            state.in_flight += 1;
            next
        };

        let mut result = DeliveryResult {
            kind: next.kind,
            tenant_id: next.tenant_id,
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
        tenant_id: notification.tenant_id,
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
            mask_webhook_url(&notification.url),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_delivery_thread_the_system_cannot_create_when_the_worker_starts_then_it_reports_the_error() {
        // GIVEN a delivery thread with a stack (1 PiB) no system can reserve
        let builder = std::thread::Builder::new().stack_size(1 << 50);
        // WHEN the worker starts on it
        let started = NotificationWorker::start(Options::default(), Box::new(|_| 200), builder);
        // THEN it fails, rather than returning a worker that queues notifications nobody delivers
        assert!(started.is_err());
    }
}
