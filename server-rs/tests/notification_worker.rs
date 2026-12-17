//! NotificationWorker: delivery runs off the caller's thread, is bounded,
//! retries failures and shuts down cleanly (issue #48, #49). Port of
//! `server_tests/notification_worker_test.cpp`.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use support::captured_log::CapturedLog;
use support::timing::{Gate, ReleaseOnDrop, eventually};
use thewatcher_server::notification_worker::{Notification, NotificationWorker, Options, is_success_status};
use thewatcher_server::webhook::WebhookTarget;

const POLL: Duration = Duration::from_millis(10);
const LONG: Duration = Duration::from_secs(5);

fn make_notification(tag: i64, max_attempts: i32) -> Notification {
    Notification {
        url: "http://hooks.example.net/alert".to_string(),
        target: WebhookTarget {
            host: "hooks.example.net".to_string(),
            port: 80,
            path: "/alert".to_string(),
        },
        body: "{}".to_string(),
        tag,
        max_attempts,
        ..Notification::default()
    }
}

#[test]
fn given_http_status_codes_when_checked_then_only_2xx_counts_as_delivered() {
    // GIVEN HTTP status codes
    // WHEN checked
    // THEN only 2xx counts as delivered
    assert!(is_success_status(200));
    assert!(is_success_status(204));
    assert!(!is_success_status(199));
    assert!(!is_success_status(301));
    assert!(!is_success_status(404));
    assert!(!is_success_status(500));
    assert!(!is_success_status(0));
}

fn hanging_worker() -> (NotificationWorker, Arc<Gate>, Arc<AtomicI32>) {
    let release = Arc::new(Gate::default());
    let started = Arc::new(AtomicI32::new(0));
    let (gate, count) = (Arc::clone(&release), Arc::clone(&started));
    let worker = NotificationWorker::with_deliverer(
        Options::default(),
        Box::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            gate.wait();
            200
        }),
    )
    .expect("start the worker");
    (worker, release, started)
}

#[test]
fn given_an_endpoint_that_hangs_when_ten_notifications_are_submitted_then_submit_returns_immediately_and_work_is_pending()
 {
    // GIVEN a worker whose endpoint hangs until released
    let (worker, release, started) = hanging_worker();

    // WHEN ten notifications are submitted
    let begin = Instant::now();
    for i in 0..10 {
        assert!(worker.submit(make_notification(i, 1)));
    }
    let elapsed = begin.elapsed();

    // THEN submit returns immediately and the work is still pending
    assert!(elapsed < Duration::from_secs(1));
    assert!(eventually(|| started.load(Ordering::SeqCst) == 1, LONG, POLL));
    assert_eq!(worker.pending(), 10);
    release.release();
}

#[test]
fn given_an_endpoint_that_hangs_when_it_answers_then_all_notifications_are_delivered() {
    // GIVEN a worker whose endpoint hangs until released, with ten notifications submitted
    let (worker, release, _started) = hanging_worker();
    for i in 0..10 {
        assert!(worker.submit(make_notification(i, 1)));
    }

    // WHEN the endpoint answers
    release.release();

    // THEN all of them are delivered
    assert!(eventually(|| worker.pending() == 0, LONG, POLL));
    let results = worker.drain_results();
    assert_eq!(results.len(), 10);
    assert!(results.iter().all(|result| result.success));
}

#[test]
fn given_a_full_queue_when_more_notifications_are_submitted_then_the_overflow_is_dropped_and_counted() {
    // GIVEN a worker with capacity 2 and a blocked deliverer
    let release = Arc::new(Gate::default());
    let busy = Arc::new(AtomicBool::new(false));
    let (gate, flag) = (Arc::clone(&release), Arc::clone(&busy));
    let worker = NotificationWorker::with_deliverer(
        Options {
            capacity: 2,
            ..Options::default()
        },
        Box::new(move |_| {
            flag.store(true, Ordering::SeqCst);
            gate.wait();
            200
        }),
    )
    .expect("start the worker");
    assert!(worker.submit(make_notification(0, 1)));
    assert!(eventually(|| busy.load(Ordering::SeqCst), LONG, POLL));

    // WHEN more notifications than the queue holds are submitted
    let first = worker.submit(make_notification(1, 1));
    let second = worker.submit(make_notification(2, 1));
    let third = worker.submit(make_notification(3, 1));

    // THEN the overflow is dropped and counted
    assert!(first);
    assert!(second);
    assert!(!third);
    assert_eq!(worker.dropped(), 1);
    release.release();
}

fn tenant_notification(tenant_id: i64, tag: i64) -> Notification {
    Notification {
        tenant_id,
        ..make_notification(tag, 1)
    }
}

/// The (tenant, tag) of each notification delivered, in order.
type Delivered = Arc<std::sync::Mutex<Vec<(i64, i64)>>>;

/// A worker holding `capacity` per tenant whose deliverer records the
/// (tenant, tag) of each notification and waits at the returned gate on the
/// first one. Bind the three as `(worker, release, delivered)`: the gate is
/// then dropped, and released, before the worker joins its thread.
fn recording_worker(capacity: usize) -> (NotificationWorker, ReleaseOnDrop, Delivered) {
    recording_worker_with_total(capacity, Options::default().total_capacity)
}

/// [`recording_worker`] with `total_capacity` for all the queues together.
fn recording_worker_with_total(
    capacity: usize,
    total_capacity: usize,
) -> (NotificationWorker, ReleaseOnDrop, Delivered) {
    let release = Arc::new(Gate::default());
    let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (gate, seen) = (Arc::clone(&release), Arc::clone(&delivered));
    let worker = NotificationWorker::with_deliverer(
        Options {
            capacity,
            total_capacity,
            ..Options::default()
        },
        Box::new(move |notification| {
            let first = {
                let mut seen = seen.lock().unwrap();
                seen.push((notification.tenant_id, notification.tag));
                seen.len() == 1
            };
            if first {
                gate.wait();
            }
            200
        }),
    )
    .expect("start the worker");
    (worker, ReleaseOnDrop(release), delivered)
}

#[test]
fn given_one_tenants_full_queue_when_another_tenant_submits_then_its_notification_is_queued() {
    // GIVEN a worker busy with tenant 1's first notification, and tenant 1's queue of 2 full
    let (worker, release, delivered) = recording_worker(2);
    assert!(worker.submit(tenant_notification(1, 0)));
    assert!(eventually(|| delivered.lock().unwrap().len() == 1, LONG, POLL));
    assert!(worker.submit(tenant_notification(1, 1)));
    assert!(worker.submit(tenant_notification(1, 2)));
    assert!(!worker.submit(tenant_notification(1, 3)));

    // WHEN tenant 2 submits
    let accepted = worker.submit(tenant_notification(2, 10));

    // THEN its notification is queued and delivered; only tenant 1's overflow was dropped
    assert!(accepted);
    assert_eq!(worker.dropped(), 1);
    release.release();
    assert!(eventually(|| worker.pending() == 0, LONG, POLL));
    assert!(delivered.lock().unwrap().contains(&(2, 10)));
}

#[test]
fn given_a_backlog_in_one_tenant_when_another_tenant_submits_then_the_tenants_take_turns() {
    // GIVEN a worker busy with tenant 1's first notification and three more of tenant 1's queued
    let (worker, release, delivered) = recording_worker(16);
    assert!(worker.submit(tenant_notification(1, 0)));
    assert!(eventually(|| delivered.lock().unwrap().len() == 1, LONG, POLL));
    for tag in 1..=3 {
        assert!(worker.submit(tenant_notification(1, tag)));
    }

    // WHEN tenant 2 submits two after them
    assert!(worker.submit(tenant_notification(2, 10)));
    assert!(worker.submit(tenant_notification(2, 11)));
    release.release();

    // THEN the tenants alternate, each in its own order, instead of tenant 2 waiting for tenant 1's backlog
    assert!(eventually(|| worker.pending() == 0, LONG, POLL));
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(1, 0), (1, 1), (2, 10), (1, 2), (2, 11), (1, 3)]
    );
}

#[test]
fn given_all_queues_full_when_tenants_submit_then_only_the_longest_queue_gives_up_room() {
    // GIVEN a worker busy with tenant 1's first notification, and all queues
    // (3 together) full: tenant 1 holds two and tenant 2 one
    let (worker, release, delivered) = recording_worker_with_total(8, 3);
    assert!(worker.submit(tenant_notification(1, 0)));
    assert!(eventually(|| delivered.lock().unwrap().len() == 1, LONG, POLL));
    assert!(worker.submit(tenant_notification(1, 1)));
    assert!(worker.submit(tenant_notification(1, 2)));
    assert!(worker.submit(tenant_notification(2, 10)));

    // WHEN tenant 1, holding the longest queue, submits, and then tenant 2 does
    let longest = worker.submit(tenant_notification(1, 3));
    let shorter = worker.submit(tenant_notification(2, 11));

    // THEN tenant 1's new one is dropped, while tenant 2's is queued in place
    // of tenant 1's oldest
    let (longest_refused, shorter_queued, dropped) = (!longest, shorter, worker.dropped());
    release.release();
    assert!(longest_refused);
    assert!(shorter_queued);
    assert_eq!(dropped, 2);
    assert!(eventually(|| worker.pending() == 0, LONG, POLL));
    assert_eq!(*delivered.lock().unwrap(), vec![(1, 0), (1, 2), (2, 10), (2, 11)]);
}

#[test]
fn given_all_queues_full_when_a_queued_notification_is_given_up_then_a_failed_result_is_reported() {
    // GIVEN a worker busy with tenant 1's first notification, and all queues
    // (2 together) held by tenant 1
    let (worker, release, delivered) = recording_worker_with_total(8, 2);
    assert!(worker.submit(tenant_notification(1, 0)));
    assert!(eventually(|| delivered.lock().unwrap().len() == 1, LONG, POLL));
    assert!(worker.submit(tenant_notification(1, 1)));
    assert!(worker.submit(tenant_notification(1, 2)));

    // WHEN tenant 2 submits, so tenant 1's oldest queued one is given up
    assert!(worker.submit(tenant_notification(2, 10)));

    // THEN its producer gets a failed result for it, with no attempt made
    let results = worker.drain_results();
    release.release();
    assert_eq!(results.len(), 1);
    assert_eq!((results[0].tenant_id, results[0].tag), (1, 1));
    assert!(!results[0].success);
    assert_eq!(results[0].attempts, 0);
}

fn fast_retries() -> Options {
    Options {
        retry_backoff: Duration::from_millis(1),
        ..Options::default()
    }
}

#[test]
fn given_an_endpoint_failing_twice_when_three_attempts_are_allowed_then_the_third_attempt_succeeds() {
    // GIVEN an endpoint that answers 500 twice and then 200
    let calls = Arc::new(AtomicI32::new(0));
    let counter = Arc::clone(&calls);
    let worker = NotificationWorker::with_deliverer(
        fast_retries(),
        Box::new(move |_| {
            if counter.fetch_add(1, Ordering::SeqCst) < 2 {
                500
            } else {
                200
            }
        }),
    )
    .expect("start the worker");

    // WHEN a notification allowing three attempts is submitted
    worker.submit(make_notification(7, 3));
    assert!(eventually(
        || worker.pending() == 0 && calls.load(Ordering::SeqCst) == 3,
        LONG,
        POLL
    ));

    // THEN the third attempt succeeds
    let results = worker.drain_results();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].tag, 7);
    assert!(results[0].success);
    assert_eq!(results[0].attempts, 3);
}

#[test]
fn given_an_endpoint_that_always_fails_when_a_single_attempt_is_made_then_the_result_is_a_failure_with_the_status() {
    // GIVEN an endpoint that always answers 500
    let worker = NotificationWorker::with_deliverer(fast_retries(), Box::new(|_| 500)).expect("start the worker");

    // WHEN a report notification with a single attempt is submitted
    worker.submit(make_notification(9, 1));
    assert!(eventually(|| worker.pending() == 0, LONG, POLL));

    // THEN the result is a failure carrying the HTTP status
    let results = worker.drain_results();
    assert_eq!(results.len(), 1);
    assert!(!results[0].success);
    assert_eq!(results[0].http_status, 500);
    assert_eq!(results[0].attempts, 1);
}

#[test]
fn given_a_full_queue_behind_a_slow_delivery_when_the_worker_is_dropped_then_shutdown_abandons_the_queue() {
    // GIVEN a worker with a full queue behind a slow delivery
    let calls = Arc::new(AtomicI32::new(0));
    let counter = Arc::clone(&calls);
    let begin = Instant::now();
    {
        let worker = NotificationWorker::with_deliverer(
            Options::default(),
            Box::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(200));
                200
            }),
        )
        .expect("start the worker");
        for i in 0..20 {
            worker.submit(make_notification(i, 1));
        }
        assert!(eventually(|| calls.load(Ordering::SeqCst) >= 1, LONG, POLL));

        // WHEN the worker is dropped (it leaves scope here)
    }

    // THEN shutdown abandons the queue instead of delivering all 20
    assert!(calls.load(Ordering::SeqCst) < 20);
    assert!(begin.elapsed() < Duration::from_secs(3));
}

#[test]
fn given_a_notification_in_its_retry_backoff_when_another_is_submitted_then_submit_returns_promptly() {
    // GIVEN a worker whose endpoint fails and whose retry backoff is two seconds
    let calls = Arc::new(AtomicI32::new(0));
    let counter = Arc::clone(&calls);
    let worker = NotificationWorker::with_deliverer(
        Options {
            retry_backoff: Duration::from_millis(2000),
            ..Options::default()
        },
        Box::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
            500
        }),
    )
    .expect("start the worker");
    worker.submit(make_notification(1, 3));
    assert!(eventually(
        || calls.load(Ordering::SeqCst) >= 1,
        LONG,
        Duration::from_millis(5)
    ));

    // WHEN another notification is submitted while the first sits in its backoff
    let begin = Instant::now();
    let accepted = worker.submit(make_notification(2, 1));
    let elapsed = begin.elapsed();

    // THEN submit returns promptly
    assert!(accepted);
    assert!(elapsed < Duration::from_millis(500));
    assert!(worker.pending() >= 1);
}

#[test]
fn given_a_deliverer_that_panics_when_a_notification_is_submitted_then_a_failed_result_is_reported_and_the_worker_lives_on()
 {
    // GIVEN a deliverer that panics for tag 1 and answers 200 otherwise
    let worker = NotificationWorker::with_deliverer(
        fast_retries(),
        Box::new(|notification| {
            assert_ne!(notification.tag, 1, "deliberate failure of the deliverer");
            200
        }),
    )
    .expect("start the worker");

    // WHEN two notifications are submitted
    worker.submit(make_notification(1, 1));
    worker.submit(make_notification(2, 1));
    assert!(eventually(|| worker.pending() == 0, LONG, POLL));

    // THEN the first is reported as failed with no response and the second is delivered
    let results = worker.drain_results();
    assert_eq!(results.len(), 2);
    assert!(!results[0].success);
    assert_eq!(results[0].http_status, 0);
    assert!(results[1].success);
}

// ── Secrets in logged URLs (PR #203 review) ──────────────────────────────────

fn secret_notification(tag: i64) -> Notification {
    Notification {
        url: "http://hooks.example.net/services/secret-token".to_string(),
        ..make_notification(tag, 1)
    }
}

#[test]
fn given_a_full_queue_when_a_notification_is_dropped_then_the_warning_names_its_tag_and_host_but_not_its_secret() {
    // GIVEN a worker whose queue holds nothing
    let log = CapturedLog::new();
    let worker = NotificationWorker::with_deliverer(
        Options {
            capacity: 0,
            ..Options::default()
        },
        Box::new(|_| 200),
    )
    .expect("start the worker");

    // WHEN a notification with a token in its URL is submitted
    assert!(!worker.submit(secret_notification(42)));

    // THEN the drop is logged with the tag and the host, and without the token
    log.settle();
    let text = log.read();
    assert!(text.contains("tag=42"), "{text}");
    assert!(text.contains("http://hooks.example.net/"), "{text}");
    assert!(!text.contains("secret-token"), "{text}");
}

#[test]
fn given_an_endpoint_that_fails_when_a_notification_gives_up_then_the_warning_does_not_show_its_secret() {
    // GIVEN a worker whose endpoint always fails
    let log = CapturedLog::new();
    let worker = NotificationWorker::with_deliverer(fast_retries(), Box::new(|_| 500)).expect("start the worker");

    // WHEN a notification with a token in its URL gives up
    assert!(worker.submit(secret_notification(7)));

    // THEN the failure is logged without the token
    assert!(log.eventually_contains("Notification failed tag=7"));
    let text = log.read();
    assert!(text.contains("http://hooks.example.net/"), "{text}");
    assert!(!text.contains("secret-token"), "{text}");
}
