//! Login rate limiter tests, SEC-12 (port of `server_tests/login_rate_limit_test.cpp`).
//!
//! The original limiter never reset its window: after the first 15-minute
//! lockout expired, the failure count stayed above the threshold but the
//! window start was never refreshed, so the lock could never re-arm:
//! unlimited password guessing after the first window. These tests pin the
//! fixed-window reset and the per-source-IP throttle. Window expiry is driven
//! by the injected login clock, so no test sleeps, and no window expires
//! unless a test moves the clock: every fixture has an injected clock.

mod support;

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use support::api::{ADMIN_PASSWORD, ApiFixture, HttpClient};
use thewatcher_server::api::{AfterReservationHook, ApiServer, Clock};
use thewatcher_server::store::make_store;

/// An API server with the throttle windows set to `window_ms` (defaults are
/// 15 min / 60 s) and the given trusted proxies. `configure` runs before start.
fn fixture(window_ms: i64, trusted_proxies: &[&str], configure: impl FnOnce(&ApiServer)) -> ApiFixture {
    let proxies: Vec<String> = trusted_proxies.iter().map(|entry| (*entry).to_string()).collect();
    let fx = ApiFixture::with_options(
        make_store("sqlite", ":memory:", &crate::support::initial_admin_password).expect("open store"),
        window_ms,
        window_ms,
        move |api| {
            api.set_trusted_proxies(&proxies);
            configure(api);
        },
    );
    // The default password opens no session (ADR-0014), so the admin's right
    // password here is one of its own, set without a sign-in the throttle counts.
    fx.use_admin_password();
    fx
}

/// As [`fixture`], with the login clock stopped (see [`frozen_clock`]).
fn plain(window_ms: i64, trusted_proxies: &[&str]) -> ApiFixture {
    fixture(window_ms, trusted_proxies, |api| {
        api.set_login_test_hooks(Some(frozen_clock()), None)
    })
}

fn attempt_login(client: &HttpClient, login: &str, password: &str, headers: &[(&str, &str)]) -> u16 {
    let body = json!({ "login": login, "password": password }).to_string();
    client
        .post_json("/api/login", headers, &body)
        .expect("the server answers")
        .status
}

/// Login as seen through a trusted reverse proxy that reports `client_ip`.
fn attempt_login_via_proxy(client: &HttpClient, client_ip: &str, login: &str, password: &str) -> u16 {
    attempt_login(client, login, password, &[("X-Forwarded-For", client_ip)])
}

fn fail_logins_for_ten_users(fx: &ApiFixture, forwarded: impl Fn(usize) -> Option<String>) {
    for i in 0..10 {
        let user = format!("spray-user-{i}");
        let status = match forwarded(i) {
            Some(ip) => attempt_login_via_proxy(&fx.client, &ip, &user, "wrong-password"),
            None => attempt_login(&fx.client, &user, "wrong-password", &[]),
        };
        assert_eq!(status, 401);
    }
}

/// A clock a test moves by hand.
fn manual_clock(start: i64) -> (Arc<AtomicI64>, Clock) {
    let ms = Arc::new(AtomicI64::new(start));
    let reader = Arc::clone(&ms);
    (ms, Arc::new(move || reader.load(Ordering::SeqCst)))
}

/// A login clock stopped at the current time, for tests that must not see a
/// window expire. Each failed login pays for an Argon2 verification, so on a
/// busy machine ten of them can outlast a short window in real time, and the
/// throttle a test expects is gone by the next attempt. It stops at the real
/// time, not at an arbitrary one, because the login clock also stamps new
/// sessions, which are then checked against the real clock.
fn frozen_clock() -> Clock {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970");
    manual_clock(i64::try_from(now.as_millis()).expect("milliseconds fit in i64")).1
}

/// A gate that holds threads until opened (or a bounded wait runs out). Opens
/// on drop, so a failed assertion cannot leave parked threads behind.
struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            open: Mutex::new(false),
            changed: Condvar::new(),
        })
    }

    fn open(&self) {
        *self.open.lock().unwrap_or_else(|p| p.into_inner()) = true;
        self.changed.notify_all();
    }

    fn wait(&self, limit: Duration) {
        let guard = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self
            .changed
            .wait_timeout_while(guard, limit, |opened| !*opened)
            .unwrap_or_else(|p| p.into_inner());
    }
}

struct OpenOnDrop(Arc<Gate>);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

#[test]
fn given_five_bad_passwords_when_the_lockout_window_expires_then_five_more_lock_the_account_again() {
    // GIVEN an API server with a short lockout window and the default admin
    let (clock_ms, clock) = manual_clock(1_000_000);
    let fx = fixture(3000, &[], |api| api.set_login_test_hooks(Some(clock), None));

    // WHEN five bad passwords arrive
    for _ in 0..5 {
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 401);
    }

    // THEN the sixth attempt is locked out
    assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 429);

    // WHEN the lockout window expires and five more bad passwords arrive
    clock_ms.fetch_add(3300, Ordering::SeqCst);
    for _ in 0..5 {
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 401);
    }

    // THEN the lockout engages again: the window resets
    assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 429);
}

#[test]
fn given_ten_bad_logins_across_ten_logins_when_the_next_one_arrives_then_it_is_throttled_regardless_of_login() {
    // GIVEN an API server with a short IP throttle window and the default admin
    let fx = plain(3000, &[]);

    // WHEN ten bad logins arrive across ten different logins (one failure
    // per login: no login lockout can fire, so a 429 can only come from
    // the IP throttle)
    fail_logins_for_ten_users(&fx, |_| None);

    // THEN the next attempt is throttled regardless of login
    assert_eq!(attempt_login(&fx.client, "spray-user-11", "wrong-password", &[]), 429);
    // AND even the correct admin password is throttled from this address
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 429);
}

#[test]
fn given_an_exhausted_ip_throttle_when_the_ip_window_expires_then_logins_work_again() {
    // GIVEN ten bad logins across ten logins
    let (clock_ms, clock) = manual_clock(1_000_000);
    let fx = fixture(3000, &[], |api| api.set_login_test_hooks(Some(clock), None));
    fail_logins_for_ten_users(&fx, |_| None);

    // WHEN the IP window expires
    clock_ms.fetch_add(3300, Ordering::SeqCst);

    // THEN logins work again
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
}

#[test]
fn given_a_trusted_proxy_when_one_client_fails_five_logins_then_that_client_is_locked_out() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN one client address fails five logins for the admin account
    for _ in 0..5 {
        assert_eq!(
            attempt_login_via_proxy(&fx.client, "203.0.113.10", "thewatcher", "wrong-password"),
            401
        );
    }

    // THEN that client is locked out
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.10", "thewatcher", "wrong-password"),
        429
    );
}

#[test]
fn given_a_locked_out_client_when_a_spoofed_leftmost_forwarded_entry_is_sent_then_the_lockout_still_applies() {
    // GIVEN a client locked out behind a trusted proxy
    let fx = plain(60_000, &["127.0.0.1"]);
    for _ in 0..5 {
        attempt_login_via_proxy(&fx.client, "203.0.113.10", "thewatcher", "wrong-password");
    }

    // WHEN a spoofed leftmost X-Forwarded-For entry is added
    let status = attempt_login_via_proxy(&fx.client, "192.0.2.66, 203.0.113.10", "thewatcher", "wrong-password");

    // THEN it does not evade the lockout
    assert_eq!(status, 429);
}

#[test]
fn given_a_locked_out_client_when_another_client_address_logs_in_then_it_succeeds() {
    // GIVEN a client locked out behind a trusted proxy
    let fx = plain(60_000, &["127.0.0.1"]);
    for _ in 0..5 {
        attempt_login_via_proxy(&fx.client, "203.0.113.10", "thewatcher", "wrong-password");
    }

    // WHEN a different client address logs in as the same user
    let status = attempt_login_via_proxy(&fx.client, "203.0.113.11", "thewatcher", ADMIN_PASSWORD);

    // THEN it can
    assert_eq!(status, 200);
}

#[test]
fn given_ten_failures_from_ten_addresses_in_one_ipv6_64_when_another_address_in_it_logs_in_then_it_is_throttled() {
    // GIVEN a trusted proxy, and ten failed logins for ten logins, each from
    // a different address in 2001:db8:1:2::/64 (one host can use them all)
    let fx = plain(60_000, &["127.0.0.1"]);
    fail_logins_for_ten_users(&fx, |i| Some(format!("2001:db8:1:2::{:x}", i + 1)));

    // WHEN yet another address in that /64 signs in, even with the right password
    let status = attempt_login_via_proxy(&fx.client, "2001:db8:1:2:ffff::1", "thewatcher", ADMIN_PASSWORD);

    // THEN the /64 has used its per-address budget
    assert_eq!(status, 429);
}

#[test]
fn given_five_failures_for_one_account_from_one_ipv6_64_when_another_address_in_it_tries_then_it_is_locked_out() {
    // GIVEN a trusted proxy, and five failures for the admin from five
    // addresses in 2001:db8:1:2::/64
    let fx = plain(60_000, &["127.0.0.1"]);
    for i in 1..=5 {
        let address = format!("2001:db8:1:2::{i}");
        assert_eq!(
            attempt_login_via_proxy(&fx.client, &address, "thewatcher", "wrong-password"),
            401
        );
    }

    // WHEN a sixth address in that /64 tries the account
    let status = attempt_login_via_proxy(&fx.client, "2001:db8:1:2::6", "thewatcher", "wrong-password");

    // THEN that /64 is locked out of the account
    assert_eq!(status, 429);
}

#[test]
fn given_an_ipv6_64_that_exhausted_the_throttle_when_a_client_in_the_next_64_logs_in_then_it_succeeds() {
    // GIVEN a trusted proxy, and 2001:db8:1:2::/64 out of attempts
    let fx = plain(60_000, &["127.0.0.1"]);
    fail_logins_for_ten_users(&fx, |i| Some(format!("2001:db8:1:2::{:x}", i + 1)));

    // WHEN a client in the neighbouring 2001:db8:1:3::/64 signs in
    let status = attempt_login_via_proxy(&fx.client, "2001:db8:1:3::1", "thewatcher", ADMIN_PASSWORD);

    // THEN it is not throttled
    assert_eq!(status, 200);
}

#[test]
fn given_a_client_that_exhausted_the_ip_throttle_when_another_client_logs_in_then_only_the_first_is_throttled() {
    // GIVEN an API server that trusts 127.0.0.1 and one client address that exhausts the per-IP throttle
    let fx = plain(60_000, &["127.0.0.1"]);
    for i in 0..10 {
        assert_eq!(
            attempt_login_via_proxy(&fx.client, "203.0.113.20", &format!("spray-user-{i}"), "wrong-password"),
            401
        );
    }

    // WHEN both that client and another log in
    // THEN that client is throttled but another client is not
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.20", "thewatcher", ADMIN_PASSWORD),
        429
    );
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.21", "thewatcher", ADMIN_PASSWORD),
        200
    );
}

#[test]
fn given_failures_without_forwarding_headers_when_a_trusted_proxy_forwards_then_the_proxys_own_address_is_throttled() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN failures arrive with no forwarding headers
    fail_logins_for_ten_users(&fx, |_| None);

    // THEN the proxy's own address is throttled
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 429);
}

#[test]
fn given_no_trusted_proxies_when_logins_claim_different_client_addresses_then_the_real_peer_is_throttled() {
    // GIVEN an API server with no trusted proxies
    let fx = plain(60_000, &[]);

    // WHEN ten bad logins each claim a different client address
    fail_logins_for_ten_users(&fx, |i| Some(format!("198.51.100.{i}")));

    // THEN the per-IP throttle still applies to the real peer address
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "198.51.100.200", "thewatcher", ADMIN_PASSWORD),
        429
    );
}

#[test]
fn given_no_trusted_proxies_when_bad_logins_for_one_account_claim_different_addresses_then_the_account_is_locked_for_the_real_peer()
 {
    // GIVEN an API server with no trusted proxies
    let fx = plain(60_000, &[]);

    // WHEN five bad logins for one account each claim a different client address
    for i in 0..5 {
        let address = format!("198.51.100.{i}");
        let headers = [("X-Forwarded-For", address.as_str()), ("X-Real-IP", address.as_str())];
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &headers), 401);
    }

    // THEN the account is locked out for the real peer address
    let status = attempt_login(
        &fx.client,
        "thewatcher",
        "wrong-password",
        &[("X-Forwarded-For", "198.51.100.99")],
    );
    assert_eq!(status, 429);
}

#[test]
fn given_fifty_clients_failing_once_for_one_login_when_a_fifty_first_tries_then_the_login_is_refused_account_wide() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN fifty different clients each fail once for the same login (the
    // login does not exist, so no password hashing slows this down)
    for i in 1..=50 {
        assert_eq!(
            attempt_login_via_proxy(&fx.client, &format!("192.0.2.{i}"), "ghost", "wrong-password"),
            401
        );
    }

    // THEN a fifty-first client is refused for that login
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "192.0.2.200", "ghost", "wrong-password"),
        429
    );
    // AND other logins are unaffected
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "192.0.2.200", "thewatcher", ADMIN_PASSWORD),
        200
    );
}

fn throttle_garbage_bucket() -> ApiFixture {
    let fx = plain(60_000, &["127.0.0.1"]);
    for i in 0..10 {
        assert_eq!(
            attempt_login_via_proxy(&fx.client, "zzz", &format!("spray-user-{i}"), "wrong-password"),
            401
        );
    }
    fx
}

#[test]
fn given_garbage_in_x_forwarded_for_when_the_bucket_is_exhausted_then_the_malformed_requests_are_throttled() {
    // GIVEN an attacker who sent garbage in X-Forwarded-For until their own bucket is throttled
    let fx = throttle_garbage_bucket();

    // WHEN they try again
    // THEN the malformed requests themselves are throttled
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "zzz", "thewatcher", ADMIN_PASSWORD),
        429
    );
}

#[test]
fn given_a_throttled_garbage_bucket_when_a_legitimate_client_logs_in_then_it_succeeds() {
    // GIVEN the garbage bucket is throttled
    let fx = throttle_garbage_bucket();

    // WHEN a legitimate client behind the same proxy logs in
    // THEN it can
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.30", "thewatcher", ADMIN_PASSWORD),
        200
    );
}

#[test]
fn given_a_throttled_garbage_bucket_when_the_proxy_forwards_without_a_client_header_then_it_is_not_throttled() {
    // GIVEN the garbage bucket is throttled
    let fx = throttle_garbage_bucket();

    // WHEN the proxy forwards a request without any client header
    // THEN it is not throttled
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
}

#[test]
fn given_a_trusted_proxy_when_x_real_ip_is_fixed_and_forwarded_for_rotates_then_the_real_client_is_locked_out() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN five failures carry the same X-Real-IP but a different client-supplied X-Forwarded-For each time
    for i in 0..5 {
        let forwarded = format!("198.51.100.{}", i + 1);
        let headers = [("X-Real-IP", "203.0.113.40"), ("X-Forwarded-For", forwarded.as_str())];
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &headers), 401);
    }

    // THEN the real client is locked out despite the rotating X-Forwarded-For
    let locked = attempt_login(
        &fx.client,
        "thewatcher",
        "wrong-password",
        &[("X-Real-IP", "203.0.113.40"), ("X-Forwarded-For", "198.51.100.77")],
    );
    assert_eq!(locked, 429);
    // The same peer with a different X-Real-IP is a different client, so the
    // bucket is the forwarded address, not the peer.
    let other = attempt_login(
        &fx.client,
        "thewatcher",
        ADMIN_PASSWORD,
        &[("X-Real-IP", "203.0.113.41"), ("X-Forwarded-For", "198.51.100.77")],
    );
    assert_eq!(other, 200);
}

#[test]
fn given_two_x_forwarded_for_lines_when_five_failures_arrive_then_the_address_on_the_proxys_line_is_locked_out() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN the client sends its own X-Forwarded-For line and the proxy adds a
    // second one (HAProxy's `option forwardfor` adds a separate header line)
    for i in 0..5 {
        let own = format!("198.51.100.{}", i + 1);
        let headers = [("X-Forwarded-For", own.as_str()), ("X-Forwarded-For", "203.0.113.50")];
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &headers), 401);
    }

    // THEN the address on the proxy's line is the one that is locked out
    let locked = attempt_login(
        &fx.client,
        "thewatcher",
        "wrong-password",
        &[
            ("X-Forwarded-For", "198.51.100.99"),
            ("X-Forwarded-For", "203.0.113.50"),
        ],
    );
    assert_eq!(locked, 429);
    // A different address on the proxy's line is a different client, so the
    // bucket is the forwarded address, not the peer.
    let other = attempt_login(
        &fx.client,
        "thewatcher",
        ADMIN_PASSWORD,
        &[
            ("X-Forwarded-For", "198.51.100.99"),
            ("X-Forwarded-For", "203.0.113.51"),
        ],
    );
    assert_eq!(other, 200);
}

#[test]
fn given_a_trusted_cidr_range_when_five_failures_arrive_via_the_proxy_then_the_forwarded_client_is_locked_out() {
    // GIVEN an API server that trusts the 127.0.0.0/8 range
    let fx = plain(60_000, &["127.0.0.0/8"]);

    // WHEN five failures arrive via the proxy for one forwarded client
    for _ in 0..5 {
        assert_eq!(
            attempt_login_via_proxy(&fx.client, "203.0.113.60", "thewatcher", "wrong-password"),
            401
        );
    }

    // THEN that forwarded client is locked out, so the range was honoured
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.60", "thewatcher", "wrong-password"),
        429
    );
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.61", "thewatcher", ADMIN_PASSWORD),
        200
    );
}

#[test]
fn given_invalid_or_foreign_trusted_entries_when_failures_claim_other_clients_then_the_headers_are_ignored_and_the_peer_is_throttled()
 {
    // GIVEN an API server whose trusted entries are invalid or do not contain the peer
    let fx = plain(60_000, &["192.0.2.0/24", "not-an-address", "192.0.2.0/99"]);

    // WHEN ten failures each claim a different forwarded client
    fail_logins_for_ten_users(&fx, |i| Some(format!("198.51.100.{}", i + 1)));

    // THEN the headers are ignored and the real peer is throttled
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "198.51.100.200", "thewatcher", ADMIN_PASSWORD),
        429
    );
}

#[test]
fn given_sixteen_concurrent_bad_logins_held_before_verification_when_they_race_then_only_the_limit_of_five_is_admitted()
{
    // GIVEN an API server that holds every admitted login before it verifies the password
    const ATTEMPTS: usize = 16;
    const LIMIT: usize = 5;
    let admitted = Arc::new(AtomicI32::new(0));
    let gate = Gate::new();
    let _opens_on_exit = OpenOnDrop(Arc::clone(&gate));
    let hook_admitted = Arc::clone(&admitted);
    let hook_gate = Arc::clone(&gate);
    let hook: AfterReservationHook = Arc::new(move |_| {
        hook_admitted.fetch_add(1, Ordering::SeqCst);
        hook_gate.wait(Duration::from_secs(10));
    });
    let fx = fixture(60_000, &[], |api| {
        api.set_login_test_hooks(Some(frozen_clock()), Some(hook))
    });
    let unauthorized = Arc::new(AtomicI32::new(0));
    let throttled = Arc::new(AtomicI32::new(0));

    // WHEN sixteen bad logins for one account from one address are in flight at once
    let port = fx.api.port();
    let threads: Vec<_> = (0..ATTEMPTS)
        .map(|_| {
            let (unauthorized, throttled) = (Arc::clone(&unauthorized), Arc::clone(&throttled));
            thread::spawn(move || {
                let body = json!({ "login": "thewatcher", "password": "wrong-password" }).to_string();
                match HttpClient::new(port)
                    .post_json("/api/login", &[], &body)
                    .map(|reply| reply.status)
                {
                    Some(401) => unauthorized.fetch_add(1, Ordering::SeqCst),
                    Some(429) => throttled.fetch_add(1, Ordering::SeqCst),
                    _ => 0,
                };
            })
        })
        .collect();
    // The admitted attempts stay parked, so the rest are judged while the
    // admitted ones are still unverified: only reservations made up front can
    // already have turned them away.
    let deadline = Instant::now() + Duration::from_secs(10);
    while (throttled.load(Ordering::SeqCst) as usize) < ATTEMPTS - LIMIT && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let admitted_while_parked = admitted.load(Ordering::SeqCst) as usize;
    let throttled_while_parked = throttled.load(Ordering::SeqCst) as usize;
    gate.open();
    for thread in threads {
        thread.join().expect("client thread");
    }

    // THEN only the per-account limit of five were admitted and the rest were refused at once
    assert_eq!(admitted_while_parked, LIMIT);
    assert_eq!(throttled_while_parked, ATTEMPTS - LIMIT);
    assert_eq!(unauthorized.load(Ordering::SeqCst) as usize, LIMIT);
    assert_eq!(throttled.load(Ordering::SeqCst) as usize, ATTEMPTS - LIMIT);
}

#[test]
fn given_an_empty_address_list_in_x_forwarded_for_when_ten_failures_arrive_then_only_that_bucket_is_throttled() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN ten failures arrive with an X-Forwarded-For that holds no address
    fail_logins_for_ten_users(&fx, |_| Some(",,".to_string()));

    // THEN only the empty-header bucket is throttled, not the proxy address
    assert_eq!(
        attempt_login_via_proxy(&fx.client, ",,", "thewatcher", ADMIN_PASSWORD),
        429
    );
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
}

#[test]
fn given_a_forwarded_list_of_only_trusted_proxies_when_ten_failures_arrive_then_the_proxy_address_is_throttled() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN the forwarded list contains only trusted proxies
    fail_logins_for_ten_users(&fx, |_| Some("127.0.0.1".to_string()));

    // THEN the request is attributed to the proxy address itself
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 429);
}

#[test]
fn given_a_trusted_ipv6_range_when_an_ipv4_peer_forwards_clients_then_the_headers_are_ignored_and_the_peer_is_throttled()
 {
    // GIVEN an API server that trusts every IPv6 address but no IPv4 address
    let fx = plain(60_000, &["::/0"]);

    // WHEN ten failures from an IPv4 peer each claim a different forwarded client
    fail_logins_for_ten_users(&fx, |i| Some(format!("198.51.100.{}", i + 1)));

    // THEN the headers are ignored and the real peer is throttled
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "198.51.100.200", "thewatcher", ADMIN_PASSWORD),
        429
    );
}

#[test]
fn given_four_failures_when_a_correct_login_succeeds_and_one_more_fails_then_the_account_is_locked_out() {
    // GIVEN an API server and four completed failures for the admin account
    let fx = plain(60_000, &[]);
    for _ in 0..4 {
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 401);
    }

    // WHEN a correct login succeeds and one more failure follows
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
    assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 401);

    // THEN the earlier failures still count, so the account is now locked out
    assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 429);
}

#[test]
fn given_a_trusted_hop_followed_by_an_empty_entry_when_ten_failures_arrive_then_they_are_throttled_on_their_own() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN ten failures send a trusted hop followed by an empty entry
    fail_logins_for_ten_users(&fx, |_| Some("127.0.0.1,".to_string()));

    // THEN they are throttled on their own and the proxy address stays usable
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "127.0.0.1,", "thewatcher", ADMIN_PASSWORD),
        429
    );
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
}

#[test]
fn given_an_empty_entry_followed_by_a_trusted_hop_when_ten_failures_arrive_then_they_are_throttled_on_their_own() {
    // GIVEN a second API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN ten failures send an empty entry followed by a trusted hop
    fail_logins_for_ten_users(&fx, |_| Some(",127.0.0.1".to_string()));

    // THEN they are throttled on their own and the proxy address stays usable
    assert_eq!(
        attempt_login_via_proxy(&fx.client, ",127.0.0.1", "thewatcher", ADMIN_PASSWORD),
        429
    );
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
}

#[test]
fn given_a_leading_empty_x_forwarded_for_line_when_ten_failures_arrive_then_they_are_throttled_as_unknown_client() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);
    let malformed = [("X-Forwarded-For", ""), ("X-Forwarded-For", "203.0.113.7")];

    // WHEN ten failures send an empty header line followed by a line with an address
    for i in 0..10 {
        let user = format!("spray-user-{i}");
        assert_eq!(attempt_login(&fx.client, &user, "wrong-password", &malformed), 401);
    }

    // THEN they are throttled as unknown-client, not as the address on the second line
    assert_eq!(
        attempt_login(&fx.client, "thewatcher", "wrong-password", &malformed),
        429
    );
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.7", "thewatcher", ADMIN_PASSWORD),
        200
    );
}

#[test]
fn given_a_login_that_outlives_its_window_when_a_newer_window_counts_a_failure_then_its_release_leaves_that_slot_alone()
{
    // GIVEN an API server with a controllable clock and a 3 second throttle window
    let (clock_ms, clock) = manual_clock(1_000_000);
    let hold_next = Arc::new(AtomicBool::new(true));
    let (in_flight_tx, in_flight_rx) = mpsc::channel::<()>();
    let in_flight_tx = Mutex::new(in_flight_tx);
    let proceed = Gate::new();
    let _opens_on_exit = OpenOnDrop(Arc::clone(&proceed));
    let hook_proceed = Arc::clone(&proceed);
    let hook_hold = Arc::clone(&hold_next);
    let hook: AfterReservationHook = Arc::new(move |_| {
        // Park only the first attempt, after its slot was counted.
        if hook_hold.swap(false, Ordering::SeqCst) {
            let _ = in_flight_tx.lock().unwrap_or_else(|p| p.into_inner()).send(());
            hook_proceed.wait(Duration::from_secs(15));
        }
    });
    let fx = fixture(3000, &[], |api| api.set_login_test_hooks(Some(clock), Some(hook)));

    // WHEN a correct login is still verifying while the window expires and a new failure arrives
    let port = fx.api.port();
    let slow = thread::spawn(move || {
        let body = json!({ "login": "thewatcher", "password": ADMIN_PASSWORD }).to_string();
        HttpClient::new(port)
            .post_json("/api/login", &[], &body)
            .map_or(0, |reply| reply.status)
    });
    in_flight_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the first attempt reached the hook");
    clock_ms.fetch_add(10_000, Ordering::SeqCst); // the first attempt's window has long expired
    assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 401);
    proceed.open();
    assert_eq!(slow.join().expect("slow client"), 200);

    // AND four more failures follow in the new window
    for _ in 0..4 {
        assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 401);
    }

    // THEN all five failures count, so the account is locked out
    assert_eq!(attempt_login(&fx.client, "thewatcher", "wrong-password", &[]), 429);
}

#[test]
fn given_junk_left_of_the_client_address_when_ten_failures_arrive_then_they_are_throttled_as_unknown_client() {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN ten failures send junk before a valid client address
    fail_logins_for_ten_users(&fx, |_| Some("junk, 203.0.113.9".to_string()));

    // THEN they are throttled as unknown-client, not as the address after the junk
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "junk, 203.0.113.9", "thewatcher", ADMIN_PASSWORD),
        429
    );
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "203.0.113.9", "thewatcher", ADMIN_PASSWORD),
        200
    );
}

// ── The throttle counts by the lower-cased login (ADR-0020) ─────────────────

#[test]
fn given_five_bad_passwords_in_different_capitals_when_the_login_is_tried_again_then_the_one_allowance_is_spent_and_it_is_locked_out()
 {
    // GIVEN an API server with a frozen clock
    let fx = plain(60_000, &[]);

    // WHEN five bad passwords arrive for the same address typed in different capitals
    for login in ["Bob@x.test", "bob@x.test", "BOB@X.TEST", "bOb@x.test", "boB@X.test"] {
        assert_eq!(attempt_login(&fx.client, login, "wrong-password", &[]), 401, "{login}");
    }

    // THEN every spelling is locked out: they share one allowance
    for login in ["bob@x.test", "Bob@x.test", "BOB@X.TEST"] {
        assert_eq!(attempt_login(&fx.client, login, "wrong-password", &[]), 429, "{login}");
    }
}

#[test]
fn given_fifty_clients_failing_once_in_different_capitals_when_a_fifty_first_tries_then_the_login_is_refused_account_wide()
 {
    // GIVEN an API server that trusts 127.0.0.1 as a reverse proxy
    let fx = plain(60_000, &["127.0.0.1"]);

    // WHEN fifty clients each fail once for one address, spelled differently by each
    for i in 1..=50 {
        let login = if i % 2 == 0 { "Ghost@x.test" } else { "gHOST@X.test" };
        assert_eq!(
            attempt_login_via_proxy(&fx.client, &format!("192.0.2.{i}"), login, "wrong-password"),
            401
        );
    }

    // THEN a fifty-first client is refused whatever its capitals
    assert_eq!(
        attempt_login_via_proxy(&fx.client, "192.0.2.200", "ghost@x.test", "wrong-password"),
        429
    );
}

#[test]
fn given_logins_over_the_length_limit_when_they_are_sent_then_they_are_a_400_the_throttle_does_not_count_and_254_bytes_is_still_a_credential_failure()
 {
    // GIVEN an API server with a frozen clock
    let fx = plain(60_000, &[]);
    let at_limit = format!("{}@x.test", "a".repeat(254 - "@x.test".len()));
    let over_limit = format!("{}@x.test", "a".repeat(255 - "@x.test".len()));
    assert_eq!(at_limit.len(), 254);
    assert_eq!(over_limit.len(), 255);

    // WHEN twelve over-long logins are sent
    // THEN each is a 400 "login or password invalid" and none counts against the throttle
    for _ in 0..12 {
        let body = json!({ "login": over_limit, "password": "wrong-password" }).to_string();
        let reply = fx
            .client
            .post_json("/api/login", &[], &body)
            .expect("the server answers");
        assert_eq!(reply.status, 400);
        assert_eq!(reply.json()["error"], "login or password invalid");
    }
    // AND a login of exactly 254 bytes is an ordinary failed sign-in
    assert_eq!(attempt_login(&fx.client, &at_limit, "wrong-password", &[]), 401);
    // AND the admin can still sign in from this address
    assert_eq!(attempt_login(&fx.client, "thewatcher", ADMIN_PASSWORD, &[]), 200);
}
