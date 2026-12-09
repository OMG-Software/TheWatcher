//! Login timing tests, SEC-12 (port of the timing scenario of
//! `server_tests/login_rate_limit_test.cpp`).
//!
//! A failed login for an unknown or disabled username must cost about as much
//! as a wrong password for a real one, or the response time tells an attacker
//! which usernames exist. Each comparison times real password hashing, so
//! these tests live in their own test binary and hold one lock while they
//! measure: Catch2 ran the C++ scenarios one at a time, while the Rust harness
//! runs a file's tests on parallel threads, whose hashing would skew the
//! timings. Cargo runs test binaries one after another.

mod support;

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde_json::json;
use support::api::{ApiFixture, HttpClient, login_as_default_admin};
use thewatcher_server::store::make_store;

/// Held by each test for its whole run, so no two measure at once.
static MEASURING: Mutex<()> = Mutex::new(());

fn measuring_alone() -> MutexGuard<'static, ()> {
    // A failed test poisons the lock; the next one may still measure.
    MEASURING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn attempt_login(client: &HttpClient, username: &str, password: &str, forwarded_for: &str) -> u16 {
    let body = json!({ "username": username, "password": password }).to_string();
    client
        .post_json("/api/login", &[("X-Forwarded-For", forwarded_for)], &body)
        .expect("the server answers")
        .status
}

/// The median time of three failed logins, each from its own forwarded client
/// address so that no throttle answers early.
fn median_ms(client: &HttpClient, user: &str, pass: &str, prefix: &str) -> f64 {
    let mut samples = Vec::new();
    for i in 0..3 {
        let address = format!("{prefix}{}", i + 1);
        let start = Instant::now();
        assert_eq!(attempt_login(client, user, pass, &address), 401);
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(f64::total_cmp);
    samples[1]
}

/// The default admin plus a disabled user "sleeper"; a client with no session.
/// Loopback is a trusted proxy, so the forwarded addresses count.
fn fixture_with_disabled_user() -> (ApiFixture, HttpClient) {
    let proxies = vec!["127.0.0.1".to_string()];
    let fx = ApiFixture::with_options(
        make_store("sqlite", ":memory:", &crate::support::initial_admin_password).expect("open store"),
        60_000,
        60_000,
        move |api| {
            api.set_trusted_proxies(&proxies);
        },
    );
    let mut admin = HttpClient::new(fx.api.port());
    assert!(login_as_default_admin(&mut admin));
    let body = json!({ "username": "sleeper", "password": "sleeper-password", "role": "global_viewer" }).to_string();
    let created = admin.post_json("/api/users", &[], &body).expect("answer");
    assert_eq!(created.status, 200);
    let user_id = created.json()["user_id"].as_i64().expect("user_id");
    let disabled = admin
        .put_json(&format!("/api/users/{user_id}/disable"), &[], "")
        .expect("answer");
    assert_eq!(disabled.status, 200);
    let anon = HttpClient::new(fx.api.port());
    (fx, anon)
}

#[test]
fn given_an_unknown_username_when_logins_fail_then_they_take_a_comparable_time_to_a_wrong_password() {
    let _alone = measuring_alone();
    // GIVEN the default admin and a disabled user
    let (_fx, anon) = fixture_with_disabled_user();

    // WHEN a login is attempted for an existing user with the wrong password
    let known = median_ms(&anon, "thewatcher", "wrong-password", "198.51.100.");

    // THEN an unknown username takes a comparable time
    assert!(median_ms(&anon, "no-such-user", "wrong-password", "198.51.101.") > known * 0.5);
}

#[test]
fn given_a_disabled_username_when_logins_fail_then_they_take_a_comparable_time_to_a_wrong_password() {
    let _alone = measuring_alone();
    // GIVEN the default admin and a disabled user
    let (_fx, anon) = fixture_with_disabled_user();

    // WHEN a login is attempted for an existing user with the wrong password
    let known = median_ms(&anon, "thewatcher", "wrong-password", "198.51.100.");

    // THEN a disabled username takes a comparable time
    assert!(median_ms(&anon, "sleeper", "sleeper-password", "198.51.102.") > known * 0.5);
}
