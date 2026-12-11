//! ApiServer startup and shutdown (port of the framework scenarios of
//! `server_tests/api_server_test.cpp`).

mod support;

use std::sync::Arc;

use support::api::{ApiFixture, HttpClient, login_as_default_admin};
use thewatcher_server::api::{ApiServer, DEFAULT_LOGIN_IP_WINDOW_MS, DEFAULT_LOGIN_LOCKOUT_MS};
use thewatcher_server::store::make_store;
use thewatcher_server::zap::ZapHandler;

#[test]
fn given_an_api_server_on_port_0_when_started_then_it_reports_a_non_zero_port_and_answers_http() {
    // GIVEN an API server configured with port 0
    let ctx = zmq::Context::new();
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    let zap = Arc::new(ZapHandler::new(&ctx).unwrap());
    let api = ApiServer::new(
        store,
        zap,
        "127.0.0.1",
        0,
        DEFAULT_LOGIN_LOCKOUT_MS,
        DEFAULT_LOGIN_IP_WINDOW_MS,
    )
    .unwrap();

    // WHEN it is started
    api.start().unwrap();

    // THEN it reports a non-zero port and answers HTTP on it
    assert!(api.port() > 0);
    let mut client = HttpClient::new(api.port());
    assert!(login_as_default_admin(&mut client));
    api.stop();
}

#[test]
fn given_an_api_server_for_an_address_this_host_does_not_own_when_started_then_start_fails() {
    // GIVEN an API server configured for an address this host does not own
    // (192.0.2.1 is TEST-NET-1, RFC 5737: never a local address, so bind() fails with
    // EADDRNOTAVAIL; a busy port is not a reliable failure on every platform)
    let ctx = zmq::Context::new();
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    let zap = Arc::new(ZapHandler::new(&ctx).unwrap());
    let api = ApiServer::new(
        store,
        zap,
        "192.0.2.1",
        0,
        DEFAULT_LOGIN_LOCKOUT_MS,
        DEFAULT_LOGIN_IP_WINDOW_MS,
    )
    .unwrap();

    // WHEN it is started
    let started = api.start();

    // THEN start() fails instead of returning as if it were listening
    let error = started.expect_err("the bind must fail");
    assert!(
        error.to_string().starts_with("Failed to bind REST API on 192.0.2.1:0"),
        "{error}"
    );
}

#[test]
fn given_a_port_that_is_taken_when_a_second_server_starts_on_it_then_start_fails() {
    // GIVEN a running API server on an OS-assigned port
    let first = ApiFixture::new();

    // WHEN a second server is started on the same port
    let ctx = zmq::Context::new();
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    let zap = Arc::new(ZapHandler::new(&ctx).unwrap());
    let second = ApiServer::new(
        store,
        zap,
        "127.0.0.1",
        first.api.port(),
        DEFAULT_LOGIN_LOCKOUT_MS,
        DEFAULT_LOGIN_IP_WINDOW_MS,
    )
    .unwrap();

    // THEN start() reports the failed bind
    assert!(second.start().is_err());
}

#[test]
fn given_an_admin_when_an_unsafe_request_carries_an_origin_that_merely_starts_with_127_then_it_is_refused() {
    // GIVEN a logged-in admin talking to the API on 127.0.0.1
    let mut fx = ApiFixture::new();
    assert!(login_as_default_admin(&mut fx.client));

    // WHEN an unsafe request carries an Origin whose DNS name starts with "127."
    let reply = fx
        .client
        .post_json(
            "/api/users",
            &[("Origin", "http://127.attacker.example")],
            r#"{"login":"spoofed@x.test","password":"spoofed-password-1"}"#,
        )
        .unwrap();

    // THEN the request is refused
    assert_eq!(reply.status, 403);
}

#[test]
fn given_an_admin_when_a_loopback_dashboard_on_another_port_posts_then_it_is_allowed() {
    // GIVEN a logged-in admin talking to the API on 127.0.0.1
    let mut fx = ApiFixture::new();
    assert!(login_as_default_admin(&mut fx.client));

    // WHEN the same request comes from a loopback dashboard on another port
    let reply = fx
        .client
        .post_json(
            "/api/users",
            &[("Origin", "http://127.0.0.1:5173")],
            r#"{"login":"dev-dashboard@x.test","password":"dev-dashboard-password-1"}"#,
        )
        .unwrap();

    // THEN it is allowed
    assert_eq!(reply.status, 200);
}

#[test]
fn given_a_server_just_started_when_stop_is_called_then_it_returns_promptly() {
    // GIVEN an API server that has just been started
    let ctx = zmq::Context::new();
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    let zap = Arc::new(ZapHandler::new(&ctx).unwrap());
    let api = Arc::new(
        ApiServer::new(
            store,
            zap,
            "127.0.0.1",
            0,
            DEFAULT_LOGIN_LOCKOUT_MS,
            DEFAULT_LOGIN_IP_WINDOW_MS,
        )
        .unwrap(),
    );
    api.start().unwrap();

    // WHEN stop() is called before the accept loop has had time to run
    let (done, finished) = std::sync::mpsc::channel();
    let stopping = Arc::clone(&api);
    let worker = std::thread::spawn(move || {
        stopping.stop();
        let _ = done.send(());
    });

    // THEN stop() returns instead of waiting on a listener that never ends
    assert!(finished.recv_timeout(std::time::Duration::from_secs(10)).is_ok());
    worker.join().unwrap();
}

#[test]
fn given_a_server_that_was_never_started_when_stop_is_called_then_it_returns_without_error() {
    // GIVEN an API server that was never started
    let ctx = zmq::Context::new();
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    let zap = Arc::new(ZapHandler::new(&ctx).unwrap());
    let api = ApiServer::new(
        store,
        zap,
        "127.0.0.1",
        0,
        DEFAULT_LOGIN_LOCKOUT_MS,
        DEFAULT_LOGIN_IP_WINDOW_MS,
    )
    .unwrap();

    // WHEN stop() is called (twice)
    api.stop();
    api.stop();

    // THEN it returns and the server can still be started afterwards
    api.start().unwrap();
    assert!(api.port() > 0);
}

#[test]
fn given_a_stopped_server_when_a_client_connects_then_the_port_no_longer_answers() {
    // GIVEN a running server
    let fx = ApiFixture::new();
    let client = HttpClient::new(fx.api.port());
    assert!(client.get("/api/session", &[]).is_some());

    // WHEN it is stopped
    fx.api.stop();

    // THEN nothing answers on its port
    assert!(client.get("/api/session", &[]).is_none());
}
