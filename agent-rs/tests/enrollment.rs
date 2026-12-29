//! Enrollment against scripted servers: approval, pending polling, bad
//! replies, fresh sockets and prompt stops (port of
//! `agent_tests/enrollment_test.cpp`; issues #83, #86, #160).

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use support::*;
use thewatcher::crypto::{generate_curve_keypair, server_public_key_fingerprint};
use thewatcher::proto::{EnrollResponse, pack};
use thewatcher::stop::StopSource;
use thewatcher_agent::enrollment::{EnrollError, EnrollOutcome, EnrollTimings, enroll};

fn timings(recv_timeout_ms: u64) -> EnrollTimings {
    EnrollTimings {
        poll_interval: Duration::ZERO,
        recv_timeout: Duration::from_millis(recv_timeout_ms),
    }
}

#[test]
fn given_a_server_that_approves_at_once_when_enrolling_then_the_key_and_fingerprint_are_learned() {
    // GIVEN an enrollment server that approves the first request
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-test-immediate", server.endpoint());
    server.reply_once(&config.agent_id, true, &server_keys.public_key_z85);
    let ctx = zmq::Context::new();

    // WHEN the agent enrolls
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(500));
    server.join();

    // THEN it is approved and the server key and its fingerprint are stored
    assert!(matches!(outcome, Ok(EnrollOutcome::Approved)), "{outcome:?}");
    assert_eq!(config.server_public_key, server_keys.public_key_z85);
    assert_eq!(
        config.server_public_key_fingerprint,
        server_public_key_fingerprint(&server_keys.public_key_z85)
    );
}

#[test]
fn given_an_enrollment_token_when_enrolling_then_the_request_carries_the_agents_identity_and_token() {
    // GIVEN an agent configured with an enrollment token (SEC-05)
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-test-request", server.endpoint());
    config.enrollment_token = "s3cret-token".to_string();
    server.reply_once(&config.agent_id, true, &server_keys.public_key_z85);
    let ctx = zmq::Context::new();

    // WHEN the agent enrolls
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(500));
    server.join();

    // THEN it is approved, and the server saw the agent id, public key, this host's name and platform, and the token
    assert!(matches!(outcome, Ok(EnrollOutcome::Approved)), "{outcome:?}");
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].agent_id, "enroll-test-request");
    assert_eq!(requests[0].curve_public_key_z85, config.agent_public_key);
    assert_eq!(requests[0].hostname, thewatcher::sysinfo::hostname());
    assert_eq!(requests[0].platform, thewatcher::sysinfo::platform_string());
    assert_eq!(requests[0].enrollment_token, "s3cret-token");
}

#[test]
fn given_a_server_that_rejects_when_enrolling_then_enrollment_fails_with_its_message() {
    // GIVEN a server that answers "rejected"
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-test-rejected", server.endpoint());
    let rejection = EnrollResponse {
        approved: false,
        message: "rejected by an administrator".to_string(),
        ..EnrollResponse::default()
    };
    server.reply_raw_once(response_frame_bytes(&config.agent_id, pack(&rejection)));
    let ctx = zmq::Context::new();

    // WHEN the agent enrolls
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(500));

    // THEN it gives up instead of polling, and learns no key
    let error = outcome.expect_err("a rejection is an error");
    assert!(matches!(error, EnrollError::Rejected(_)));
    assert_eq!(error.to_string(), "Enrollment rejected: rejected by an administrator");
    assert!(config.server_public_key.is_empty());
}

#[test]
fn given_a_pinned_server_key_when_the_approval_carries_another_then_enrollment_fails_and_the_pin_stays() {
    // GIVEN a config pinned to a server key and fingerprint
    let original = generate_curve_keypair().expect("original keys");
    let changed = generate_curve_keypair().expect("changed keys");
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-test-pin", server.endpoint());
    config.server_public_key = original.public_key_z85.clone();
    config.server_public_key_fingerprint = server_public_key_fingerprint(&original.public_key_z85);
    server.reply_once(&config.agent_id, true, &changed.public_key_z85);
    let ctx = zmq::Context::new();

    // WHEN enrollment receives an approval for a different server key
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(500));

    // THEN the configured key pin fires, before the fingerprint comparison
    assert_eq!(
        outcome.expect_err("the pin must hold").to_string(),
        "Enrollment server key does not match configured key"
    );
    assert_eq!(config.server_public_key, original.public_key_z85);
}

#[test]
fn given_no_server_at_first_when_it_comes_online_after_a_receive_timeout_then_enrollment_recovers() {
    // GIVEN an enrollment endpoint where nothing answers yet
    let reserved = ReservedEndpoint::new();
    let mut config = agent_config("enroll-test-recovery", reserved.endpoint());
    let stop = StopSource::new();
    let token = stop.token();
    let enrolled = Arc::new(AtomicBool::new(false));
    let enrolled_flag = Arc::clone(&enrolled);
    let ctx = zmq::Context::new();

    // WHEN enrollment runs and the server appears after the first receive timeout
    let enroller = thread::spawn(move || {
        let outcome = enroll(&mut config, &ctx, &token, &timings(300));
        enrolled_flag.store(matches!(outcome, Ok(EnrollOutcome::Approved)), Ordering::SeqCst);
    });
    thread::sleep(Duration::from_millis(500));
    let server_ctx = zmq::Context::new();
    let rep = server_ctx.socket(zmq::REP).expect("rep");
    rep.set_linger(0).expect("linger");
    rep.set_rcvtimeo(3000).expect("receive timeout");
    rep.bind(&reserved.release()).expect("bind");
    if rep.recv_bytes(0).is_ok() {
        let keys = generate_curve_keypair().expect("server keys");
        rep.send(
            enroll_response_bytes("enroll-test-recovery", true, &keys.public_key_z85),
            0,
        )
        .expect("reply");
    }
    let finished = eventually(Duration::from_secs(5), Duration::from_millis(20), || {
        enrolled.load(Ordering::SeqCst)
    });
    stop.request_stop();
    enroller.join().expect("the enroller panicked");

    // THEN enrollment completed on a later attempt
    assert!(finished);
}

#[test]
fn given_a_reply_that_is_not_a_frame_when_enrolling_then_it_asks_again_until_the_real_approval() {
    // GIVEN a server that first sends bytes that are not a frame, then a truncated one, then approves
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut config = agent_config("enroll-test-malformed", "");
    let server = ScriptedEnrollServer::new(
        vec![b"definitely not a frame".to_vec(), vec![0, 0, 0]],
        &config.agent_id,
        Some(&server_keys.public_key_z85),
    );
    config.enrollment_address = server.endpoint().to_string();
    let ctx = zmq::Context::new();

    // WHEN the agent enrolls
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(2000));

    // THEN it kept asking until the genuine approval (issue #160)
    assert!(matches!(outcome, Ok(EnrollOutcome::Approved)), "{outcome:?}");
    assert_eq!(server.requests(), 3);
    assert_eq!(config.server_public_key, server_keys.public_key_z85);
}

#[test]
fn given_a_frame_with_an_undecodable_payload_when_enrolling_then_the_second_request_succeeds() {
    // GIVEN a server that first answers with a valid frame carrying a garbage payload
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut config = agent_config("enroll-test-bad-payload", "");
    let server = ScriptedEnrollServer::new(
        vec![response_frame_bytes(&config.agent_id, vec![0xff, 0xff, 0xff])],
        &config.agent_id,
        Some(&server_keys.public_key_z85),
    );
    config.enrollment_address = server.endpoint().to_string();
    let ctx = zmq::Context::new();

    // WHEN the agent enrolls
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(2000));

    // THEN the second request is answered and enrollment succeeds (issue #160)
    assert!(matches!(outcome, Ok(EnrollOutcome::Approved)), "{outcome:?}");
    assert_eq!(server.requests(), 2);
    assert_eq!(config.server_public_key, server_keys.public_key_z85);
}

#[test]
fn given_a_server_that_answers_pending_twice_when_enrolling_then_it_enrolls_on_the_third_request() {
    // GIVEN a server that answers pending twice and then approves
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut config = agent_config("enroll-test-pending", "");
    let pending = enroll_response_bytes(&config.agent_id, false, "");
    let server = ScriptedEnrollServer::new(
        vec![pending.clone(), pending],
        &config.agent_id,
        Some(&server_keys.public_key_z85),
    );
    config.enrollment_address = server.endpoint().to_string();
    let ctx = zmq::Context::new();

    // WHEN the agent enrolls
    let outcome = enroll(&mut config, &ctx, &stop_after_30_s(), &timings(2000));

    // THEN it asked three times and learned the key (issue #86)
    assert!(matches!(outcome, Ok(EnrollOutcome::Approved)), "{outcome:?}");
    assert_eq!(server.requests(), 3);
    assert_eq!(config.server_public_key, server_keys.public_key_z85);
}

/// A ROUTER that reads requests and never answers unless told to.
struct RouterStub {
    router: zmq::Socket,
    _ctx: zmq::Context,
    endpoint: String,
}

impl RouterStub {
    fn new() -> Self {
        let ctx = zmq::Context::new();
        let router = ctx.socket(zmq::ROUTER).expect("router");
        router.set_linger(0).expect("linger");
        router.bind("tcp://127.0.0.1:*").expect("bind");
        let endpoint = router.get_last_endpoint().expect("endpoint").expect("UTF-8");
        Self {
            router,
            _ctx: ctx,
            endpoint,
        }
    }

    /// Reads one request within `wait`; returns its identity frame.
    fn recv_request(&self, wait: Duration) -> Option<Vec<u8>> {
        let mut items = [self.router.as_poll_item(zmq::POLLIN)];
        zmq::poll(&mut items, i64::try_from(wait.as_millis()).expect("small wait")).expect("poll");
        if !items[0].is_readable() {
            return None;
        }
        let mut parts = self.router.recv_multipart(0).expect("a request");
        assert_eq!(parts.len(), 3, "identity, delimiter, payload");
        Some(parts.swap_remove(0))
    }

    fn reply(&self, identity: &[u8], reply: &[u8]) {
        self.router
            .send_multipart([identity, &[], reply], 0)
            .expect("send the reply");
    }
}

#[test]
fn given_a_server_that_ignores_the_first_request_when_the_second_is_approved_then_enrollment_completes_on_a_fresh_socket()
 {
    // GIVEN a ROUTER that ignores the first request
    let stub = RouterStub::new();
    let server_keys = generate_curve_keypair().expect("server keys");
    let mut config = agent_config("enroll-test-fresh-socket", &stub.endpoint);
    let stop = StopSource::new();
    let token = stop.token();
    let ctx = zmq::Context::new();
    let enroller = thread::spawn(move || {
        let outcome = enroll(&mut config, &ctx, &token, &timings(300));
        (outcome, config)
    });

    // WHEN the second request, which can only come from a new socket, is approved
    let first = stub.recv_request(Duration::from_secs(5));
    let second = stub.recv_request(Duration::from_secs(5));
    let identities_differ = first != second;
    if let Some(identity) = &second {
        stub.reply(
            identity,
            &enroll_response_bytes("enroll-test-fresh-socket", true, &server_keys.public_key_z85),
        );
    }
    let (outcome, config) = enroller.join().expect("the enroller panicked");

    // THEN enrollment completes, and the retry came from a socket with a different identity
    assert!(first.is_some() && second.is_some());
    assert!(identities_differ);
    assert!(matches!(outcome, Ok(EnrollOutcome::Approved)), "{outcome:?}");
    assert_eq!(config.server_public_key, server_keys.public_key_z85);
}

#[test]
fn given_a_server_that_never_answers_when_a_stop_is_requested_then_enroll_returns_within_a_second() {
    // GIVEN a server that never answers and a 5 s receive timeout with a 10 s retry interval
    let stub = RouterStub::new();
    let mut config = agent_config("enroll-test-stop", &stub.endpoint);
    let stop = StopSource::new();
    let token = stop.token();
    let ctx = zmq::Context::new();
    let enroller = thread::spawn(move || {
        let timings = EnrollTimings {
            poll_interval: Duration::from_secs(10),
            recv_timeout: Duration::from_secs(5),
        };
        enroll(&mut config, &ctx, &token, &timings)
    });
    assert!(stub.recv_request(Duration::from_secs(5)).is_some());

    // WHEN a stop is requested while the agent waits for the reply
    let requested = Instant::now();
    stop.request_stop();
    let outcome = enroller.join().expect("the enroller panicked");

    // THEN enroll returns at once, reporting the stop rather than an approval
    assert!(requested.elapsed() < Duration::from_secs(1));
    assert!(matches!(outcome, Ok(EnrollOutcome::Stopped)));
}

#[test]
fn given_a_stop_during_the_retry_wait_when_the_server_answers_pending_then_enroll_returns_promptly() {
    // GIVEN a server that answers pending, and a 30 s wait before the next request
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-test-stop-wait", server.endpoint());
    server.reply_once(&config.agent_id, false, "");
    let stop = StopSource::new();
    let token = stop.token();
    let ctx = zmq::Context::new();
    let enroller = thread::spawn(move || {
        let timings = EnrollTimings {
            poll_interval: Duration::from_secs(30),
            recv_timeout: Duration::from_secs(2),
        };
        enroll(&mut config, &ctx, &token, &timings)
    });
    server.join();

    // WHEN a stop is requested during the wait
    thread::sleep(Duration::from_millis(100));
    let requested = Instant::now();
    stop.request_stop();
    let outcome = enroller.join().expect("the enroller panicked");

    // THEN the wait is cut short
    assert!(requested.elapsed() < Duration::from_secs(1));
    assert!(matches!(outcome, Ok(EnrollOutcome::Stopped)));
}

#[test]
fn given_a_stop_requested_before_enrolling_when_enroll_is_called_then_it_sends_nothing() {
    // GIVEN a stop that was requested before enrollment began
    let mut server = EnrollReplyServer::new();
    let mut config = agent_config("enroll-test-early-stop", server.endpoint());
    let stop = StopSource::new();
    stop.request_stop();
    let ctx = zmq::Context::new();

    // WHEN enroll is called
    let outcome = enroll(&mut config, &ctx, &stop.token(), &timings(500));
    server.join();

    // THEN it reports the stop without having asked the server anything
    assert!(matches!(outcome, Ok(EnrollOutcome::Stopped)));
    assert!(server.requests().is_empty());
}

#[test]
fn given_a_reserved_endpoint_when_a_server_binds_it_then_the_port_is_taken_until_it_is_released() {
    // GIVEN a reserved endpoint and a server socket
    let reserved = ReservedEndpoint::new();
    let ctx = zmq::Context::new();
    let rep = ctx.socket(zmq::REP).expect("rep");
    rep.set_linger(0).expect("linger");

    // WHEN the server binds it while it is reserved, and again once it is released
    let while_reserved = rep.bind(reserved.endpoint());
    let endpoint = reserved.release();
    let after_release = rep.bind(&endpoint);

    // THEN only the bind after the release succeeds
    assert!(while_reserved.is_err(), "the reserved port could be bound");
    assert!(
        after_release.is_ok(),
        "the released port could not be bound: {after_release:?}"
    );
}
