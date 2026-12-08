//! ZeroMQ socket settings (port of `common/zmq_limits.hpp`,
//! `common/zmq_liveness.hpp` and `common/zmq_retry.hpp`).

use thewatcher_agent::zmq_settings::{self, retry_on_eintr};

#[test]
fn given_the_sec_02_limits_when_read_then_they_match_the_cpp_server() {
    // GIVEN the shared limits
    // WHEN they are read
    // THEN they equal the values in common/zmq_limits.hpp
    assert_eq!(zmq_settings::ENROLL_MAX_MESSAGE_BYTES, 64 * 1024);
    assert_eq!(zmq_settings::DATA_PLANE_MAX_MESSAGE_BYTES, 4 * 1024 * 1024);
    assert_eq!(zmq_settings::HANDSHAKE_IVL_MS, 10_000);
    assert_eq!(zmq_settings::ENROLL_SEND_TIMEOUT_MS, 5_000);
}

#[test]
fn given_a_fresh_socket_when_liveness_is_applied_then_heartbeats_and_keepalive_are_set() {
    // GIVEN a DEALER with libzmq's defaults
    let ctx = zmq::Context::new();
    let socket = ctx.socket(zmq::DEALER).expect("dealer");

    // WHEN the liveness settings are applied
    zmq_settings::apply_connection_liveness(&socket).expect("options are accepted");

    // THEN ZMTP heartbeats are 10 s / 30 s / 30 s and TCP keepalive is 60 / 10 / 3
    assert_eq!(socket.get_heartbeat_ivl().expect("ivl"), 10_000);
    assert_eq!(socket.get_heartbeat_timeout().expect("timeout"), 30_000);
    assert_eq!(socket.get_heartbeat_ttl().expect("ttl"), 30_000);
    assert_eq!(socket.get_tcp_keepalive().expect("keepalive"), 1);
    assert_eq!(socket.get_tcp_keepalive_idle().expect("idle"), 60);
    assert_eq!(socket.get_tcp_keepalive_intvl().expect("interval"), 10);
    assert_eq!(socket.get_tcp_keepalive_cnt().expect("count"), 3);
}

#[test]
fn given_a_call_interrupted_twice_when_retried_then_it_runs_again_and_returns_its_value() {
    // GIVEN an operation that reports EINTR twice before it succeeds
    let mut calls = 0;
    let operation = || {
        calls += 1;
        if calls <= 2 { Err(zmq::Error::EINTR) } else { Ok(calls) }
    };

    // WHEN it is run through the retry helper
    let result = retry_on_eintr(operation);

    // THEN the third attempt's value comes back
    assert_eq!(result, Ok(3));
}

#[test]
fn given_a_call_that_fails_for_another_reason_when_retried_then_the_error_comes_back_at_once() {
    // GIVEN an operation that fails with EAGAIN
    let mut calls = 0;
    let operation = || -> zmq::Result<()> {
        calls += 1;
        Err(zmq::Error::EAGAIN)
    };

    // WHEN it is run through the retry helper
    let result = retry_on_eintr(operation);

    // THEN the error is returned unchanged after a single attempt
    assert_eq!(result, Err(zmq::Error::EAGAIN));
    assert_eq!(calls, 1);
}
