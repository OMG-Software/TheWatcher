//! Transport-level hardening tests for the server's ZeroMQ sockets. Port of
//! `server_tests/server_transport_test.cpp`.
//!
//! Covers SEC-01 (unauthenticated remote crash via multipart enrollment
//! message) and the enrollment side of SEC-02 (`ZMQ_MAXMSGSIZE` on the
//! enrollment REP socket), plus a short data-plane message.

mod support;

use support::enrollment_client::{
    PLACEHOLDER_KEY, encode_enrollment, make_enroll_request, send_enrollment, valid_request as valid_for,
};
use support::server_runner::{ServerRunner, make_in_memory_server_config};
use thewatcher::proto::{self, EnrollRequest, EnrollResponse};

/// A well-formed request; `token` is the global tenant's when the test needs
/// it accepted, empty when the request never reaches the token check.
fn valid_request(agent_id: &str, token: &str) -> EnrollRequest {
    make_enroll_request(agent_id, PLACEHOLDER_KEY, "transport-test-host", token)
}

fn running_server() -> ServerRunner {
    let runner = ServerRunner::new(make_in_memory_server_config());
    assert!(runner.startup.wait().started);
    assert_eq!(runner.error(), None);
    runner
}

struct Dealer {
    socket: zmq::Socket,
    _ctx: zmq::Context,
}

fn connect_dealer(endpoint: &str) -> Dealer {
    let ctx = zmq::Context::new();
    let socket = ctx.socket(zmq::DEALER).expect("create a DEALER");
    socket.set_linger(0).expect("set linger");
    socket.set_rcvtimeo(2000).expect("set the receive timeout");
    socket.connect(endpoint).expect("connect");
    Dealer { socket, _ctx: ctx }
}

/// Asserts the server still answers a well-formed enrollment with "pending approval".
fn require_valid_enrollment_answered(runner: &ServerRunner, agent_id: &str) {
    let response = send_enrollment(
        &runner.config.enrollment_address,
        &encode_enrollment(&valid_request(agent_id, &runner.enrollment_token())),
    )
    .expect("the server answers a valid enrollment");
    assert!(!response.approved);
    assert_eq!(response.message, "pending approval");
    assert_eq!(runner.error(), None);
}

/// Sends the wire shape `[""][payload][extra]`: a REQ-compatible envelope
/// whose payload has two parts. REP delivers both parts to the application
/// with rcvmore set, the exact shape that used to crash the C++ server.
fn send_delimited_multipart(dealer: &Dealer, agent_id: &str) {
    let encoded = encode_enrollment(&valid_request(agent_id, ""));
    dealer.socket.send(&[][..], zmq::SNDMORE).expect("send the delimiter");
    dealer
        .socket
        .send(&encoded[..], zmq::SNDMORE)
        .expect("send the payload");
    dealer
        .socket
        .send(&b"trailing-frame"[..], 0)
        .expect("send the extra part");
}

#[test]
fn given_a_delimited_multipart_enrollment_message_when_a_dealer_sends_it_then_the_server_replies_with_an_error() {
    // GIVEN a running server with an empty store
    let runner = running_server();

    // WHEN a DEALER sends a delimited multipart enrollment message
    let dealer = connect_dealer(&runner.config.enrollment_address);
    send_delimited_multipart(&dealer, "multipart-agent");

    // THEN the server replies with an error and keeps running
    // REP replies arrive as [empty delimiter][payload]; collect the whole
    // envelope and keep the last non-empty part for decoding.
    let mut reply_payload = Vec::new();
    loop {
        let part = dealer.socket.recv_bytes(0).expect("a reply part");
        if !part.is_empty() {
            reply_payload = part;
        }
        if !dealer.socket.get_rcvmore().expect("rcvmore") {
            break;
        }
    }
    assert!(!reply_payload.is_empty());
    let frame = proto::decode_frame(&reply_payload).expect("the reply is a frame");
    let response = proto::unpack::<EnrollResponse>(&frame.payload).expect("the reply is an EnrollResponse");
    assert!(!response.approved);
    assert_eq!(response.message, "multipart enrollment not supported");
    assert_eq!(runner.error(), None);
}

#[test]
fn given_a_delimited_multipart_enrollment_message_when_a_valid_enrollment_follows_then_it_is_still_answered() {
    // GIVEN a running server that was sent a delimited multipart enrollment message
    let runner = running_server();
    let dealer = connect_dealer(&runner.config.enrollment_address);
    send_delimited_multipart(&dealer, "multipart-agent");
    assert!(dealer.socket.recv_bytes(0).is_ok(), "the error reply never came");

    // WHEN a valid enrollment follows
    // THEN it is still answered
    require_valid_enrollment_answered(&runner, "valid-agent");
}

/// A message without the leading delimiter: REP treats the whole message as a
/// malformed envelope and rolls it back at the socket layer. The server never
/// sees a request; the pin is that it stays healthy anyway.
fn send_without_delimiter(dealer: &Dealer) {
    let encoded = encode_enrollment(&valid_request("no-delim-agent", ""));
    dealer
        .socket
        .send(&encoded[..], zmq::SNDMORE)
        .expect("send the payload");
    dealer
        .socket
        .send(&b"trailing-frame"[..], 0)
        .expect("send the extra part");
}

#[test]
fn given_a_multipart_message_without_a_leading_delimiter_when_a_dealer_sends_it_then_no_reply_is_delivered_and_the_server_keeps_running()
 {
    // GIVEN a running server with an empty store
    let runner = running_server();

    // WHEN a DEALER sends a multipart message without a leading delimiter
    let dealer = connect_dealer(&runner.config.enrollment_address);
    send_without_delimiter(&dealer);

    // THEN no reply is delivered and the server keeps running
    assert!(
        dealer.socket.recv_bytes(0).is_err(),
        "a reply arrived for a rolled-back envelope"
    );
    assert_eq!(runner.error(), None);
}

#[test]
fn given_a_multipart_message_without_a_leading_delimiter_when_a_valid_enrollment_follows_then_it_is_still_answered() {
    // GIVEN a running server that was sent a multipart message without a leading delimiter
    let runner = running_server();
    let dealer = connect_dealer(&runner.config.enrollment_address);
    send_without_delimiter(&dealer);
    assert!(dealer.socket.recv_bytes(0).is_err());

    // WHEN a valid enrollment follows
    // THEN it is still answered
    require_valid_enrollment_answered(&runner, "valid-agent-2");
}

#[test]
fn given_an_enrollment_message_far_larger_than_the_size_cap_when_a_client_sends_it_then_no_reply_is_delivered_and_the_server_keeps_running()
 {
    // GIVEN a running server with an empty store
    let runner = running_server();

    // WHEN a client sends an enrollment message far larger than the enrollment size cap
    // 128 KiB: twice the enrollment socket's maximum message size.
    let huge = vec![b'x'; 128 * 1024];
    let response = send_enrollment(&runner.config.enrollment_address, &huge);

    // THEN no reply is delivered and the server keeps running
    assert!(response.is_none(), "an oversize message was answered");
    assert_eq!(runner.error(), None);
}

#[test]
fn given_an_enrollment_message_far_larger_than_the_size_cap_when_a_valid_enrollment_follows_then_it_is_still_answered()
{
    // GIVEN a running server that was sent an oversize enrollment message
    let runner = running_server();
    let huge = vec![b'x'; 128 * 1024];
    assert!(send_enrollment(&runner.config.enrollment_address, &huge).is_none());

    // WHEN a valid enrollment follows
    let reply = send_enrollment(
        &runner.config.enrollment_address,
        &encode_enrollment(&valid_for("valid-agent", PLACEHOLDER_KEY, &runner.enrollment_token())),
    );

    // THEN it is still answered
    let reply = reply.expect("the valid enrollment is answered");
    assert!(!reply.approved);
    assert_eq!(runner.error(), None);
}

#[test]
fn given_a_single_frame_message_sent_to_the_router_when_a_valid_enrollment_follows_then_the_server_answers_promptly() {
    // GIVEN a running server with an empty store
    let runner = running_server();

    // WHEN a DEALER sends a single-frame message to the ROUTER (no delimiter, no payload frame)
    // ROUTER delivers [identity][frame]: one part fewer than the
    // [identity][empty][payload] the server expects. A blocking recv for the
    // missing part would wait for the next message instead.
    let dealer = connect_dealer(&runner.config.bind_address);
    dealer.socket.send(&b"short"[..], 0).expect("send the short message");

    // THEN the server still answers enrollment requests promptly
    require_valid_enrollment_answered(&runner, "after-short-frame");
}

#[test]
fn given_a_running_server_when_it_is_stopped_then_run_returns_without_an_error() {
    // GIVEN a running server that was sent a hostile message
    let mut runner = running_server();
    let dealer = connect_dealer(&runner.config.enrollment_address);
    send_delimited_multipart(&dealer, "multipart-agent");

    // WHEN it is stopped
    runner.stop();

    // THEN run() returned without an error
    assert_eq!(runner.error(), None);
}
