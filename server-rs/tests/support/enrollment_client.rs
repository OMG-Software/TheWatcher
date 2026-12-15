//! Client side of the unauthenticated enrollment socket, for server tests:
//! builds ENROLL_REQUEST frames and exchanges them over a REQ socket (port of
//! `test_support/enrollment_client.hpp`).

use thewatcher::proto::{self, EnrollRequest, EnrollResponse, Frame, FrameType};

pub const DEFAULT_TIMEOUT_MS: i32 = 2000;

/// A request carrying `enrollment_token`, the token of the tenant to join
/// (ADR-0021): the global tenant's comes from `ServerRunner::enrollment_token`.
pub fn make_enroll_request(
    agent_id: &str,
    public_key_z85: &str,
    hostname: &str,
    enrollment_token: &str,
) -> EnrollRequest {
    EnrollRequest {
        agent_id: agent_id.to_string(),
        hostname: hostname.to_string(),
        platform: "windows".to_string(),
        curve_public_key_z85: public_key_z85.to_string(),
        enrollment_token: enrollment_token.to_string(),
    }
}

/// A valid request with the default hostname.
pub fn valid_request(agent_id: &str, public_key_z85: &str, enrollment_token: &str) -> EnrollRequest {
    make_enroll_request(agent_id, public_key_z85, "enroll-test-host", enrollment_token)
}

/// An all-"A" key: 40 Z85 characters that no one holds the secret of.
pub const PLACEHOLDER_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Encodes an EnrollRequest as a wire frame.
pub fn encode_enrollment(request: &EnrollRequest) -> Vec<u8> {
    let frame = Frame {
        frame_type: FrameType::EnrollRequest as u8,
        agent_id: request.agent_id.clone(),
        timestamp_ms: super::api::now_ms(),
        payload: proto::pack(request),
        ..Frame::default()
    };
    proto::encode_frame(&frame)
}

/// Sends one pre-encoded enrollment message and waits up to `timeout_ms` for
/// the raw reply bytes; `None` when no reply arrives.
pub fn exchange_enrollment_within(endpoint: &str, encoded: &[u8], timeout_ms: i32) -> Option<Vec<u8>> {
    let ctx = zmq::Context::new();
    let req = ctx.socket(zmq::REQ).expect("create a REQ socket");
    req.set_linger(0).expect("set linger");
    req.set_rcvtimeo(timeout_ms).expect("set the receive timeout");
    req.connect(endpoint).expect("connect to the enrollment endpoint");
    req.send(encoded, 0).expect("send the enrollment request");
    req.recv_bytes(0).ok()
}

pub fn exchange_enrollment(endpoint: &str, encoded: &[u8]) -> Option<Vec<u8>> {
    exchange_enrollment_within(endpoint, encoded, DEFAULT_TIMEOUT_MS)
}

/// Decodes the reply to one enrollment message; `None` when there is none.
pub fn send_enrollment(endpoint: &str, encoded: &[u8]) -> Option<EnrollResponse> {
    send_enrollment_within(endpoint, encoded, DEFAULT_TIMEOUT_MS)
}

pub fn send_enrollment_within(endpoint: &str, encoded: &[u8], timeout_ms: i32) -> Option<EnrollResponse> {
    let reply = exchange_enrollment_within(endpoint, encoded, timeout_ms)?;
    let frame = proto::decode_frame(&reply).expect("the enrollment reply is a frame");
    Some(proto::unpack::<EnrollResponse>(&frame.payload).expect("the enrollment reply is an EnrollResponse"))
}

/// Encodes and sends `request`, returning the decoded response.
pub fn enroll(endpoint: &str, request: &EnrollRequest) -> Option<EnrollResponse> {
    send_enrollment(endpoint, &encode_enrollment(request))
}
