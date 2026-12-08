//! Frame, enrollment and log-match messages (port of the relevant scenarios of
//! `common_tests/protocol_test.cpp` and `protocol_compat_test.cpp`).

mod proto_common;

use proto_common::*;
use thewatcher::proto::{
    EnrollRequest, EnrollResponse, Frame, FrameType, LogMatch, PROTOCOL_VERSION, ProtoError, decode_frame,
    encode_frame, pack, unpack,
};

const TIMESTAMP: i64 = 1_700_000_000_000;

fn message<T: std::fmt::Debug>(result: Result<T, ProtoError>) -> String {
    result.expect_err("expected a decode error").0
}

fn sample_frame() -> Frame {
    Frame {
        frame_type: FrameType::Heartbeat as u8,
        agent_id: "agent-abc-123".to_string(),
        timestamp_ms: TIMESTAMP,
        payload: vec![0xAA, 0xBB, 0xCC],
        protocol_version: PROTOCOL_VERSION,
    }
}

/// A frame array of the given already-encoded elements.
fn frame_of(items: &[Vec<u8>]) -> Vec<u8> {
    array(items)
}

fn four_frame_elements() -> Vec<Vec<u8>> {
    vec![uint(1), text("agent-1"), uint(5), bytes(&[1, 2])]
}

// ── Frame: round trip and encoding ───────────────────────────────────────────

#[test]
fn given_a_populated_frame_when_encoded_and_decoded_then_every_field_survives() {
    // GIVEN a frame with all fields set
    let original = sample_frame();

    // WHEN it is encoded and decoded
    let decoded = decode_frame(&encode_frame(&original)).unwrap();

    // THEN every field matches and the version is the current one
    assert_eq!(decoded, original);
    assert_eq!(decoded.protocol_version, PROTOCOL_VERSION);
}

#[test]
fn given_a_frame_with_an_empty_payload_when_round_tripped_then_the_payload_stays_empty() {
    // GIVEN a frame without a payload
    let original = Frame {
        payload: Vec::new(),
        ..sample_frame()
    };

    // WHEN it is round-tripped
    let encoded = encode_frame(&original);
    let decoded = decode_frame(&encoded).unwrap();

    // THEN the payload is an empty byte string
    assert!(decoded.payload.is_empty());
    assert_eq!(encoded.last_chunk::<2>(), Some(&[0x40, 0x02]));
}

#[test]
fn given_a_frame_when_encoded_then_the_bytes_equal_what_libcbor_produces() {
    // GIVEN a frame
    let frame = sample_frame();

    // WHEN it is encoded
    let encoded = encode_frame(&frame);

    // THEN it is the 5-element array the C++ agent sends: the type and version
    // as uint8 items, the timestamp as libcbor's 9-byte uint64 form
    let expected = frame_of(&[
        uint(1),
        text("agent-abc-123"),
        uint_wide(TIMESTAMP as u64),
        bytes(&[0xAA, 0xBB, 0xCC]),
        uint(2),
    ]);
    assert_eq!(encoded, expected);
    assert_eq!(&encoded[..2], &[0x85, 0x01]);
    assert_eq!(encoded[2 + 1 + 13], 0x1B);
}

#[test]
fn given_a_negative_timestamp_when_encoded_then_it_is_a_nine_byte_negint() {
    // GIVEN a frame with a timestamp before the epoch
    let frame = Frame {
        timestamp_ms: -1_000,
        ..sample_frame()
    };

    // WHEN it is encoded and decoded
    let encoded = encode_frame(&frame);

    // THEN the timestamp is libcbor's negint64 form (-1 - 999) and decodes back
    assert!(encoded.windows(9).any(|w| w == wide(1, 999).as_slice()));
    assert_eq!(decode_frame(&encoded).unwrap().timestamp_ms, -1_000);
}

#[test]
fn given_extreme_timestamps_when_round_tripped_then_they_are_preserved() {
    for timestamp_ms in [i64::MIN, i64::MAX, 0, -1] {
        // GIVEN a frame at the edge of the int64 range
        let frame = Frame {
            timestamp_ms,
            ..sample_frame()
        };

        // WHEN it is round-tripped
        let decoded = decode_frame(&encode_frame(&frame)).unwrap();

        // THEN the timestamp is unchanged
        assert_eq!(decoded.timestamp_ms, timestamp_ms);
    }
}

#[test]
fn given_a_non_ascii_agent_id_when_round_tripped_then_the_utf8_survives() {
    // GIVEN an agent id with multi-byte characters
    let frame = Frame {
        agent_id: "agent-\u{e9}\u{4e16}\u{754c}-\u{1f980}".to_string(),
        ..sample_frame()
    };

    // WHEN it is round-tripped
    let decoded = decode_frame(&encode_frame(&frame)).unwrap();

    // THEN the id is unchanged
    assert_eq!(decoded.agent_id, frame.agent_id);
}

#[test]
fn given_a_long_payload_when_encoded_then_the_length_uses_the_minimal_header() {
    // GIVEN a 300-byte payload
    let frame = Frame {
        payload: vec![7; 300],
        ..sample_frame()
    };

    // WHEN it is encoded
    let encoded = encode_frame(&frame);

    // THEN the byte string header is 0x59 0x01 0x2C and the frame round-trips
    assert!(encoded.windows(3).any(|w| w == [0x59, 0x01, 0x2C]));
    assert_eq!(decode_frame(&encoded).unwrap(), frame);
}

#[test]
fn given_the_frame_type_values_when_mapped_then_they_match_the_wire_specification() {
    // GIVEN the wire values of the spec
    // WHEN they are mapped
    // THEN each yields its frame type and unknown values yield none
    let expected = [
        (0x01, FrameType::Heartbeat),
        (0x02, FrameType::Metrics),
        (0x03, FrameType::Command),
        (0x04, FrameType::CommandAck),
        (0x05, FrameType::ConfigUpdate),
        (0x06, FrameType::EnrollRequest),
        (0x07, FrameType::EnrollResponse),
        (0x08, FrameType::ConfigRequest),
        (0x09, FrameType::LogMatch),
    ];
    for (value, frame_type) in expected {
        assert_eq!(FrameType::from_u8(value), Some(frame_type));
        assert_eq!(frame_type as u8, value);
    }
    assert_eq!(FrameType::from_u8(0x00), None);
    assert_eq!(FrameType::from_u8(0x0A), None);
}

// ── Frame: golden bytes in libcbor's encoding ────────────────────────────────

#[test]
fn given_libcbor_bytes_with_a_nine_byte_timestamp_when_decoded_then_the_frame_matches() {
    // GIVEN the exact bytes a C++ agent sends for a heartbeat
    let mut bytes = vec![0x85, 0x01, 0x61, b'a', 0x1B];
    bytes.extend_from_slice(&TIMESTAMP.to_be_bytes());
    bytes.extend_from_slice(&[0x42, 0x01, 0x02, 0x02]);

    // WHEN they are decoded
    let frame = decode_frame(&bytes).unwrap();

    // THEN the fields are as sent
    assert_eq!(frame.frame_type, 1);
    assert_eq!(frame.agent_id, "a");
    assert_eq!(frame.timestamp_ms, TIMESTAMP);
    assert_eq!(frame.payload, vec![1, 2]);
    assert_eq!(frame.protocol_version, 2);
}

#[test]
fn given_integers_in_any_width_when_a_frame_is_decoded_then_all_widths_are_accepted() {
    // GIVEN a frame whose type, timestamp and version use unusual widths
    let bytes = frame_of(&[
        vec![0x18, 0x01], // type 1 in the 1-byte form
        text("x"),
        vec![0x19, 0x00, 0x05], // 5 in the 2-byte form
        bytes(&[]),
        vec![0x1A, 0x00, 0x00, 0x00, 0x02], // version 2 in the 4-byte form
    ]);

    // WHEN it is decoded
    let frame = decode_frame(&bytes).unwrap();

    // THEN the values are read regardless of width
    assert_eq!(
        (frame.frame_type, frame.timestamp_ms, frame.protocol_version),
        (1, 5, 2)
    );
}

// ── Frame: legacy and forward compatibility ──────────────────────────────────

#[test]
fn given_a_legacy_four_element_frame_when_decoded_then_it_is_protocol_version_one() {
    // GIVEN a frame from an agent that predates versioning
    let bytes = frame_of(&four_frame_elements());

    // WHEN it is decoded
    let frame = decode_frame(&bytes).unwrap();

    // THEN it reports version 1 with every field intact
    assert_eq!(frame.protocol_version, 1);
    assert_eq!(frame.agent_id, "agent-1");
    assert_eq!(frame.payload, vec![1, 2]);
}

#[test]
fn given_a_frame_with_unknown_trailing_fields_when_decoded_then_they_are_ignored() {
    // GIVEN a version-2 frame from a newer minor release with a nested array,
    // a map and a text string appended
    let mut items = four_frame_elements();
    items.push(uint(2));
    items.push(array(&[uint(9), array(&[text("deep")])]));
    items.push(vec![0xA1, 0x01, 0x02]);
    items.push(text("extra"));
    let bytes = frame_of(&items);

    // WHEN it is decoded
    let frame = decode_frame(&bytes).unwrap();

    // THEN the known fields decode and the extras are skipped
    assert_eq!(frame.protocol_version, 2);
    assert_eq!(frame.agent_id, "agent-1");
}

#[test]
fn given_an_indefinite_length_frame_array_when_decoded_then_it_is_accepted_like_libcbor_does() {
    // GIVEN the four legacy elements in an indefinite-length array
    let bytes = indefinite_array(&four_frame_elements());

    // WHEN it is decoded
    let frame = decode_frame(&bytes).unwrap();

    // THEN it decodes as a legacy frame
    assert_eq!(frame.protocol_version, 1);
}

#[test]
fn given_an_indefinite_length_frame_with_extra_elements_when_decoded_then_the_extras_are_skipped() {
    // GIVEN an indefinite array with the version and an unknown nested trailer
    let mut items = four_frame_elements();
    items.push(uint(2));
    items.push(indefinite_array(&[uint(1), uint(2)]));
    let bytes = indefinite_array(&items);

    // WHEN it is decoded
    let frame = decode_frame(&bytes).unwrap();

    // THEN the version is read and decoding finishes cleanly
    assert_eq!(frame.protocol_version, 2);
}

// ── Frame: rejection paths ───────────────────────────────────────────────────

#[test]
fn given_protocol_versions_outside_the_supported_range_when_decoded_then_they_are_rejected() {
    for version in [0u64, 3, 255] {
        // GIVEN a frame declaring version 0 or one newer than this build
        let mut items = four_frame_elements();
        items.push(uint(version));

        // WHEN it is decoded
        let error = message(decode_frame(&frame_of(&items)));

        // THEN the explicit version error is returned
        assert_eq!(error, "Unsupported protocol version", "version {version}");
    }
}

#[test]
fn given_a_frame_with_fewer_than_four_elements_when_decoded_then_it_is_rejected() {
    // GIVEN a three-element array
    let bytes = frame_of(&[uint(1), text("agent-1"), uint(5)]);

    // WHEN it is decoded
    // THEN the shape error is returned
    assert_eq!(message(decode_frame(&bytes)), "Invalid Frame CBOR payload");
}

#[test]
fn given_a_frame_that_is_not_an_array_when_decoded_then_it_is_rejected() {
    // GIVEN a top-level map and a top-level integer
    // WHEN they are decoded
    // THEN both are shape errors
    assert_eq!(message(decode_frame(&[0xA0])), "Invalid Frame CBOR payload");
    assert_eq!(message(decode_frame(&[0x05])), "Invalid Frame CBOR payload");
}

#[test]
fn given_frame_elements_of_the_wrong_type_when_decoded_then_each_is_rejected_with_its_message() {
    let cases: Vec<(Vec<Vec<u8>>, &str)> = vec![
        (
            vec![text("1"), text("a"), uint(5), bytes(&[])],
            "Expected CBOR unsigned integer",
        ),
        (
            vec![uint(1), bytes(b"a"), uint(5), bytes(&[])],
            "Expected definite CBOR string",
        ),
        (
            vec![uint(1), text("a"), double(5.0), bytes(&[])],
            "Expected CBOR integer",
        ),
        (
            vec![uint(1), text("a"), uint(5), text("zz")],
            "Expected definite CBOR byte string",
        ),
        (
            vec![uint(1), text("a"), uint(5), bytes(&[]), text("2")],
            "Expected CBOR unsigned integer",
        ),
        (
            vec![uint(256), text("a"), uint(5), bytes(&[])],
            "CBOR integer does not fit uint8_t",
        ),
        (
            vec![uint(1), text("a"), uint_wide(1 << 63), bytes(&[])],
            "CBOR integer does not fit int64_t",
        ),
        (
            vec![uint(1), text("a"), wide(1, 1 << 63), bytes(&[])],
            "CBOR negative integer does not fit int64_t",
        ),
        (
            vec![negint(0), text("a"), uint(5), bytes(&[])],
            "Expected CBOR unsigned integer",
        ),
        (
            vec![vec![0xF6], text("a"), uint(5), bytes(&[])],
            "Expected CBOR unsigned integer",
        ),
    ];
    for (items, expected) in cases {
        // GIVEN a frame with one element of the wrong type or range
        // WHEN it is decoded
        // THEN the C++ error text is returned
        assert_eq!(message(decode_frame(&frame_of(&items))), expected);
    }
}

#[test]
fn given_indefinite_length_strings_in_a_frame_when_decoded_then_they_are_rejected() {
    // GIVEN an agent id and a payload sent as indefinite-length strings
    let agent_id = frame_of(&[uint(1), vec![0x7F, 0x61, b'a', 0xFF], uint(5), bytes(&[])]);
    let payload = frame_of(&[uint(1), text("a"), uint(5), vec![0x5F, 0x41, 0x01, 0xFF]]);

    // WHEN they are decoded
    // THEN both are rejected as not definite
    assert_eq!(message(decode_frame(&agent_id)), "Expected definite CBOR string");
    assert_eq!(message(decode_frame(&payload)), "Expected definite CBOR byte string");
}

#[test]
fn given_an_agent_id_that_is_not_utf8_when_decoded_then_it_is_rejected() {
    // GIVEN a text string holding invalid UTF-8
    let bytes = frame_of(&[uint(1), vec![0x62, 0xC3, 0x28], uint(5), bytes(&[])]);

    // WHEN it is decoded
    // THEN it is an error rather than a lossy conversion
    assert!(decode_frame(&bytes).is_err());
}

// ── EnrollRequest ────────────────────────────────────────────────────────────

fn sample_request() -> EnrollRequest {
    EnrollRequest {
        agent_id: "agent-xyz".to_string(),
        hostname: "web-01.example.com".to_string(),
        platform: "linux".to_string(),
        curve_public_key_z85: "rq:rM>}U?@Lns47E1%kR.o@n%FcmmsL/@{H8]yf7".to_string(),
        enrollment_token: "s3cret-token".to_string(),
    }
}

#[test]
fn given_a_populated_enroll_request_when_round_tripped_then_every_field_survives() {
    // GIVEN a request with a token
    let request = sample_request();

    // WHEN it is packed and unpacked
    let bytes = pack(&request);
    let decoded: EnrollRequest = unpack(&bytes).unwrap();

    // THEN the fields and the five-element layout are as the C++ agent writes them
    assert_eq!(decoded, request);
    assert_eq!(bytes[0], 0x85);
}

#[test]
fn given_a_legacy_four_element_enroll_request_when_unpacked_then_the_token_is_empty() {
    // GIVEN a 0.7.x request without the token
    let bytes = array(&[text("a"), text("h"), text("linux"), text("key")]);

    // WHEN it is unpacked
    let decoded: EnrollRequest = unpack(&bytes).unwrap();

    // THEN the token defaults to empty
    assert_eq!(decoded.curve_public_key_z85, "key");
    assert_eq!(decoded.enrollment_token, "");
}

#[test]
fn given_an_enroll_request_with_unknown_trailing_fields_when_unpacked_then_the_token_is_kept() {
    // GIVEN a six-element request from a newer agent
    let bytes = array(&[
        text("a"),
        text("h"),
        text("linux"),
        text("key"),
        text("tok"),
        array(&[uint(1)]),
    ]);

    // WHEN it is unpacked
    let decoded: EnrollRequest = unpack(&bytes).unwrap();

    // THEN the token is read and the extra ignored
    assert_eq!(decoded.enrollment_token, "tok");
}

#[test]
fn given_an_enroll_request_that_is_malformed_when_unpacked_then_it_is_rejected() {
    // GIVEN a 3-element array, a non-string token and a non-array
    // WHEN they are unpacked
    // THEN each is rejected with the C++ message
    let short = array(&[text("a"), text("h"), text("linux")]);
    assert_eq!(
        message(unpack::<EnrollRequest>(&short)),
        "Invalid EnrollRequest CBOR payload"
    );
    let bad_token = array(&[text("a"), text("h"), text("l"), text("k"), uint(1)]);
    assert_eq!(
        message(unpack::<EnrollRequest>(&bad_token)),
        "Expected definite CBOR string"
    );
    assert_eq!(
        message(unpack::<EnrollRequest>(&text("x"))),
        "Invalid EnrollRequest CBOR payload"
    );
}

// ── EnrollResponse ───────────────────────────────────────────────────────────

#[test]
fn given_approved_and_pending_enroll_responses_when_round_tripped_then_the_flag_survives() {
    for approved in [true, false] {
        // GIVEN a response
        let response = EnrollResponse {
            approved,
            message: if approved { "welcome" } else { "pending approval" }.to_string(),
            server_public_key_z85: "serverkey".to_string(),
            server_public_key_fingerprint: "ab:cd".to_string(),
        };

        // WHEN it is round-tripped
        let bytes = pack(&response);
        let decoded: EnrollResponse = unpack(&bytes).unwrap();

        // THEN it is unchanged and starts with a 4-element array and the bool
        assert_eq!(decoded, response);
        assert_eq!(&bytes[..2], &[0x84, if approved { 0xF5 } else { 0xF4 }]);
    }
}

#[test]
fn given_an_enroll_response_with_a_trailing_field_when_unpacked_then_it_is_ignored() {
    // GIVEN a five-element response
    let bytes = array(&[boolean(true), text("m"), text("k"), text("f"), uint(7)]);

    // WHEN it is unpacked
    let decoded: EnrollResponse = unpack(&bytes).unwrap();

    // THEN the known fields decode
    assert!(decoded.approved);
    assert_eq!(decoded.server_public_key_fingerprint, "f");
}

#[test]
fn given_an_enroll_response_with_wrong_types_when_unpacked_then_it_is_rejected() {
    // GIVEN an integer where the bool belongs, and a three-element array
    // WHEN they are unpacked
    // THEN each is rejected
    let not_bool = array(&[uint(1), text("m"), text("k"), text("f")]);
    assert_eq!(message(unpack::<EnrollResponse>(&not_bool)), "Expected CBOR bool");
    let short = array(&[boolean(true), text("m"), text("k")]);
    assert_eq!(
        message(unpack::<EnrollResponse>(&short)),
        "Invalid EnrollResponse CBOR payload"
    );
    let null_for_bool = array(&[vec![0xF6], text("m"), text("k"), text("f")]);
    assert_eq!(message(unpack::<EnrollResponse>(&null_for_bool)), "Expected CBOR bool");
}

// ── LogMatch ─────────────────────────────────────────────────────────────────

#[test]
fn given_a_log_match_when_round_tripped_then_every_field_survives() {
    // GIVEN a match with a UTF-8 line
    let original = LogMatch {
        indicator_name: "ssh failures".to_string(),
        path: "/var/log/auth.log".to_string(),
        matched_line: "Failed password for r\u{f6}\u{f6}t from 10.0.0.1".to_string(),
        severity: "amber".to_string(),
    };

    // WHEN it is round-tripped
    let decoded: LogMatch = unpack(&pack(&original)).unwrap();

    // THEN it is unchanged
    assert_eq!(decoded, original);
}

#[test]
fn given_a_log_match_with_a_trailing_field_when_unpacked_then_it_is_ignored() {
    // GIVEN a five-element array
    let bytes = array(&[text("i"), text("p"), text("l"), text("red"), double(1.0)]);

    // WHEN it is unpacked
    let decoded: LogMatch = unpack(&bytes).unwrap();

    // THEN the strings decode
    assert_eq!(decoded.severity, "red");
}

#[test]
fn given_a_malformed_log_match_when_unpacked_then_it_is_rejected() {
    // GIVEN a three-element array and one with an integer in a string slot
    // WHEN they are unpacked
    // THEN each is rejected
    let short = array(&[text("i"), text("p"), text("l")]);
    assert_eq!(message(unpack::<LogMatch>(&short)), "Invalid LogMatch CBOR payload");
    let bad = array(&[text("i"), uint(1), text("l"), text("red")]);
    assert_eq!(message(unpack::<LogMatch>(&bad)), "Expected definite CBOR string");
}

// ── A frame carrying a typed payload ─────────────────────────────────────────

#[test]
fn given_a_log_match_inside_a_frame_when_both_are_unpacked_then_the_nesting_works() {
    // GIVEN a LOG_MATCH frame whose payload is a packed LogMatch
    let log_match = LogMatch {
        indicator_name: "i".to_string(),
        path: "p".to_string(),
        matched_line: "l".to_string(),
        severity: "red".to_string(),
    };
    let frame = Frame {
        frame_type: FrameType::LogMatch as u8,
        payload: pack(&log_match),
        ..sample_frame()
    };

    // WHEN the frame is encoded, decoded, and its payload unpacked
    let decoded = decode_frame(&encode_frame(&frame)).unwrap();
    let inner: LogMatch = unpack(&decoded.payload).unwrap();

    // THEN the inner message is intact
    assert_eq!(inner, log_match);
}
