//! The SEC-03 structural scan and the hostile-input paths of `unpack`
//! (port of `common_tests/protocol_security_test.cpp`).

mod proto_common;

use proto_common::*;
use thewatcher::collector_config::PercentThresholds;
use thewatcher::metrics::{MemoryMetrics, TemperatureMetrics};
use thewatcher::proto::cbor::validate_structure;
use thewatcher::proto::{Frame, ProtoError, decode_frame, encode_frame, unpack};

fn message<T: std::fmt::Debug>(result: Result<T, ProtoError>) -> String {
    result.expect_err("expected an error").0
}

fn rejected(bytes: &[u8]) -> String {
    message(validate_structure(bytes).map(|_| 0))
}

const HUGE_ARRAY: [u8; 9] = [0x9B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
const HUGE_MAP: [u8; 9] = [0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];

// ── validate_structure ───────────────────────────────────────────────────────

#[test]
fn given_a_nine_byte_payload_declaring_a_huge_array_when_validated_then_it_is_rejected() {
    // GIVEN a definite array that declares about 4.3 billion elements
    // WHEN it is validated
    // THEN the declared count is refused because it cannot fit in the input
    assert_eq!(rejected(&HUGE_ARRAY), "CBOR container count exceeds payload");
}

#[test]
fn given_a_nine_byte_payload_declaring_a_huge_map_when_validated_then_it_is_rejected() {
    // GIVEN a definite map that declares about 4.3 billion pairs
    // WHEN it is validated
    // THEN it is refused the same way
    assert_eq!(rejected(&HUGE_MAP), "CBOR container count exceeds payload");
}

#[test]
fn given_a_map_whose_pairs_do_not_fit_when_validated_then_each_pair_counts_as_two_items() {
    // GIVEN a map declaring 3 pairs with only 5 bytes after the header
    let bytes = [0xA3, 1, 2, 3, 4, 5];

    // WHEN it is validated
    // THEN the 6 items it needs exceed the 5 bytes left
    assert_eq!(rejected(&bytes), "CBOR container count exceeds payload");
}

#[test]
fn given_nesting_deeper_than_the_cap_when_validated_then_it_is_rejected() {
    // GIVEN eight nested arrays around an integer, which puts the integer at depth 9
    // WHEN it is validated
    // THEN the depth cap of 8 is enforced
    assert_eq!(rejected(&nested(8)), "CBOR nesting too deep");
    assert_eq!(rejected(&nested(30)), "CBOR nesting too deep");
}

#[test]
fn given_nesting_within_the_cap_when_validated_then_it_is_accepted() {
    // GIVEN seven nested arrays (depth 8) and four nested arrays
    // WHEN they are validated
    // THEN both pass
    assert!(validate_structure(&nested(7)).is_ok());
    assert!(validate_structure(&nested(4)).is_ok());
}

#[test]
fn given_tags_stacked_beyond_the_cap_when_validated_then_they_count_as_nesting() {
    // GIVEN eight tag-1 headers around an integer, which puts the integer at depth 9
    let mut bytes = vec![0xC1; 8];
    bytes.push(0x01);

    // WHEN it is validated
    // THEN the tag chain is depth-capped like containers; seven tags are fine
    assert_eq!(rejected(&bytes), "CBOR nesting too deep");
    assert!(validate_structure(&bytes[1..]).is_ok());
}

#[test]
fn given_a_valid_encoded_frame_when_validated_then_it_passes() {
    // GIVEN an encoded frame
    let encoded = encode_frame(&Frame {
        agent_id: "agent-abc-123".to_string(),
        payload: vec![1, 2, 3],
        ..Frame::default()
    });

    // WHEN it is validated
    // THEN it passes
    assert!(validate_structure(&encoded).is_ok());
}

#[test]
fn given_truncated_input_when_validated_then_every_prefix_is_rejected() {
    // GIVEN a valid frame
    let full = encode_frame(&Frame {
        agent_id: "truncated-agent".to_string(),
        payload: vec![1, 2, 3, 4],
        ..Frame::default()
    });

    // WHEN each proper prefix is validated
    // THEN all are rejected
    for len in 0..full.len() {
        assert!(validate_structure(&full[..len]).is_err(), "prefix of {len} bytes");
    }
}

#[test]
fn given_specific_truncations_when_validated_then_the_message_names_the_cut() {
    // GIVEN an empty buffer, a cut extended length and a string longer than the input
    // WHEN they are validated
    // THEN each reports where it ran out
    assert_eq!(rejected(&[]), "Truncated CBOR payload");
    assert_eq!(rejected(&[0x19, 0x01]), "Truncated CBOR length");
    assert_eq!(rejected(&[0x65, b'a', b'b']), "CBOR string length exceeds payload");
    assert_eq!(rejected(&[0x82, 0x01]), "CBOR container count exceeds payload");
}

#[test]
fn given_reserved_additional_info_when_validated_then_it_is_rejected() {
    // GIVEN heads using additional info 28, 29 and 30 in every major type
    for major in 0..8u8 {
        for info in [28u8, 29, 30] {
            // WHEN each is validated
            // THEN all are rejected as reserved
            assert_eq!(rejected(&[(major << 5) | info, 0, 0]), "Invalid CBOR additional info");
        }
    }
}

#[test]
fn given_indefinite_length_on_a_type_that_forbids_it_when_validated_then_it_is_rejected() {
    // GIVEN additional info 31 on unsigned, negative, tag and simple items
    for head in [0x1F, 0x3F, 0xDF, 0xFF] {
        // WHEN each is validated
        // THEN all are rejected
        assert_eq!(rejected(&[head, 0x01]), "Invalid CBOR additional info");
    }
}

#[test]
fn given_well_formed_indefinite_items_when_validated_then_they_are_accepted() {
    // GIVEN an indefinite byte string with chunks, an indefinite text string,
    // an indefinite array and an indefinite map
    let cases: [&[u8]; 4] = [
        &[0x5F, 0x41, 0x01, 0x42, 0x02, 0x03, 0xFF],
        &[0x7F, 0x61, b'a', 0x61, b'b', 0xFF],
        &[0x9F, 0x01, 0x82, 0x01, 0x02, 0xFF],
        &[0xBF, 0x61, b'k', 0x01, 0xFF],
    ];

    // WHEN they are validated
    // THEN each passes
    for case in cases {
        assert!(validate_structure(case).is_ok(), "{case:02X?}");
    }
}

#[test]
fn given_malformed_indefinite_items_when_validated_then_they_are_rejected() {
    // GIVEN an unterminated string, a chunk of the wrong type, a nested
    // indefinite chunk, and an unterminated array
    // WHEN they are validated
    // THEN each is rejected with a specific message
    assert_eq!(rejected(&[0x7F, 0x61, b'a']), "Truncated CBOR string chunk");
    assert_eq!(rejected(&[0x7F, 0x41, 0x01, 0xFF]), "Invalid CBOR string chunk");
    assert_eq!(rejected(&[0x5F, 0x5F, 0xFF, 0xFF]), "Invalid CBOR string chunk");
    assert_eq!(rejected(&[0x9F, 0x01]), "Truncated CBOR container");
}

#[test]
fn given_a_stray_break_when_validated_then_it_is_rejected() {
    // GIVEN a break byte where an item is expected
    // WHEN it is validated
    // THEN it is not a valid item
    assert_eq!(rejected(&[0xFF]), "Invalid CBOR additional info");
}

#[test]
fn given_bytes_after_the_item_when_validated_then_they_are_rejected() {
    // GIVEN a complete item followed by another
    // WHEN it is validated
    // THEN the trailing bytes are reported
    assert_eq!(rejected(&[0x01, 0x02]), "Trailing bytes after CBOR payload");
}

#[test]
fn given_tags_and_simple_values_when_validated_then_they_are_accepted() {
    // GIVEN a tagged integer, a float and the simple values
    // WHEN they are validated
    // THEN all pass: the scan is structural only
    for bytes in [&[0xC1, 0x01][..], &[0xF9, 0x3C, 0x00], &[0xF6], &[0xF7], &[0xF8, 0xFF]] {
        assert!(validate_structure(bytes).is_ok(), "{bytes:02X?}");
    }
}

// ── unpack ───────────────────────────────────────────────────────────────────

#[test]
fn given_an_empty_buffer_when_unpacked_then_it_is_rejected_before_anything_else() {
    // GIVEN no bytes
    // WHEN a frame is decoded from them
    // THEN the empty-buffer message is returned
    assert_eq!(message(decode_frame(&[])), "Cannot decode empty CBOR buffer");
}

#[test]
fn given_a_huge_declared_array_when_a_frame_is_decoded_then_it_fails_without_allocating() {
    // GIVEN the 9-byte hostile array and map payloads
    // WHEN they are decoded as a frame
    // THEN decoding fails fast with the scan's message
    assert_eq!(
        message(decode_frame(&HUGE_ARRAY)),
        "CBOR container count exceeds payload"
    );
    assert_eq!(message(decode_frame(&HUGE_MAP)), "CBOR container count exceeds payload");
}

#[test]
fn given_a_huge_vector_count_inside_a_metrics_payload_when_unpacked_then_it_fails_without_allocating() {
    // GIVEN a SystemMetrics-shaped array whose disks element declares 2^32 entries
    let mut bytes = vec![0x8B];
    bytes.extend_from_slice(&[0x80, 0x80]); // stand-ins; the scan fails before decoding
    bytes.extend_from_slice(&HUGE_ARRAY);

    // WHEN it is unpacked
    // THEN the scan rejects it
    assert!(unpack::<thewatcher::metrics::SystemMetrics>(&bytes).is_err());
}

#[test]
fn given_a_deeply_nested_payload_when_a_frame_is_decoded_then_it_fails_before_any_recursion() {
    // GIVEN thirty nested arrays
    // WHEN it is decoded as a frame
    // THEN the depth cap rejects it
    assert_eq!(message(decode_frame(&nested(30))), "CBOR nesting too deep");
}

#[test]
fn given_a_valid_frame_followed_by_extra_bytes_when_decoded_then_it_is_rejected() {
    // GIVEN an encoded frame with a stray byte appended
    let mut bytes = encode_frame(&Frame::default());
    bytes.push(0x00);

    // WHEN it is decoded
    // THEN the trailing bytes are reported
    assert_eq!(message(decode_frame(&bytes)), "Trailing bytes after CBOR payload");
}

#[test]
fn given_a_truncated_frame_when_decoded_then_it_is_rejected() {
    // GIVEN a frame cut short
    let mut bytes = encode_frame(&Frame {
        payload: vec![1, 2, 3, 4],
        ..Frame::default()
    });
    bytes.truncate(bytes.len() - 3);

    // WHEN it is decoded
    // THEN decoding fails
    assert!(decode_frame(&bytes).is_err());
}

#[test]
fn given_a_tag_around_a_frame_element_when_decoded_then_it_is_a_type_error() {
    // GIVEN a timestamp wrapped in tag 1 (epoch time)
    let bytes = array(&[uint(1), text("a"), [vec![0xC1], uint(5)].concat(), bytes(&[])]);

    // WHEN it is decoded
    // THEN the tagged item is not an integer
    assert_eq!(message(decode_frame(&bytes)), "Expected CBOR integer");
}

// ── simple values and float widths (issue #139) ──────────────────────────────

fn temperature_with(value: Vec<u8>) -> Vec<u8> {
    array(&[text("cpu"), text("core0"), value])
}

fn thresholds_with(first: Vec<u8>) -> Vec<u8> {
    array(&[first, double(1.0), double(2.0)])
}

#[test]
fn given_a_simple_value_where_a_double_is_expected_when_unpacked_then_it_is_rejected() {
    for simple in [0xF6u8, 0xF7, 0xF5, 0xF4] {
        // GIVEN null, undefined, true or false in a metrics double slot and a config double slot
        // WHEN each payload is unpacked
        let metrics = unpack::<TemperatureMetrics>(&temperature_with(vec![simple]));
        let config = unpack::<PercentThresholds>(&thresholds_with(vec![simple]));

        // THEN both are rejected rather than read as a float
        assert_eq!(message(metrics), "Expected CBOR floating point value", "0x{simple:02X}");
        assert_eq!(message(config), "Expected CBOR floating point value", "0x{simple:02X}");
    }
}

#[test]
fn given_a_one_byte_simple_value_where_a_double_is_expected_when_unpacked_then_it_is_rejected() {
    // GIVEN simple(255) (F8 FF) in a double slot
    // WHEN it is unpacked
    // THEN it is not a float
    let result = unpack::<TemperatureMetrics>(&temperature_with(vec![0xF8, 0xFF]));
    assert_eq!(message(result), "Expected CBOR floating point value");
}

#[test]
fn given_half_and_single_precision_floats_when_unpacked_then_they_are_widened() {
    // GIVEN half 1.0 (F9 3C00), half -2.0 (F9 C000), and single 1.5
    // WHEN they are read as doubles
    let half_one = unpack::<TemperatureMetrics>(&temperature_with(vec![0xF9, 0x3C, 0x00])).unwrap();
    let half_neg_two = unpack::<TemperatureMetrics>(&temperature_with(vec![0xF9, 0xC0, 0x00])).unwrap();
    let single_one_and_a_half = unpack::<PercentThresholds>(&thresholds_with(single(1.5))).unwrap();

    // THEN the values are exact
    assert_eq!(half_one.temperature_celsius, 1.0);
    assert_eq!(half_neg_two.temperature_celsius, -2.0);
    assert_eq!(single_one_and_a_half.warning_percent, 1.5);
}

#[test]
fn given_special_half_precision_values_when_unpacked_then_they_decode_like_ieee_754() {
    // GIVEN half infinity, NaN, the smallest subnormal and the largest finite value
    let cases: [([u8; 2], f64); 4] = [
        ([0x7C, 0x00], f64::INFINITY),
        ([0xFC, 0x00], f64::NEG_INFINITY),
        ([0x00, 0x01], 2f64.powi(-24)),
        ([0x7B, 0xFF], 65504.0),
    ];
    for (half, expected) in cases {
        // WHEN each is read
        let decoded = unpack::<TemperatureMetrics>(&temperature_with(vec![0xF9, half[0], half[1]])).unwrap();

        // THEN it equals the IEEE value
        assert_eq!(decoded.temperature_celsius, expected, "{half:02X?}");
    }
    let nan = unpack::<TemperatureMetrics>(&temperature_with(vec![0xF9, 0x7E, 0x00])).unwrap();
    assert!(nan.temperature_celsius.is_nan());
}

#[test]
fn given_a_truncated_half_precision_float_when_unpacked_then_it_is_rejected() {
    // GIVEN a half-float head with one payload byte, which the scan rejects
    // WHEN it is unpacked
    // THEN decoding fails rather than reading past the buffer
    assert!(unpack::<TemperatureMetrics>(&array(&[text("a"), text("b"), vec![0xF9, 0x3C]])).is_err());
}

#[test]
fn given_an_integer_where_a_double_is_expected_when_unpacked_then_it_is_rejected() {
    // GIVEN the integer 1 in a double slot, and a double in an integer slot
    // WHEN they are unpacked
    // THEN neither is converted
    assert_eq!(
        message(unpack::<TemperatureMetrics>(&temperature_with(uint(1)))),
        "Expected CBOR floating point value"
    );
    let memory = array(&[
        double(1.0),
        uint(0),
        uint(0),
        uint(0),
        uint(0),
        uint(0),
        double(0.0),
        uint(0),
        uint(0),
        uint(0),
    ]);
    assert_eq!(
        message(unpack::<MemoryMetrics>(&memory)),
        "Expected CBOR unsigned integer"
    );
}
