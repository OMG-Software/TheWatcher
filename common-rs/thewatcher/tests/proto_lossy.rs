//! Lossy decoding for the server (issue #56): agent strings with invalid UTF-8
//! are accepted with every invalid byte replaced by U+FFFD, as the C++ server's
//! ingest sanitising does, while the default decoders stay strict.

mod proto_common;

use proto_common::*;
use thewatcher::proto::{Frame, LogMatch, lossy, unpack};

/// A CBOR text string holding `raw` exactly, valid UTF-8 or not.
fn raw_text(raw: &[u8]) -> Vec<u8> {
    let mut out = head(3, raw.len() as u64);
    out.extend_from_slice(raw);
    out
}

fn log_match_with_line(line: Vec<u8>) -> Vec<u8> {
    array(&[text("Errors"), text("/var/log/app.log"), line, text("red")])
}

#[test]
fn given_a_log_line_with_invalid_utf8_when_unpacked_lossily_then_each_invalid_byte_is_replaced_and_reported() {
    // GIVEN a log match whose line holds a Latin-1 byte and a lone continuation byte
    let payload = log_match_with_line(raw_text(b"caf\xE9 \x80!"));
    // WHEN the server decodes it
    let decoded = lossy::unpack::<LogMatch>(&payload).expect("lossy decode");
    // THEN the line is valid UTF-8 with one U+FFFD per invalid byte, and the change is reported
    assert_eq!(decoded.value.matched_line, "caf\u{FFFD} \u{FFFD}!");
    assert_eq!(decoded.value.indicator_name, "Errors");
    assert!(decoded.replaced);
}

#[test]
fn given_clean_text_when_unpacked_lossily_then_nothing_is_reported_and_the_value_matches_a_strict_decode() {
    // GIVEN a log match with valid multi-byte text
    let payload = log_match_with_line(text("h\u{e9}llo \u{20AC}"));
    // WHEN it is decoded lossily and strictly
    let decoded = lossy::unpack::<LogMatch>(&payload).expect("lossy decode");
    let strict = unpack::<LogMatch>(&payload).expect("strict decode");
    // THEN both agree and nothing was replaced, so the payload may be stored verbatim
    assert_eq!(decoded.value, strict);
    assert!(!decoded.replaced);
}

#[test]
fn given_a_log_line_with_nul_bytes_when_unpacked_lossily_then_each_is_replaced_and_reported() {
    // GIVEN a log match whose line and path hold NUL bytes (a binary log line)
    let payload = array(&[
        text("Errors"),
        raw_text(b"/var/log/a\x00b.log"),
        raw_text(b"bin\x00ary\x00"),
        text("red"),
    ]);
    // WHEN the server decodes it
    let decoded = lossy::unpack::<LogMatch>(&payload).expect("lossy decode");
    // THEN every NUL is U+FFFD, which every store can hold, and the change is reported
    assert_eq!(decoded.value.matched_line, "bin\u{FFFD}ary\u{FFFD}");
    assert_eq!(decoded.value.path, "/var/log/a\u{FFFD}b.log");
    assert!(decoded.replaced);
}

#[test]
fn given_nul_bytes_when_unpacked_strictly_then_they_are_kept_for_the_agent() {
    // GIVEN a log match whose line holds a NUL byte
    let payload = log_match_with_line(raw_text(b"a\x00b"));
    // WHEN it is decoded with the default (agent) decoder
    let strict = unpack::<LogMatch>(&payload).expect("strict decode");
    // THEN the NUL is kept: only the server's ingest replaces it
    assert_eq!(strict.matched_line, "a\u{0}b");
}

#[test]
fn given_invalid_utf8_when_unpacked_strictly_then_it_is_refused_even_after_a_lossy_decode() {
    // GIVEN a payload with invalid UTF-8 that was just decoded lossily on this thread
    let payload = log_match_with_line(raw_text(b"\xFF"));
    lossy::unpack::<LogMatch>(&payload).expect("lossy decode");
    // WHEN the same bytes are decoded with the default (agent) decoder
    let result = unpack::<LogMatch>(&payload);
    // THEN the lossy mode did not leak: the strict decoder still refuses them
    assert_eq!(result.expect_err("strict decode").0, "Invalid UTF-8 in CBOR string");
}

#[test]
fn given_a_frame_whose_agent_id_holds_invalid_utf8_when_decoded_lossily_then_the_id_is_replaced() {
    // GIVEN a heartbeat frame with a non-UTF-8 agent id
    let bytes = array(&[uint(1), raw_text(b"agent\xC0"), uint(5), bytes(&[]), uint(2)]);
    // WHEN the server decodes the frame
    let decoded = lossy::decode_frame(&bytes).expect("lossy frame decode");
    // THEN the id carries U+FFFD (which the agent id check then refuses) and the change is reported
    let frame: Frame = decoded.value;
    assert_eq!(frame.agent_id, "agent\u{FFFD}");
    assert!(decoded.replaced);
}

#[test]
fn given_a_truncated_string_when_unpacked_lossily_then_it_is_refused() {
    // GIVEN a log match whose last string claims more bytes than the payload has
    let mut truncated = head(3, 10);
    truncated.extend_from_slice(b"red");
    let payload = array(&[text("Errors"), text("/var/log/app.log"), text("line"), truncated]);
    // WHEN the server decodes it
    let result = lossy::unpack::<LogMatch>(&payload);
    // THEN lossy decoding is no less strict about structure
    assert!(result.is_err());
}
