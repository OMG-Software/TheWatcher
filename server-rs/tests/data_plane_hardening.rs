//! Unit tests for the data-plane hardening that needs no running server:
//! ingest sanitising of agent-supplied text (#56) and the socket liveness
//! options that detect dead peers (#143). Port of
//! `server_tests/data_plane_hardening_test.cpp`.
//!
//! The C++ server cleaned strings after decoding (`sanitize_agent_text`). The
//! Rust server decodes with `proto::lossy`, which replaces invalid UTF-8 as it
//! reads and reports whether it did; these tests drive that decoder with
//! payloads that carry the same hostile bytes.

use serde_json::json;
use thewatcher::metrics::{DiskMetrics, NetworkMetrics, ProcessInfo, SystemMetrics};
use thewatcher::proto::{self, LogMatch, lossy};
use thewatcher_host::zmq_settings::{
    HEARTBEAT_IVL_MS, HEARTBEAT_TIMEOUT_MS, HEARTBEAT_TTL_MS, TCP_KEEPALIVE_IDLE_SECONDS, apply_connection_liveness,
};
use thewatcher_server::agent_id::is_valid_agent_id;

const REPLACEMENT: &str = "\u{FFFD}";

/// Overwrites the bytes of the first `needle` in `payload` from offset
/// `at` on with `replacement` (the same length as what it replaces), the
/// only way to put invalid UTF-8 into a CBOR text string that Rust built
/// from a `String`.
fn patch(payload: &mut [u8], needle: &[u8], at: usize, replacement: &[u8]) {
    let start = payload
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the placeholder is in the payload");
    payload[start + at..start + at + replacement.len()].copy_from_slice(replacement);
}

/// The wire form of metrics whose hostname, mount point, interface and
/// process name are not valid UTF-8.
fn metrics_payload_with_bad_text() -> Vec<u8> {
    let metrics = SystemMetrics {
        hostname: "host?".to_string(),
        platform: "linux".to_string(),
        disks: vec![DiskMetrics {
            mount_point: "/mnt/caf?".to_string(),
            device: "/dev/sda1".to_string(),
            filesystem: "ext4".to_string(),
            ..DiskMetrics::default()
        }],
        networks: vec![NetworkMetrics {
            interface_name: "eth?".to_string(),
            ..NetworkMetrics::default()
        }],
        top_processes: vec![ProcessInfo {
            name: "bad??".to_string(),
            ..ProcessInfo::default()
        }],
        ..SystemMetrics::default()
    };
    let mut payload = proto::pack(&metrics);
    patch(&mut payload, b"host?", 4, &[0xE9]);
    patch(&mut payload, b"/mnt/caf?", 8, &[0xE9]);
    patch(&mut payload, b"eth?", 3, &[0xFF]);
    patch(&mut payload, b"bad??", 3, &[0xC0, 0xAF]);
    payload
}

#[test]
fn given_metrics_with_invalid_utf8_in_agent_strings_when_decoded_then_every_string_is_valid_with_replacement_characters()
 {
    // GIVEN metrics whose hostname, mount point, interface and process name are not valid UTF-8
    let payload = metrics_payload_with_bad_text();

    // WHEN they are decoded for ingest
    let decoded = lossy::unpack::<SystemMetrics>(&payload).expect("the payload decodes");

    // THEN every string is valid UTF-8 with replacement characters, and the caller is told
    assert!(decoded.replaced);
    assert_eq!(decoded.value.hostname, format!("host{REPLACEMENT}"));
    assert_eq!(decoded.value.disks[0].mount_point, format!("/mnt/caf{REPLACEMENT}"));
    assert!(decoded.value.networks[0].interface_name.contains(REPLACEMENT));
    assert!(decoded.value.top_processes[0].name.contains(REPLACEMENT));
}

#[test]
fn given_metrics_with_invalid_utf8_in_agent_strings_when_decoded_then_json_built_from_them_serialises() {
    // GIVEN metrics whose hostname and mount point are not valid UTF-8, decoded for ingest
    let decoded = lossy::unpack::<SystemMetrics>(&metrics_payload_with_bad_text()).expect("the payload decodes");

    // WHEN JSON is built from them
    let text = json!({
        "host": decoded.value.hostname,
        "mount": decoded.value.disks[0].mount_point,
    })
    .to_string();

    // THEN it serialises
    assert!(text.contains(REPLACEMENT));
}

#[test]
fn given_decoded_metrics_with_invalid_utf8_when_re_encoded_and_decoded_again_then_nothing_changes() {
    // GIVEN metrics decoded for ingest after their invalid text was replaced
    let decoded = lossy::unpack::<SystemMetrics>(&metrics_payload_with_bad_text()).expect("the payload decodes");

    // WHEN the cleaned value is encoded (as the server stores it) and decoded again
    let again = lossy::unpack::<SystemMetrics>(&proto::pack(&decoded.value)).expect("the payload decodes");

    // THEN nothing is replaced the second time and the value is the same
    assert!(!again.replaced);
    assert_eq!(again.value, decoded.value);
}

#[test]
fn given_a_log_match_with_invalid_utf8_in_every_field_when_decoded_then_all_fields_are_valid_and_the_caller_is_told() {
    // GIVEN a log match with invalid UTF-8 in every field
    let log_match = LogMatch {
        indicator_name: "ind?".to_string(),
        path: "/var/log/?".to_string(),
        matched_line: "line ?".to_string(),
        severity: "red?".to_string(),
    };
    let mut payload = proto::pack(&log_match);
    patch(&mut payload, b"ind?", 3, &[0xE9]);
    patch(&mut payload, b"/var/log/?", 9, &[0xFF]);
    patch(&mut payload, b"line ?", 5, &[0xC3]);
    patch(&mut payload, b"red?", 3, &[0x80]);

    // WHEN it is decoded for ingest
    let decoded = lossy::unpack::<LogMatch>(&payload).expect("the payload decodes");

    // THEN all fields are valid UTF-8 with replacement characters
    assert!(decoded.replaced);
    for field in [
        &decoded.value.indicator_name,
        &decoded.value.path,
        &decoded.value.matched_line,
        &decoded.value.severity,
    ] {
        assert!(field.contains(REPLACEMENT), "{field:?}");
    }
}

#[test]
fn given_clean_metrics_when_decoded_then_nothing_changes() {
    // GIVEN clean metrics
    let metrics = SystemMetrics {
        hostname: "caf\u{e9}-host".to_string(),
        ..SystemMetrics::default()
    };
    let payload = proto::pack(&metrics);

    // WHEN they are decoded for ingest
    let decoded = lossy::unpack::<SystemMetrics>(&payload).expect("the payload decodes");

    // THEN nothing changes
    assert!(!decoded.replaced);
    assert_eq!(decoded.value.hostname, "caf\u{e9}-host");
}

#[test]
fn given_a_router_and_a_dealer_when_the_liveness_options_are_applied_then_both_report_the_heartbeat_and_keepalive_settings()
 {
    // GIVEN a ROUTER and a DEALER
    let ctx = zmq::Context::new();
    let router = ctx.socket(zmq::ROUTER).expect("create a ROUTER");
    let dealer = ctx.socket(zmq::DEALER).expect("create a DEALER");

    // WHEN the liveness options are applied
    apply_connection_liveness(&router).expect("apply to the ROUTER");
    apply_connection_liveness(&dealer).expect("apply to the DEALER");

    // THEN both report the heartbeat and keepalive settings
    for socket in [&router, &dealer] {
        assert_eq!(socket.get_heartbeat_ivl().expect("heartbeat_ivl"), HEARTBEAT_IVL_MS);
        assert_eq!(
            socket.get_heartbeat_timeout().expect("heartbeat_timeout"),
            HEARTBEAT_TIMEOUT_MS
        );
        assert_eq!(socket.get_heartbeat_ttl().expect("heartbeat_ttl"), HEARTBEAT_TTL_MS);
        assert_eq!(socket.get_tcp_keepalive().expect("tcp_keepalive"), 1);
        assert_eq!(
            socket.get_tcp_keepalive_idle().expect("tcp_keepalive_idle"),
            TCP_KEEPALIVE_IDLE_SECONDS
        );
    }
}

#[test]
fn given_agent_ids_that_enrollment_accepts_when_checked_then_they_are_valid() {
    // GIVEN agent ids that enrollment accepts
    // WHEN checked
    // THEN they are valid
    assert!(is_valid_agent_id("agent-alpha"));
    assert!(is_valid_agent_id("web_01.example-corp"));
    assert!(is_valid_agent_id(&"a".repeat(64)));
}

#[test]
fn given_agent_ids_with_invalid_text_a_separator_control_characters_or_a_bad_length_when_checked_then_they_are_not_valid()
 {
    // GIVEN agent ids that carry a separator or control characters, or have a bad length
    // (invalid UTF-8 cannot be a Rust string: the lossy decoder turns it into U+FFFD, which is not allowed either)
    // WHEN checked
    // THEN they are not valid
    assert!(!is_valid_agent_id(""));
    assert!(!is_valid_agent_id(&"a".repeat(65)));
    assert!(!is_valid_agent_id("agent\u{FFFD}"));
    assert!(!is_valid_agent_id("agent:alpha"));
    assert!(!is_valid_agent_id("agent\nalpha"));
    assert!(!is_valid_agent_id("agent\0alpha"));
}
