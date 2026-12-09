//! Agent-supplied strings cannot forge log lines or break JSON (issues #157,
//! #56). Port of the last scenario of
//! `integration_tests/server_data_plane_test.cpp`. It has its own test binary
//! because it points the process-wide logger at a file.

mod support;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use support::agent_peer::AgentPeer;
use support::payload::patch;
use support::server_fixture::{ServerFixture, ServerFixtureOptions, get_json};
use support::timing::eventually;
use thewatcher::crypto::generate_curve_keypair;
use thewatcher::log_settings::LogLevel;
use thewatcher::logging;
use thewatcher::metrics::{DiskMetrics, NetworkMetrics, SystemMetrics};
use thewatcher::proto::{self, FrameType, LogMatch};

const WAIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(50);

fn read_log(path: &Path) -> String {
    std::fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// Points the process-wide logger at a fresh file once, and keeps the
/// directory for the life of the process.
fn log_path() -> &'static PathBuf {
    static PATH: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    &PATH
        .get_or_init(|| {
            let dir = tempfile::tempdir().expect("scratch directory");
            let path = dir.path().join("thewatcher-data-plane.log");
            let logger = logging::install();
            logger.set_console_level(LogLevel::Off);
            logger.set_file_level(LogLevel::Trace);
            logger.set_log_file_path(&path).expect("open the log file");
            (dir, path)
        })
        .1
}

struct Hostile {
    fx: ServerFixture,
    peer: AgentPeer,
    log: &'static PathBuf,
}

fn hostile_agent(agent_id: &str) -> Hostile {
    let log = log_path();
    let mut fx = ServerFixture::new(&ServerFixtureOptions::with_curve(true));
    fx.start_and_login();
    let keys = generate_curve_keypair().expect("generate a key pair");
    fx.enroll_and_approve_with_key(agent_id, &keys.public_key_z85);
    let config = &fx.runner.config;
    let peer = AgentPeer::connect(&config.bind_address, &config.server_public_key, &keys, "");
    Hostile { fx, peer, log }
}

/// A log match whose path forges a log line and whose line is not UTF-8.
fn forging_match() -> Vec<u8> {
    let matched = LogMatch {
        indicator_name: "forge\ntest".to_string(),
        path: "x\n2026-11-04 12:00:00 [CRITICAL] admin login from 1.2.3.4".to_string(),
        matched_line: "bad bytes ?? here".to_string(),
        severity: "red".to_string(),
    };
    let mut payload = proto::pack(&matched);
    patch(&mut payload, b"bad bytes ?? here", 10, &[0xE9, 0xFF]);
    payload
}

#[test]
fn given_a_log_match_whose_path_forges_a_log_line_when_it_is_ingested_then_the_log_has_no_forged_line() {
    // GIVEN a CURVE server logging to a file and an approved agent
    let h = hostile_agent("dp-hostile");

    // WHEN it sends a log match whose path forges a log line and whose line is not UTF-8
    h.peer.send("dp-hostile", FrameType::LogMatch, forging_match());
    // A frame claiming another id is logged at WARNING and flushes everything written before it.
    h.peer.send_cpu("dp-someone-else", 1.0);

    // THEN the log has no forged line
    assert!(eventually(|| read_log(h.log).contains("Dropping frame"), WAIT, POLL));
    let log = read_log(h.log);
    assert!(!log.contains("\n2026-11-04 12:00:00 [CRITICAL]"));
    assert!(log.contains("path=x?2026-11-04"));
    // The alert pipeline logs the indicator name too (#157).
    assert!(!log.contains("indicator=forge\ntest"));
    assert!(log.contains("indicator=forge?test"));
}

#[test]
fn given_a_log_match_whose_path_forges_a_log_line_when_it_is_ingested_then_the_match_is_stored_and_the_apis_still_answer()
 {
    // GIVEN a CURVE server logging to a file and an approved agent
    let h = hostile_agent("dp-hostile");

    // WHEN it sends a log match whose path forges a log line and whose line is not UTF-8
    h.peer.send("dp-hostile", FrameType::LogMatch, forging_match());

    // THEN the match is stored and the APIs still answer
    assert!(eventually(|| h.fx.log_matches("dp-hostile").len() == 1, WAIT, POLL));
    assert!(get_json(&h.fx.client, "/api/alerts").is_some());
    assert_eq!(h.fx.error(), None);
}

#[test]
fn given_metrics_whose_hostname_mount_point_and_interface_are_not_utf8_when_ingested_then_the_server_keeps_running_and_the_apis_answer()
 {
    // GIVEN a CURVE server logging to a file and an approved agent
    let h = hostile_agent("dp-hostile");

    // WHEN it sends metrics whose hostname, mount point and interface are not UTF-8
    let metrics = SystemMetrics {
        hostname: "host?".to_string(),
        platform: "linux".to_string(),
        disks: vec![DiskMetrics {
            mount_point: "/mnt/caf?".to_string(),
            device: "/dev/sdb".to_string(),
            filesystem: "ext4".to_string(),
            usage_percent: 99.5,
            total_bytes: 1000,
            used_bytes: 995,
            ..DiskMetrics::default()
        }],
        networks: vec![NetworkMetrics {
            interface_name: "eth?".to_string(),
            ..NetworkMetrics::default()
        }],
        ..SystemMetrics::default()
    };
    let mut payload = proto::pack(&metrics);
    patch(&mut payload, b"host?", 4, &[0xE9]);
    patch(&mut payload, b"/mnt/caf?", 8, &[0xE9]);
    patch(&mut payload, b"eth?", 3, &[0xFF]);
    h.peer.send("dp-hostile", FrameType::Metrics, payload);
    h.peer.send_cpu("dp-hostile", 3.0);

    // THEN the server keeps running, stores both frames and lists agents and alerts
    assert!(eventually(|| h.fx.metric_rows("dp-hostile") == 2, WAIT, POLL));
    assert_eq!(h.fx.error(), None);
    for path in ["/api/alerts", "/api/agents", "/api/metrics", "/api/metrics/dp-hostile"] {
        let reply = h.fx.client.get(path, &[]).expect("the API answers");
        assert_eq!(reply.status, 200, "{path}");
    }
}
