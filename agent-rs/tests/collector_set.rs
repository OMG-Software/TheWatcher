//! The agent's collector set (port of `agent/collector_set.hpp`).

use std::fs;
use std::io::Write;

use thewatcher::collector_config::{CollectorConfig, LogMonitorConfig};
use thewatcher::collectors::Collector;
use thewatcher::collectors::log::LogAllowlist;
use thewatcher::metrics::SystemMetrics;
use thewatcher_agent::collector_set::CollectorSet;

fn log_monitor(path: &std::path::Path) -> CollectorConfig {
    CollectorConfig {
        logs: vec![LogMonitorConfig {
            path: path.to_string_lossy().into_owned(),
            pattern: "ERROR".to_string(),
            indicator_name: "errors".to_string(),
            severity: "red".to_string(),
            ..LogMonitorConfig::default()
        }],
        ..CollectorConfig::default()
    }
}

#[test]
fn given_a_collector_set_when_visited_then_every_collector_is_seen_in_collection_order() {
    // GIVEN a collector set
    let mut set = CollectorSet::new(5, LogAllowlist::default());

    // WHEN it is visited
    let mut names = Vec::new();
    set.for_each(|collector| names.push(collector.name()));

    // THEN all seven collectors appear, in the order the agent collects them
    assert_eq!(names, ["cpu", "memory", "disk", "process", "network", "logins", "log"]);
}

#[test]
fn given_a_server_pushed_log_monitor_when_applied_then_the_log_collector_reports_new_matches() {
    // GIVEN an existing log file inside the allowlist (a watch starts at its end, issue #90)
    let dir = tempfile::tempdir().expect("temp dir");
    let log_path = dir.path().join("app.log");
    fs::write(&log_path, "old ERROR line\n").expect("write log");
    let mut set = CollectorSet::new(
        5,
        LogAllowlist {
            dirs: vec![dir.path().to_path_buf()],
            ..LogAllowlist::default()
        },
    );

    // WHEN the server's monitor is applied, a line is appended and the log collector ticks
    set.apply(&log_monitor(&log_path));
    set.log_mut().tick();
    let mut file = fs::OpenOptions::new().append(true).open(&log_path).expect("open log");
    file.write_all(b"all fine\nERROR disk on fire\n").expect("append");
    drop(file);
    set.log_mut().tick();
    let matches = set.log_mut().take_matches();

    // THEN only the new matching line is reported under the monitor's indicator
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].indicator_name, "errors");
    assert_eq!(matches[0].matched_line, "ERROR disk on fire");
}

#[test]
fn given_no_allowlist_when_a_log_monitor_is_applied_then_nothing_is_read() {
    // GIVEN a log file and a set with an empty allowlist (SEC-10, fail closed)
    let dir = tempfile::tempdir().expect("temp dir");
    let log_path = dir.path().join("app.log");
    fs::write(&log_path, "").expect("write log");
    let mut set = CollectorSet::new(5, LogAllowlist::default());

    // WHEN a monitor for the file is applied and an error line is appended
    set.apply(&log_monitor(&log_path));
    set.log_mut().tick();
    fs::write(&log_path, "ERROR secret\n").expect("append");
    set.log_mut().tick();

    // THEN no match is produced
    assert!(set.log_mut().take_matches().is_empty());
}

#[test]
fn given_a_process_limit_when_it_is_changed_then_the_next_snapshot_honours_it() {
    // GIVEN a set reporting up to 1000 processes
    let mut set = CollectorSet::new(1000, LogAllowlist::default());
    let mut wide = SystemMetrics::default();
    set.process_mut().update(&mut wide).expect("process table is readable");

    // WHEN the limit drops to one
    set.process_mut().set_limit(1);
    let mut narrow = SystemMetrics::default();
    set.process_mut()
        .update(&mut narrow)
        .expect("process table is readable");

    // THEN at most one process is reported
    assert!(wide.top_processes.len() > 1);
    assert_eq!(narrow.top_processes.len(), 1);
}
