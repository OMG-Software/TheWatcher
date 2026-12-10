//! Journal monitors reading the real systemd journal (Linux). Each test logs
//! through `systemd-cat`, whose entries journald files under the unit this
//! test process runs in, and watches that unit. Each uses its own unique
//! token, so tests running at the same time do not disturb each other.
//!
//! A host without a readable system journal (a container, no systemd, a user
//! outside the systemd-journal group) cannot run them: each test then says why
//! and returns.
#![cfg(target_os = "linux")]

mod collectors_log_support;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use collectors_log_support::*;
use thewatcher::collector_config::LogMonitorConfig;
use thewatcher::collectors::log::{LogAllowlist, LogCollector};
use thewatcher::proto::LogMatch;

/// The unit journald files this process's entries under: the first unit in
/// its cgroup path that is not a slice, as journald's `cg_path_get_unit` reads it.
fn own_unit() -> Option<String> {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    path.split('/')
        .filter(|part| !part.is_empty() && !part.ends_with(".slice"))
        .find(|part| part.ends_with(".service") || part.ends_with(".scope"))
        .map(str::to_string)
}

/// Why the journal tests cannot run here, or `None` when they can.
fn cannot_run() -> Option<String> {
    let readable = Command::new("journalctl")
        .args(["--system", "-n", "1", "-q", "-o", "cat"])
        .stdin(Stdio::null())
        .output();
    match readable {
        Ok(output) if output.status.success() && !output.stdout.is_empty() => {}
        Ok(_) => return Some("the system journal is not readable by this user".to_string()),
        Err(error) => return Some(format!("journalctl cannot run ({error})")),
    }
    if Command::new("systemd-cat").arg("--help").output().is_err() {
        return Some("systemd-cat is not installed".to_string());
    }
    if own_unit().is_none() {
        return Some("this process is not in a systemd unit".to_string());
    }
    None
}

macro_rules! require_journal {
    () => {
        if let Some(reason) = cannot_run() {
            eprintln!("SKIPPED: {reason}; the journal scenario cannot run here");
            return;
        }
    };
}

/// A token no other journal entry carries.
fn token(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("twtest-{name}-{}-{nanos}", std::process::id())
}

/// Logs `message` at `priority` under the identifier `thewatcher-test`.
fn log_entry(priority: &str, message: &str) {
    let status = Command::new("systemd-cat")
        .args(["-t", "thewatcher-test", "-p", priority, "echo", message])
        .status()
        .expect("run systemd-cat");
    assert!(status.success(), "systemd-cat failed");
}

fn unit_watch(unit: &str, pattern: &str) -> LogMonitorConfig {
    LogMonitorConfig {
        pattern: pattern.to_string(),
        indicator_name: "journal-test".to_string(),
        severity: "yellow".to_string(),
        source: "journal".to_string(),
        target: unit.to_string(),
        ..LogMonitorConfig::default()
    }
}

/// A collector allowed to read `allowed`, watching `unit`, ticked once so its
/// journal opens (after the newest entry, as a file watch starts at the end
/// of its file).
fn opened(allowed: &str, unit: &str, pattern: &str) -> LogCollector {
    let mut collector = LogCollector::new();
    collector.set_allowlist(LogAllowlist {
        journal_units: vec![allowed.to_string()],
        ..LogAllowlist::default()
    });
    collector.set_configs(vec![unit_watch(unit, pattern)]);
    assert!(
        tick_and_take(&mut collector).is_empty(),
        "the first tick only opens the journal"
    );
    collector
}

/// Ticks until a match mentions `needle` or a few seconds pass (journald
/// writes asynchronously); returns every match seen.
fn tick_until(collector: &mut LogCollector, needle: &str) -> Vec<LogMatch> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        seen.extend(tick_and_take(collector));
        if seen.iter().any(|m| m.matched_line.contains(needle)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    seen
}

#[test]
fn given_a_journal_monitor_when_its_unit_logs_a_matching_entry_then_it_is_reported_with_priority_and_identifier() {
    require_journal!();
    // GIVEN a monitor on this process's unit for this test's token
    let unit = own_unit().expect("checked above");
    let token = token("match");
    let mut collector = opened(&unit, &unit, &token);

    // WHEN the unit logs an error carrying the token
    log_entry("err", &format!("disk failure {token}"));
    let matches = tick_until(&mut collector, &token);

    // THEN it is reported once, led by its priority and identifier
    assert_eq!(matches.len(), 1, "{matches:?}");
    assert_eq!(
        matches[0].matched_line,
        format!("[err] thewatcher-test: disk failure {token}")
    );
    assert_eq!(matches[0].path, format!("journal:{unit}"));
    assert_eq!(matches[0].indicator_name, "journal-test");
    assert_eq!(matches[0].severity, "yellow");
}

#[test]
fn given_a_journal_monitor_when_it_starts_then_entries_written_before_it_are_not_replayed() {
    require_journal!();
    // GIVEN an entry logged before the monitor exists
    let unit = own_unit().expect("checked above");
    let token = token("history");
    log_entry("warning", &format!("old {token}"));
    std::thread::sleep(Duration::from_millis(500));

    // WHEN the monitor starts and a later entry follows
    let mut collector = opened(&unit, &unit, &token);
    log_entry("warning", &format!("new {token}"));
    let matches = tick_until(&mut collector, &format!("new {token}"));

    // THEN only the later entry is reported
    let texts: Vec<_> = matches.iter().map(|m| m.matched_line.as_str()).collect();
    assert_eq!(texts, [format!("[warning] thewatcher-test: new {token}")]);
}

#[test]
fn given_a_journal_monitor_on_a_unit_outside_the_allowlist_when_it_logs_then_nothing_is_reported() {
    require_journal!();
    // GIVEN a monitor on this process's unit while only another unit is allowed
    let unit = own_unit().expect("checked above");
    let token = token("refused");
    let mut collector = opened("thewatcher-not-this-one.service", &unit, &token);

    // WHEN the unit logs a matching entry
    log_entry("err", &format!("secret {token}"));
    std::thread::sleep(Duration::from_millis(500));

    // THEN nothing is read from the journal
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_journal_monitor_on_another_unit_when_this_unit_logs_then_nothing_is_reported() {
    require_journal!();
    // GIVEN a monitor on another (allowlisted) unit
    let token = token("other");
    let other = "thewatcher-not-this-one.service";
    let mut collector = opened(other, other, &token);

    // WHEN this process's unit logs a matching entry
    log_entry("err", &format!("elsewhere {token}"));
    std::thread::sleep(Duration::from_millis(500));

    // THEN the entry is not the other unit's, so nothing is reported
    assert!(tick_and_take(&mut collector).is_empty());
}
