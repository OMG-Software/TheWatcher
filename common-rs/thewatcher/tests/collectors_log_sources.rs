//! Journal and Event Log monitors beside file monitors: the allowlists that
//! gate them (SEC-10), sources a platform does not have, and sources this
//! build does not know. Reading a real journal or Event Log is tested in
//! `collectors_log_journal.rs` (Linux) and `collectors_log_eventlog.rs` (Windows).

mod collectors_log_support;

use collectors_log_support::*;
use thewatcher::collector_config::{LogMonitorConfig, LogSource};
use thewatcher::collectors::log::{LogAllowlist, LogCollector, parse_log_allowed_names};

fn source_watch(source: LogSource, target: &str) -> LogMonitorConfig {
    LogMonitorConfig {
        pattern: "ERROR".to_string(),
        indicator_name: format!("log:{}", source.as_str()),
        source: source.as_str().to_string(),
        target: target.to_string(),
        ..LogMonitorConfig::default()
    }
}

/// Ticks a few times, as the agent would, and returns every match.
fn tick_a_few(collector: &mut LogCollector) -> usize {
    (0..3).map(|_| tick_and_take(collector).len()).sum()
}

#[test]
fn given_allowlists_of_names_when_parsed_then_commas_separate_them_and_blanks_are_dropped() {
    // GIVEN name lists as an operator might write them
    // WHEN parsed
    // THEN each name is kept once, trimmed, and empty entries go
    assert_eq!(parse_log_allowed_names("nginx.service"), ["nginx.service"]);
    assert_eq!(
        parse_log_allowed_names(" System , Windows PowerShell,,Microsoft-Windows-Sysmon/Operational "),
        ["System", "Windows PowerShell", "Microsoft-Windows-Sysmon/Operational"]
    );
    assert_eq!(
        parse_log_allowed_names("sys-devices-pci0000:00.device,getty@tty1"),
        ["sys-devices-pci0000:00.device", "getty@tty1"]
    );
    assert!(parse_log_allowed_names("").is_empty());
    assert!(parse_log_allowed_names(" , ,").is_empty());
}

#[test]
fn given_journal_and_event_log_monitors_without_their_allowlists_when_ticked_then_nothing_is_read_and_files_still_are()
{
    // GIVEN a collector that may read files but no journal unit or channel,
    // watching a file, the System channel and the sshd unit
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("app.log");
    start_tailing(
        &mut collector,
        &path,
        vec![
            watch(&path, "ERROR"),
            source_watch(LogSource::EventLog, "System"),
            source_watch(LogSource::Journal, "sshd"),
        ],
    );

    // WHEN the file gets a matching line and the collector ticks
    write_lines(&path, &["ERROR disk full"]);
    let matches = tick_and_take(&mut collector);

    // THEN only the file's line is reported: the other sources are off (fail closed)
    assert_eq!(lines(&matches), ["ERROR disk full"]);
    assert_eq!(matches[0].indicator_name, "log:test");
}

#[test]
fn given_a_monitor_whose_source_this_build_does_not_know_when_ticked_then_it_is_skipped_and_files_are_still_read() {
    // GIVEN a monitor from a newer server, with a source this agent does not
    // know, beside a file monitor
    let scratch = Scratch::new();
    let mut collector = scratch.collector();
    let path = scratch.logs().join("app.log");
    let unknown = LogMonitorConfig {
        source: "carrier-pigeon".to_string(),
        target: "loft-3".to_string(),
        ..watch(&path, "ERROR")
    };
    start_tailing(&mut collector, &path, vec![unknown, watch(&path, "ERROR")]);

    // WHEN the file gets a matching line
    write_lines(&path, &["ERROR once"]);
    let matches = tick_and_take(&mut collector);

    // THEN the file monitor reports it once, and the unknown monitor does not
    // read the file it names in path
    assert_eq!(lines(&matches), ["ERROR once"]);
}

#[test]
fn given_a_source_this_platform_does_not_have_when_allowlisted_and_ticked_then_nothing_is_read() {
    // GIVEN the source the other platform has, allowlisted anyway
    let (source, target) = if cfg!(windows) {
        (LogSource::Journal, "sshd.service")
    } else {
        (LogSource::EventLog, "System")
    };
    let mut collector = LogCollector::new();
    collector.set_allowlist(LogAllowlist {
        journal_units: vec!["sshd.service".to_string()],
        event_channels: vec!["System".to_string()],
        ..LogAllowlist::default()
    });
    collector.set_configs(vec![source_watch(source, target)]);

    // WHEN it ticks
    // THEN it reads nothing and does not fail
    assert_eq!(tick_a_few(&mut collector), 0);
}

#[test]
fn given_a_journal_or_channel_target_outside_its_allowlist_or_invalid_when_ticked_then_nothing_is_read() {
    // GIVEN allowlists naming one unit and one channel
    let mut collector = LogCollector::new();
    collector.set_allowlist(LogAllowlist {
        journal_units: vec!["nginx".to_string()],
        event_channels: vec!["Application".to_string()],
        ..LogAllowlist::default()
    });

    // WHEN monitors name other units and channels, or names no log can have
    collector.set_configs(vec![
        source_watch(LogSource::Journal, "sshd.service"),
        source_watch(LogSource::Journal, "../../etc/shadow"),
        source_watch(LogSource::EventLog, "Security"),
        source_watch(LogSource::EventLog, r"C:\Windows\System32\winevt\Logs\Application.evtx"),
    ]);

    // THEN nothing is read
    assert_eq!(tick_a_few(&mut collector), 0);
}

#[test]
fn given_invalid_allowlist_entries_when_set_then_they_allow_nothing() {
    // GIVEN allowlists made only of names no unit or channel can have
    let mut collector = LogCollector::new();
    collector.set_allowlist(LogAllowlist {
        journal_units: vec!["nginx service".to_string(), String::new()],
        event_channels: vec!["*".to_string(), "Sys\ntem".to_string()],
        ..LogAllowlist::default()
    });

    // WHEN monitors name units and channels anyway
    collector.set_configs(vec![
        source_watch(LogSource::Journal, "nginx.service"),
        source_watch(LogSource::EventLog, "System"),
    ]);

    // THEN the allowlists count as empty and nothing is read
    assert_eq!(tick_a_few(&mut collector), 0);
}
