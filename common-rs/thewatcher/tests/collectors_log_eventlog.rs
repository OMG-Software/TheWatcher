//! Event Log monitors reading the real Application channel (Windows). Each
//! test writes events with `ReportEventW` under a source name that is not
//! registered: any user may write to the Application log that way, and Windows
//! then has no message file for the event, so the monitor matches its XML.
//! Every test uses its own unique token, so tests running at the same time
//! (and anything else writing to the log) do not disturb each other.
#![cfg(windows)]

mod collectors_log_support;

use std::time::{Duration, Instant};

use collectors_log_support::*;
use thewatcher::collector_config::LogMonitorConfig;
use thewatcher::collectors::log::{LogAllowlist, LogCollector};
use thewatcher::proto::LogMatch;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE, RegisterEventSourceW,
    ReportEventW,
};

const SOURCE: &str = "TheWatcherAgentTest";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A token no other event in the log carries.
fn token(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("twtest-{name}-{}-{nanos}", std::process::id())
}

/// Writes one event with `text` as its only insertion string.
fn report(kind: REPORT_EVENT_TYPE, event_id: u32, text: &str) {
    let source = wide(SOURCE);
    // SAFETY: the local computer and a NUL-terminated source name.
    let log = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
    assert!(
        !log.is_null(),
        "RegisterEventSourceW failed: {}",
        std::io::Error::last_os_error()
    );
    let text = wide(text);
    let strings = [text.as_ptr()];
    // SAFETY: an open event source and one NUL-terminated string; no SID, no raw data.
    let written = unsafe {
        ReportEventW(
            log,
            kind,
            0,
            event_id,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: the handle RegisterEventSourceW returned, closed once.
    unsafe { DeregisterEventSource(log) };
    assert!(written != 0, "ReportEventW failed: {error}");
}

fn application_watch(pattern: &str, indicator: &str) -> LogMonitorConfig {
    LogMonitorConfig {
        pattern: pattern.to_string(),
        indicator_name: indicator.to_string(),
        severity: "amber".to_string(),
        source: "eventlog".to_string(),
        target: "Application".to_string(),
        ..LogMonitorConfig::default()
    }
}

/// A collector allowed to read `channels`, watching `configs`, ticked once so
/// its subscriptions start (from the newest event, as a file watch starts at
/// the end of its file).
fn subscribed(channels: &[&str], configs: Vec<LogMonitorConfig>) -> LogCollector {
    let mut collector = LogCollector::new();
    collector.set_allowlist(LogAllowlist {
        event_channels: channels.iter().map(|c| c.to_string()).collect(),
        ..LogAllowlist::default()
    });
    collector.set_configs(configs);
    assert!(
        tick_and_take(&mut collector).is_empty(),
        "the first tick only subscribes"
    );
    collector
}

/// Ticks until a match mentions `needle` or a few seconds pass (the Event Log
/// service delivers events asynchronously); returns every match seen.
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
fn given_an_event_log_monitor_when_a_matching_event_is_written_then_it_is_reported_with_its_level_id_and_source() {
    // GIVEN a monitor on the Application channel for this test's token
    let token = token("match");
    let mut collector = subscribed(&["Application"], vec![application_watch(&token, "app-errors")]);

    // WHEN an error event carrying the token is written
    report(EVENTLOG_ERROR_TYPE, 4242, &format!("disk failure {token}"));
    let matches = tick_until(&mut collector, &token);

    // THEN it is reported once, as one line led by its level, id and source
    let hits: Vec<_> = matches.iter().filter(|m| m.matched_line.contains(&token)).collect();
    assert_eq!(hits.len(), 1, "{matches:?}");
    let hit = hits[0];
    assert_eq!(hit.indicator_name, "app-errors");
    assert_eq!(hit.severity, "amber");
    assert_eq!(hit.path, "eventlog:Application");
    assert!(
        hit.matched_line.starts_with(&format!("[Error] 4242 {SOURCE}: ")),
        "{}",
        hit.matched_line
    );
    assert!(!hit.matched_line.contains('\n'), "one line: {}", hit.matched_line);
}

#[test]
fn given_an_event_log_monitor_when_it_starts_then_events_written_before_it_are_not_replayed() {
    // GIVEN an event written before the monitor exists
    let token = token("history");
    report(EVENTLOG_WARNING_TYPE, 1, &format!("old {token}"));

    // WHEN the monitor starts and a later event follows
    let mut collector = subscribed(&["Application"], vec![application_watch(&token, "app")]);
    report(EVENTLOG_WARNING_TYPE, 2, &format!("new {token}"));
    let matches = tick_until(&mut collector, &format!("new {token}"));

    // THEN only the later event is reported
    let texts: Vec<_> = matches
        .iter()
        .map(|m| m.matched_line.as_str())
        .filter(|line| line.contains(&token))
        .collect();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].contains(&format!("new {token}")), "{texts:?}");
    assert!(texts[0].starts_with("[Warning] 2 "), "{texts:?}");
}

#[test]
fn given_a_pattern_on_the_level_when_events_of_two_levels_are_written_then_only_the_matching_level_is_reported() {
    // GIVEN a monitor for error events carrying this test's token
    let token = token("level");
    let mut collector = subscribed(
        &["application"], // channel names compare without regard to case
        vec![application_watch(&format!(r"^\[Error\] .*{token}"), "errors-only")],
    );

    // WHEN a warning and then an error carrying it are written
    report(EVENTLOG_WARNING_TYPE, 10, &format!("warn {token}"));
    report(EVENTLOG_ERROR_TYPE, 11, &format!("fail {token}"));
    let matches = tick_until(&mut collector, &format!("fail {token}"));

    // THEN only the error is reported
    let texts: Vec<_> = matches.iter().map(|m| m.matched_line.as_str()).collect();
    assert_eq!(texts.len(), 1, "{texts:?}");
    assert!(texts[0].contains(&format!("fail {token}")), "{texts:?}");
}

#[test]
fn given_a_channel_outside_the_allowlist_when_an_event_is_written_then_nothing_is_reported() {
    // GIVEN a monitor on Application while only System is allowed
    let token = token("refused");
    let mut collector = subscribed(&["System"], vec![application_watch(&token, "app")]);

    // WHEN a matching event is written
    report(EVENTLOG_ERROR_TYPE, 3, &format!("secret {token}"));
    std::thread::sleep(Duration::from_millis(500));

    // THEN nothing is read from the channel
    assert!(tick_and_take(&mut collector).is_empty());
}

#[test]
fn given_a_channel_that_does_not_exist_when_ticked_then_nothing_is_reported_and_other_monitors_still_work() {
    // GIVEN an allowlisted channel that does not exist, beside Application
    let token = token("missing");
    let mut missing = application_watch(&token, "missing");
    missing.target = "TheWatcher-No-Such-Channel/Operational".to_string();
    let mut collector = subscribed(
        &["TheWatcher-No-Such-Channel/Operational", "Application"],
        vec![missing, application_watch(&token, "app")],
    );

    // WHEN a matching event is written to Application
    report(EVENTLOG_ERROR_TYPE, 5, &format!("still {token}"));
    let matches = tick_until(&mut collector, &token);

    // THEN the Application monitor reports it, and the missing channel only logs a warning
    assert_eq!(matches.len(), 1, "{matches:?}");
    assert_eq!(matches[0].indicator_name, "app");
}

#[test]
fn given_more_event_bytes_than_a_tick_reads_when_ticked_then_each_tick_stays_in_budget_and_none_are_lost() {
    // GIVEN a monitor, and 100 matching events of about 14 KB each: a full
    // batch of 64 is under the 1 MiB a watch reads per tick, so a tick takes
    // a second batch and crosses the limit inside it
    const EVENTS: usize = 100;
    const BYTES_PER_TICK: usize = 1024 * 1024;
    const LINE_LIMIT: usize = 64 * 1024;
    let token = token("budget");
    let mut collector = subscribed(&["Application"], vec![application_watch(&token, "big")]);
    let padding = "x".repeat(14_000);
    for n in 0..EVENTS {
        report(EVENTLOG_WARNING_TYPE, 4300, &format!("{token} #{n:03}# {padding}"));
    }
    // Delivery is asynchronous: let every event reach the subscription first,
    // so the first tick has more waiting than its budget.
    std::thread::sleep(Duration::from_secs(2));

    // WHEN the collector ticks until every event has been reported
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut ticks: Vec<Vec<LogMatch>> = Vec::new();
    while Instant::now() < deadline && ticks.iter().map(Vec::len).sum::<usize>() < EVENTS {
        ticks.push(tick_and_take(&mut collector));
        std::thread::sleep(Duration::from_millis(100));
    }

    // THEN no tick read more than its budget (plus the one event that crossed it)
    for tick in &ticks {
        let bytes: usize = tick.iter().map(|m| m.matched_line.len()).sum();
        assert!(bytes <= BYTES_PER_TICK + LINE_LIMIT, "one tick read {bytes} bytes");
    }
    // AND every event was reported once, in order: none was lost between ticks
    let numbers: Vec<usize> = ticks
        .iter()
        .flatten()
        .filter_map(|m| m.matched_line.split('#').nth(1)?.parse().ok())
        .collect();
    assert_eq!(numbers, (0..EVENTS).collect::<Vec<_>>());
}
