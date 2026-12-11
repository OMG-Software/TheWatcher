//! The retention task prunes every growing table without any metrics arriving
//! (#76). Port of the retention scenario of `server_tests/status_engine_test.cpp`.

mod support;

use std::sync::Arc;

use support::engine::{insert_approved_agent, memory_store};
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::retention::run_retention;
use thewatcher_server::store::{
    AlertRecord, LogMatchRecord, MaintenanceWindowRecord, MetricsRow, SilenceRecord, StatusHistoryRow, Store,
};

const DAY: i64 = 86_400_000;
const NOW: i64 = 400 * DAY;

fn metrics_row(timestamp_ms: i64, byte: u8) -> MetricsRow {
    MetricsRow {
        agent_id: "agent-ret".to_string(),
        timestamp_ms,
        metrics_cbor: vec![byte],
    }
}

fn history_row(indicator: &str, old: &str, new: &str, created_at: i64) -> StatusHistoryRow {
    StatusHistoryRow {
        id: 0,
        agent_id: "agent-ret".to_string(),
        indicator: indicator.to_string(),
        old_status: old.to_string(),
        new_status: new.to_string(),
        message: String::new(),
        created_at,
    }
}

fn log_match(line: &str, created_at: i64) -> LogMatchRecord {
    LogMatchRecord {
        match_id: 0,
        agent_id: "agent-ret".to_string(),
        indicator_name: "log".to_string(),
        path: "/var/log/x".to_string(),
        matched_line: line.to_string(),
        severity: "red".to_string(),
        created_at,
    }
}

/// Old and recent rows in each growing table.
fn fixture() -> Arc<dyn Store> {
    let store = memory_store();
    let s = store.as_ref();
    insert_approved_agent(s, "agent-ret");
    s.insert_metrics(&metrics_row(NOW - 40 * DAY, 0x01)).expect("metrics");
    s.insert_metrics(&metrics_row(NOW - DAY, 0x02)).expect("metrics");

    // status_history: an old row that is also the newest of its indicator, and
    // old+new rows for another indicator.
    s.insert_status_history(&history_row("stable", "green", "green", NOW - 300 * DAY))
        .expect("history");
    s.insert_status_history(&history_row("flappy", "green", "red", NOW - 300 * DAY))
        .expect("history");
    s.insert_status_history(&history_row("flappy", "red", "green", NOW - DAY))
        .expect("history");

    let old_open = AlertRecord {
        agent_id: "agent-ret".to_string(),
        indicator: "open".to_string(),
        created_at: NOW - 300 * DAY,
        ..AlertRecord::default()
    };
    s.insert_alert(&old_open).expect("alert");
    let old_acked = AlertRecord {
        indicator: "acked".to_string(),
        ..old_open.clone()
    };
    let acked_id = s.insert_alert(&old_acked).expect("alert");
    s.acknowledge_alert(acked_id, "admin", NOW - 299 * DAY, "")
        .expect("acknowledge");
    let recent = AlertRecord {
        indicator: "recent".to_string(),
        created_at: NOW - DAY,
        ..old_open
    };
    s.insert_alert(&recent).expect("alert");

    s.insert_log_match(&log_match("old line", NOW - 40 * DAY))
        .expect("log match");
    s.insert_log_match(&log_match("new line", NOW - DAY))
        .expect("log match");

    let expired = SilenceRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: "*".to_string(),
        indicator: "*".to_string(),
        until_ms: NOW - 200 * DAY,
        created_at: NOW - 201 * DAY,
        ..SilenceRecord::default()
    };
    s.create_silence(&expired).expect("silence");
    let active = SilenceRecord {
        until_ms: NOW + DAY,
        ..expired
    };
    s.create_silence(&active).expect("silence");

    let finished = MaintenanceWindowRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: "*".to_string(),
        start_ms: NOW - 201 * DAY,
        end_ms: NOW - 200 * DAY,
        created_at: NOW - 202 * DAY,
        ..MaintenanceWindowRecord::default()
    };
    s.create_maintenance_window(&finished).expect("window");
    let upcoming = MaintenanceWindowRecord {
        start_ms: NOW + DAY,
        end_ms: NOW + 2 * DAY,
        ..finished
    };
    s.create_maintenance_window(&upcoming).expect("window");
    store
}

#[test]
fn given_old_and_recent_rows_when_retention_runs_with_defaults_then_old_metrics_and_log_matches_are_gone_and_recent_ones_stay()
 {
    let store = fixture();

    // WHEN retention runs with the default settings
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN old metrics and log matches are gone and recent ones stay
    assert_eq!(store.get_metrics("agent-ret", 10).expect("metrics").len(), 1);
    let matches = store.list_log_matches("agent-ret", 10).expect("log matches");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].matched_line, "new line");
}

#[test]
fn given_old_status_history_when_retention_runs_then_it_is_gone_but_each_indicator_keeps_its_newest_row() {
    let store = fixture();

    // WHEN retention runs with the default settings
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN old status history is gone but each indicator keeps its newest row
    assert!(
        store
            .latest_status_for_indicator("agent-ret", "stable")
            .expect("status")
            .is_some()
    );
    let flappy = store
        .latest_status_for_indicator("agent-ret", "flappy")
        .expect("status")
        .expect("a flappy row");
    assert_eq!(flappy.new_status, "green");
    assert_eq!(store.list_status_history("agent-ret", 100).expect("history").len(), 2);
}

#[test]
fn given_old_alerts_when_retention_runs_then_handled_ones_are_gone_but_open_and_recent_alerts_stay() {
    let store = fixture();

    // WHEN retention runs with the default settings
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN old handled alerts are gone but open and recent alerts stay
    let mut kept: Vec<String> = store
        .list_alerts(true)
        .expect("alerts")
        .into_iter()
        .map(|alert| alert.indicator)
        .collect();
    kept.sort();
    assert_eq!(kept, ["open", "recent"]);
}

#[test]
fn given_expired_silences_and_finished_windows_when_retention_runs_then_they_are_removed_and_active_ones_stay() {
    let store = fixture();

    // WHEN retention runs with the default settings
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN expired silences and finished windows are removed, active ones stay
    assert_eq!(store.list_silences(GLOBAL_TENANT_ID).expect("silences").len(), 1);
    assert_eq!(
        store.list_maintenance_windows(GLOBAL_TENANT_ID).expect("windows").len(),
        1
    );
}

#[test]
fn given_longer_retention_settings_when_retention_runs_then_the_longer_period_is_honoured() {
    let store = fixture();

    // WHEN the retention settings are lengthened
    store.set_setting("metrics_retention_days", "1000").expect("set");
    store.set_setting("log_matches_retention_days", "1000").expect("set");
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN the longer period is honoured
    assert_eq!(store.get_metrics("agent-ret", 10).expect("metrics").len(), 2);
    assert_eq!(store.list_log_matches("agent-ret", 10).expect("log matches").len(), 2);
}

#[test]
fn given_a_garbage_retention_setting_when_retention_runs_then_the_default_is_used_instead_of_failing() {
    let store = fixture();

    // WHEN a retention setting is garbage
    store
        .set_setting("metrics_retention_days", "not-a-number")
        .expect("set");
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN the default is used instead of failing
    assert_eq!(store.get_metrics("agent-ret", 10).expect("metrics").len(), 1);
}

#[test]
fn given_a_non_positive_retention_setting_when_retention_runs_then_the_default_is_used() {
    let store = fixture();

    // WHEN a retention setting is zero or negative
    store.set_setting("metrics_retention_days", "0").expect("set");
    store.set_setting("log_matches_retention_days", "-3").expect("set");
    run_retention(store.as_ref(), NOW).expect("retention");

    // THEN the defaults (30 days) are used, not "keep nothing" or "keep everything"
    assert_eq!(store.get_metrics("agent-ret", 10).expect("metrics").len(), 1);
    assert_eq!(store.list_log_matches("agent-ret", 10).expect("log matches").len(), 1);
}
