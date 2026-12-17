//! StatusEngine: transitions, thresholds, confirmation, anomaly and stale
//! detection, processes and interfaces. Port of
//! `server_tests/status_engine_test.cpp` (the maintenance scenarios are in
//! `status_engine_maintenance.rs`, the retention one in `retention.rs`).

mod support;

use std::sync::Arc;

use support::engine::{
    add_runbook, configure_agent, insert_approved_agent, insert_metrics, memory_store, metrics_with_cpu,
    metrics_with_processes,
};
use support::faulty_sqlite::FaultySqlite;
use thewatcher::collector_config::{DiskMonitorConfig, NetworkInterfaceConfig, ProcessWatchConfig};
use thewatcher::metrics::{NetworkMetrics, SystemMetrics};
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::status_engine::{
    IndicatorStatus, StatusEngine, is_worse_status, status_from_string, status_to_string,
};
use thewatcher_server::store::{AlertRecord, SilenceRecord, Store};

/// A store with one approved agent and an engine on it.
struct Harness {
    store: Arc<dyn Store>,
    engine: StatusEngine,
    agent: &'static str,
}

impl Harness {
    fn new(agent: &'static str) -> Self {
        let store = memory_store();
        insert_approved_agent(store.as_ref(), agent);
        let engine = StatusEngine::new(Arc::clone(&store));
        Self { store, engine, agent }
    }

    fn configure(&self, edit: impl FnOnce(&mut thewatcher::collector_config::CollectorConfig)) {
        configure_agent(self.store.as_ref(), self.agent, edit);
    }

    fn evaluate(&mut self, metrics: &SystemMetrics, at: i64) {
        self.engine.evaluate_metrics(self.agent, metrics, at).expect("evaluate");
    }

    /// Stores the metrics (as the server does before evaluating), then evaluates them.
    fn record(&mut self, metrics: &SystemMetrics, at: i64) {
        insert_metrics(self.store.as_ref(), self.agent, at, metrics);
        self.evaluate(metrics, at);
    }

    fn status(&self, indicator: &str) -> Option<String> {
        self.store
            .latest_status_for_indicator(self.agent, indicator)
            .expect("status")
            .map(|row| row.new_status)
    }

    fn unacknowledged(&self) -> Vec<AlertRecord> {
        self.store.list_unacknowledged_alerts().expect("alerts")
    }

    fn active(&self) -> Vec<AlertRecord> {
        self.store.list_alerts(false).expect("alerts")
    }

    fn saw_transition(&self, indicator: &str, old: &str, new: &str) -> bool {
        self.store
            .list_status_history(self.agent, 20)
            .expect("history")
            .iter()
            .any(|row| row.indicator == indicator && row.old_status == old && row.new_status == new)
    }
}

fn watch(name: &str, expected_count: i32) -> ProcessWatchConfig {
    ProcessWatchConfig {
        name: name.to_string(),
        expected_count,
        ..ProcessWatchConfig::default()
    }
}

// -- Transitions and alerts ----------------------------------------------------

#[test]
fn given_baseline_metrics_when_cpu_crosses_the_degraded_threshold_then_an_alert_is_generated_for_the_worsening() {
    // GIVEN an approved agent with baseline metrics
    let mut h = Harness::new("agent-status");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN the CPU indicator crosses the absolute degraded threshold
    h.record(&metrics_with_cpu(91.0), 2000);

    // THEN an alert is generated for the worsening transition
    let alerts = h.unacknowledged();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].agent_id, "agent-status");
    assert_eq!(alerts[0].indicator, "cpu");
    assert_eq!(alerts[0].old_status, "green");
    assert_eq!(alerts[0].new_status, "amber");
}

#[test]
fn given_an_amber_cpu_when_it_recovers_then_the_recovery_is_stored_in_history_without_another_alert() {
    // GIVEN an agent whose CPU went amber
    let mut h = Harness::new("agent-status");
    h.record(&metrics_with_cpu(10.0), 1000);
    h.record(&metrics_with_cpu(91.0), 2000);

    // WHEN the CPU indicator recovers
    h.record(&metrics_with_cpu(10.0), 3000);

    // THEN the recovery is stored in history without creating another alert
    assert_eq!(h.active().len(), 1);
    assert!(h.saw_transition("cpu", "amber", "green"));
}

#[test]
fn given_two_readings_required_when_only_one_high_reading_arrives_then_the_status_stays_green_and_the_pending_count_is_stored()
 {
    // GIVEN an approved agent requiring two CPU readings before changing state
    let mut h = Harness::new("agent-confirmed");
    h.configure(|config| config.cpu_readings = 2);

    // WHEN only one high CPU reading is received
    h.record(&metrics_with_cpu(10.0), 1000);
    h.record(&metrics_with_cpu(96.0), 2000);

    // THEN the last committed status stays green and the pending count is stored
    assert_eq!(h.status("cpu").as_deref(), Some("green"));
    let pending = h
        .store
        .get_pending_status("agent-confirmed", "cpu")
        .expect("pending")
        .expect("a pending status");
    assert_eq!(pending.target_status, "red");
    assert_eq!(pending.count, 1);
}

#[test]
fn given_two_readings_required_when_two_consecutive_high_readings_arrive_then_red_is_committed_and_an_alert_is_generated()
 {
    // GIVEN an approved agent requiring two CPU readings before changing state
    let mut h = Harness::new("agent-confirmed");
    h.configure(|config| config.cpu_readings = 2);

    // WHEN two consecutive high CPU readings are received
    h.record(&metrics_with_cpu(10.0), 1000);
    let high = metrics_with_cpu(96.0);
    h.record(&high, 2000);
    h.record(&high, 3000);

    // THEN the red status is committed and an alert is generated
    assert_eq!(h.status("cpu").as_deref(), Some("red"));
    assert!(
        h.store
            .get_pending_status("agent-confirmed", "cpu")
            .expect("pending")
            .is_none()
    );
    assert_eq!(h.unacknowledged().len(), 1);
}

#[test]
fn given_three_readings_required_when_readings_alternate_between_red_and_amber_then_amber_is_confirmed_and_alerted() {
    // GIVEN an approved agent requiring three CPU readings, with a green baseline
    let mut h = Harness::new("agent-alternating");
    h.configure(|config| config.cpu_readings = 3);
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN three consecutive bad readings alternate between red and amber
    h.record(&metrics_with_cpu(96.0), 2000);
    h.record(&metrics_with_cpu(91.0), 3000);
    assert_eq!(h.status("cpu").as_deref(), Some("green"));
    h.record(&metrics_with_cpu(96.0), 4000);

    // THEN the least severe level every reading reached is confirmed and alerted
    assert_eq!(h.status("cpu").as_deref(), Some("amber"));
    let alerts = h.unacknowledged();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        (alerts[0].old_status.as_str(), alerts[0].new_status.as_str()),
        ("green", "amber")
    );
    assert!(
        h.store
            .get_pending_status("agent-alternating", "cpu")
            .expect("pending")
            .is_none()
    );
}

#[test]
fn given_three_readings_required_when_a_green_reading_interrupts_the_bad_ones_then_nothing_is_confirmed() {
    // GIVEN an approved agent requiring three CPU readings, with a green baseline
    let mut h = Harness::new("agent-interrupted");
    h.configure(|config| config.cpu_readings = 3);
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN a green reading falls between bad ones
    h.record(&metrics_with_cpu(96.0), 2000);
    h.record(&metrics_with_cpu(91.0), 3000);
    h.record(&metrics_with_cpu(10.0), 4000);
    h.record(&metrics_with_cpu(96.0), 5000);

    // THEN the count starts again and nothing is confirmed yet
    assert_eq!(h.status("cpu").as_deref(), Some("green"));
    assert!(h.unacknowledged().is_empty());
}

#[test]
fn given_no_status_history_when_the_first_reading_is_already_red_then_an_alert_is_raised() {
    // GIVEN an approved agent with no status history yet
    let mut h = Harness::new("agent-first-red");

    // WHEN its very first CPU reading is already past the critical threshold
    h.record(&metrics_with_cpu(96.0), 1000);

    // THEN the problem is alerted, as a worsening from Grey (no data)
    assert_eq!(h.status("cpu").as_deref(), Some("red"));
    let alerts: Vec<_> = h
        .unacknowledged()
        .into_iter()
        .filter(|a| a.indicator == "cpu")
        .collect();
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        (alerts[0].old_status.as_str(), alerts[0].new_status.as_str()),
        ("grey", "red")
    );
}

#[test]
fn given_no_status_history_when_the_first_reading_is_green_then_no_alert_is_raised() {
    // GIVEN an approved agent with no status history yet
    let mut h = Harness::new("agent-first-green");

    // WHEN its first reading is healthy
    h.record(&metrics_with_cpu(10.0), 1000);

    // THEN the initial status is stored without an alert
    assert_eq!(h.status("cpu").as_deref(), Some("green"));
    assert!(h.unacknowledged().is_empty());
}

#[test]
fn given_disk_and_network_configuration_when_metrics_cross_the_thresholds_then_history_identifies_the_disk_and_interface()
 {
    // GIVEN an approved agent with configured disk and network checks
    let mut h = Harness::new("agent-items");
    h.configure(|config| {
        config.disks.push(DiskMonitorConfig {
            mount_point: "/data".to_string(),
            device: "/dev/sdb1".to_string(),
            ..DiskMonitorConfig::default()
        });
        config.networks.push(NetworkInterfaceConfig {
            interface_name: "eth0".to_string(),
            ..NetworkInterfaceConfig::default()
        });
    });
    let mut metrics = metrics_with_cpu(10.0);
    metrics.disks[0].mount_point = "/data".to_string();
    metrics.disks[0].device = "/dev/sdb1".to_string();
    metrics.disks[0].usage_percent = 96.0;
    metrics.networks[0].bytes_recv_per_sec = 20_000_000;
    metrics.networks[0].bytes_sent_per_sec = 20_000_000;

    // WHEN metrics cross disk percent and interface Mbps thresholds
    h.record(&metrics, 1000);

    // THEN per-item status history and alerts identify the disk and interface
    let disk = h
        .store
        .latest_status_for_indicator("agent-items", "disk:/data")
        .expect("status")
        .expect("a disk status");
    assert_eq!(disk.new_status, "red");
    assert!(disk.message.contains("/data (/dev/sdb1)"), "{}", disk.message);

    let network = h
        .store
        .latest_status_for_indicator("agent-items", "network:eth0")
        .expect("status")
        .expect("a network status");
    assert_eq!(network.new_status, "red");
    assert!(network.message.contains("eth0"), "{}", network.message);
}

#[test]
fn given_a_cpu_reading_when_the_transition_is_recorded_then_the_message_has_the_documented_format() {
    // GIVEN an approved agent with a green CPU
    let mut h = Harness::new("agent-message");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN the CPU goes to 91.5 percent
    h.record(&metrics_with_cpu(91.5), 2000);

    // THEN the message names the indicator, both states and the value with six decimals
    let row = h
        .store
        .latest_status_for_indicator("agent-message", "cpu")
        .expect("status")
        .expect("row");
    assert_eq!(row.message, "cpu changed from green to amber value=91.500000%");
    assert_eq!(
        h.unacknowledged()[0].message,
        "cpu changed from green to amber value=91.500000%"
    );
}

#[test]
fn given_a_watched_process_when_it_is_missing_three_times_then_the_status_reaches_red_and_the_alert_names_the_process()
{
    // GIVEN an approved agent watching an exact process name
    let mut h = Harness::new("agent-process");
    h.configure(|config| config.processes.push(watch("TheWatcherAgent.exe", 1)));

    // WHEN the watched process is missing three times
    for i in 1..=3 {
        h.record(&metrics_with_processes(&["other.exe"]), i * 1000);
    }

    // THEN the process status reaches red and the alert message names the missing process
    assert_eq!(h.status("process:TheWatcherAgent.exe").as_deref(), Some("red"));
    let alerts = h.unacknowledged();
    let last = alerts.last().expect("an alert");
    assert!(last.message.contains("TheWatcherAgent.exe"), "{}", last.message);
    assert!(last.message.contains("expected=1 found=0"), "{}", last.message);
}

#[test]
fn given_a_missing_watched_process_when_it_recovers_then_the_status_returns_to_green_and_the_pending_count_is_cleared()
{
    // GIVEN an approved agent watching an exact process name that is missing
    let mut h = Harness::new("agent-process");
    h.configure(|config| config.processes.push(watch("TheWatcherAgent.exe", 1)));
    h.record(&metrics_with_processes(&["other.exe"]), 1000);

    // WHEN the watched process recovers
    h.record(&metrics_with_processes(&["TheWatcherAgent.exe"]), 2000);

    // THEN the status returns to green and pending count is cleared
    assert_eq!(h.status("process:TheWatcherAgent.exe").as_deref(), Some("green"));
    assert!(
        h.store
            .get_pending_status("agent-process", "process:TheWatcherAgent.exe")
            .expect("pending")
            .is_none()
    );
}

// -- Status helpers --------------------------------------------------------------

#[test]
fn given_each_indicator_status_when_converted_to_a_string_and_back_then_the_roundtrip_produces_the_original() {
    // GIVEN each IndicatorStatus value
    let cases = [
        (IndicatorStatus::Green, "green"),
        (IndicatorStatus::Grey, "grey"),
        (IndicatorStatus::Yellow, "yellow"),
        (IndicatorStatus::Amber, "amber"),
        (IndicatorStatus::Red, "red"),
        (IndicatorStatus::Blue, "blue"),
    ];

    // WHEN each status is converted to string and back
    // THEN the roundtrip produces the original status
    for (status, name) in cases {
        assert_eq!(status_to_string(status), name);
        assert_eq!(status_from_string(name), status);
    }
}

#[test]
fn given_an_unknown_string_when_converted_to_a_status_then_it_maps_to_grey() {
    // GIVEN an unknown string and an empty one
    // WHEN converted
    // THEN they map to Grey
    assert_eq!(status_from_string("unknown"), IndicatorStatus::Grey);
    assert_eq!(status_from_string(""), IndicatorStatus::Grey);
}

#[test]
fn given_the_legacy_alias_orange_when_converted_to_a_status_then_it_maps_to_amber() {
    // GIVEN the legacy alias 'orange'
    // WHEN converted
    // THEN it maps to Amber
    assert_eq!(status_from_string("orange"), IndicatorStatus::Amber);
}

#[test]
fn given_a_transition_to_something_more_severe_when_checked_then_is_worse_status_is_true() {
    use IndicatorStatus::{Amber, Green, Grey, Red, Yellow};

    // GIVEN the full severity ordering: Green < Grey < Yellow < Amber < Red
    // WHEN a status transitions to something more severe
    // THEN is_worse_status returns true
    assert!(is_worse_status(Green, Yellow));
    assert!(is_worse_status(Green, Amber));
    assert!(is_worse_status(Green, Red));
    assert!(is_worse_status(Yellow, Amber));
    assert!(is_worse_status(Yellow, Red));
    assert!(is_worse_status(Amber, Red));
    assert!(is_worse_status(Grey, Yellow));
}

#[test]
fn given_a_status_that_stays_or_improves_when_checked_then_is_worse_status_is_false() {
    use IndicatorStatus::{Amber, Green, Red, Yellow};

    // GIVEN the full severity ordering
    // WHEN a status stays the same or improves
    // THEN is_worse_status returns false
    assert!(!is_worse_status(Red, Red));
    assert!(!is_worse_status(Red, Amber));
    assert!(!is_worse_status(Red, Green));
    assert!(!is_worse_status(Amber, Green));
    assert!(!is_worse_status(Yellow, Green));
    assert!(!is_worse_status(Green, Green));
}

#[test]
fn given_a_previous_status_of_blue_or_grey_when_checked_then_any_real_problem_is_a_worsening() {
    use IndicatorStatus::{Blue, Green, Grey, Red, Yellow};

    // GIVEN the previous status is Blue (maintenance) or Grey (no data)
    // WHEN checked
    // THEN it carries no severity, so any real problem is a worsening (#44, #55)
    assert!(is_worse_status(Blue, Red));
    assert!(is_worse_status(Blue, Yellow));
    assert!(is_worse_status(Grey, Red));
    assert!(!is_worse_status(Blue, Green));
    assert!(!is_worse_status(Grey, Green));
}

#[test]
fn given_a_new_status_of_blue_or_grey_when_checked_then_it_is_never_a_worsening() {
    use IndicatorStatus::{Blue, Green, Grey, Red, Yellow};

    // GIVEN the new status is Blue or Grey
    // WHEN checked
    // THEN it is never a worsening, so it never raises an alert (#55)
    assert!(!is_worse_status(Green, Grey));
    assert!(!is_worse_status(Yellow, Grey));
    assert!(!is_worse_status(Red, Grey));
    assert!(!is_worse_status(Green, Blue));
    assert!(!is_worse_status(Blue, Blue));
}

// -- Silences ------------------------------------------------------------------------

#[test]
fn given_an_active_global_silence_when_a_cpu_alert_would_fire_then_no_alert_is_generated_but_the_transition_is_recorded()
 {
    // GIVEN an approved agent and an active global silence rule
    let mut h = Harness::new("agent-silenced");
    let now = 10_000;
    h.store
        .create_silence(&SilenceRecord {
            agent_id: "*".to_string(),
            indicator: "*".to_string(),
            reason: "maintenance window".to_string(),
            until_ms: now + 3_600_000,
            created_by: "admin".to_string(),
            created_at: now,
            tenant_id: GLOBAL_TENANT_ID,
            ..SilenceRecord::default()
        })
        .expect("silence");

    // WHEN metrics that would normally trigger a CPU alert are evaluated (above the default critical threshold)
    h.evaluate(&metrics_with_cpu(95.0), now);

    // THEN no alert is generated
    assert!(h.unacknowledged().is_empty());
    // AND the status transition is still recorded in history
    assert!(
        !h.store
            .list_status_history("agent-silenced", 10)
            .expect("history")
            .is_empty()
    );
}

// -- Thresholds ----------------------------------------------------------------------

#[test]
fn given_default_thresholds_when_cpu_rises_to_85_percent_then_the_alert_shows_a_green_to_yellow_transition() {
    // GIVEN an approved agent with default CPU thresholds (warning=80, degraded=90, critical=95)
    let mut h = Harness::new("agent-yellow");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN CPU rises to 85 percent (above warning but below degraded)
    h.record(&metrics_with_cpu(85.0), 2000);

    // THEN the alert shows a green-to-yellow transition
    let alerts = h.unacknowledged();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].indicator, "cpu");
    assert_eq!(alerts[0].old_status, "green");
    assert_eq!(alerts[0].new_status, "yellow");
}

#[test]
fn given_a_yellow_cpu_when_it_drops_below_warning_then_a_green_recovery_is_recorded_in_history() {
    // GIVEN a yellow CPU alert
    let mut h = Harness::new("agent-yellow");
    h.record(&metrics_with_cpu(10.0), 1000);
    h.record(&metrics_with_cpu(85.0), 2000);

    // WHEN CPU then drops back below the warning threshold
    h.record(&metrics_with_cpu(10.0), 3000);

    // THEN the yellow alert is resolved and a green recovery is recorded in history
    assert_eq!(h.active().len(), 1);
    assert!(h.saw_transition("cpu", "yellow", "green"));
}

#[test]
fn given_steady_green_cpu_when_it_crosses_warning_then_degraded_then_history_records_yellow_then_amber() {
    // GIVEN an approved agent at steady green CPU
    let mut h = Harness::new("agent-step");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN CPU first crosses warning (85%) then degraded (92%)
    h.record(&metrics_with_cpu(85.0), 2000);
    h.record(&metrics_with_cpu(92.0), 3000);

    // THEN history records green->yellow then yellow->amber transitions
    assert!(h.saw_transition("cpu", "green", "yellow"));
    assert!(h.saw_transition("cpu", "yellow", "amber"));
}

fn boundary_status(cpu: f64) -> String {
    // GIVEN an approved agent with default CPU thresholds and an established green state
    let mut h = Harness::new("agent-boundary");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN CPU is exactly at (or just below) a threshold
    h.record(&metrics_with_cpu(cpu), 2000);
    h.status("cpu").expect("a cpu status")
}

#[test]
fn given_cpu_exactly_at_the_warning_threshold_when_evaluated_then_the_indicator_is_yellow() {
    assert_eq!(boundary_status(80.0), "yellow");
}

#[test]
fn given_cpu_just_below_the_warning_threshold_when_evaluated_then_the_indicator_stays_green() {
    assert_eq!(boundary_status(79.9), "green");
}

#[test]
fn given_cpu_exactly_at_the_degraded_threshold_when_evaluated_then_the_indicator_is_amber() {
    assert_eq!(boundary_status(90.0), "amber");
}

#[test]
fn given_cpu_exactly_at_the_critical_threshold_when_evaluated_then_the_indicator_is_red() {
    assert_eq!(boundary_status(95.0), "red");
}

#[test]
fn given_a_custom_cpu_warning_threshold_of_50_when_cpu_is_55_then_cpu_is_yellow() {
    // GIVEN an approved agent with a custom CPU warning threshold of 50 percent
    let mut h = Harness::new("agent-thresholds");
    h.configure(|config| config.cpu.warning_percent = 50.0);
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN CPU is 55 percent, below the default warning but above the custom one
    h.record(&metrics_with_cpu(55.0), 2000);

    // THEN cpu is yellow
    assert_eq!(h.status("cpu").as_deref(), Some("yellow"));
}

#[test]
fn given_an_interface_carrying_100_200_and_300_mbps_in_turn_when_evaluated_then_the_status_steps_up_at_each_threshold()
{
    // GIVEN an approved agent
    let mut h = Harness::new("agent-thresholds");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN an interface carries exactly 100, 200 and 300 Mbps in turn
    let mut network_status = |at: i64, bytes_per_sec: u64| {
        let mut sample = metrics_with_cpu(10.0);
        sample.networks[0].interface_name = "eth0".to_string();
        sample.networks[0].bytes_recv_per_sec = bytes_per_sec;
        sample.networks[0].bytes_sent_per_sec = 0;
        h.record(&sample, at);
        h.status("network:eth0").expect("a network status")
    };

    // THEN the status is green below 100, yellow at 100, amber at 200 and red at 300
    assert_eq!(network_status(2000, 12_000_000), "green");
    assert_eq!(network_status(3000, 12_500_000), "yellow");
    assert_eq!(network_status(4000, 25_000_000), "amber");
    assert_eq!(network_status(5000, 37_500_000), "red");
}

#[test]
fn given_steady_green_cpu_when_it_spikes_to_96_percent_then_one_green_to_red_alert_is_raised() {
    // GIVEN an approved agent at steady green CPU with cpu_readings=1 (default)
    let mut h = Harness::new("agent-direct-red");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN CPU spikes immediately to 96% (above critical=95)
    h.record(&metrics_with_cpu(96.0), 2000);

    // THEN only one alert is raised and it is green-to-red
    let alerts = h.unacknowledged();
    let cpu = alerts
        .iter()
        .find(|alert| alert.indicator == "cpu")
        .expect("a cpu alert");
    assert_eq!(cpu.old_status, "green");
    assert_eq!(cpu.new_status, "red");
}

#[test]
fn given_steady_green_cpu_when_it_spikes_to_96_percent_then_no_yellow_or_amber_history_entries_exist() {
    // GIVEN an approved agent at steady green CPU with cpu_readings=1 (default)
    let mut h = Harness::new("agent-direct-red");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN CPU spikes immediately to 96%
    h.record(&metrics_with_cpu(96.0), 2000);

    // THEN no yellow or amber history entries exist for cpu
    for row in h.store.list_status_history("agent-direct-red", 20).expect("history") {
        if row.indicator == "cpu" {
            assert_ne!(row.new_status, "yellow");
            assert_ne!(row.new_status, "amber");
        }
    }
}

// -- Anomaly detection ------------------------------------------------------------------

fn anomaly_fixture(agent: &'static str, seeded_rows: i64) -> Harness {
    // GIVEN an approved agent with CPU anomaly detection enabled (multiplier=2.0, window=1h)
    let h = Harness::new(agent);
    h.configure(|config| {
        config.cpu_anomaly.multiplier = 2.0;
        config.cpu_anomaly.baseline_window_hours = 1;
    });

    // Seed baseline metrics at 10% CPU (mean = 10.0).
    let baseline = metrics_with_cpu(10.0);
    for i in 1..=seeded_rows {
        insert_metrics(h.store.as_ref(), agent, i * 1000, &baseline);
    }
    h
}

#[test]
fn given_anomaly_detection_and_an_established_green_state_when_cpu_is_25_percent_then_a_yellow_anomaly_alert_fires() {
    let mut h = anomaly_fixture("agent-anomaly", 10);
    // First evaluation at t=300,000 establishes the Green prior state and fills
    // the anomaly cache (cache TTL = 5 min; 300,000 ms >= 300,000 -> cold start).
    // 10.0% < 2x mean=10.0 so no anomaly fires here.
    h.record(&metrics_with_cpu(10.0), 300_000);

    // WHEN a reading of 25% CPU is evaluated at t=700,000 (above 2x mean=10, below warning=80)
    // (cache age = 700,000 - 300,000 = 400,000 >= 300,000 -> recomputes mean)
    h.evaluate(&metrics_with_cpu(25.0), 700_000);

    // THEN an anomaly alert fires with yellow status even though 25% is below the warning threshold
    let alerts = h.unacknowledged();
    let cpu = alerts
        .iter()
        .find(|alert| alert.indicator == "cpu")
        .expect("a cpu alert");
    assert_eq!(cpu.old_status, "green");
    assert_eq!(cpu.new_status, "yellow");
}

#[test]
fn given_anomaly_detection_and_an_established_green_state_when_cpu_is_15_percent_then_no_anomaly_alert_is_raised() {
    let mut h = anomaly_fixture("agent-anomaly", 10);
    h.record(&metrics_with_cpu(10.0), 300_000);

    // WHEN a reading of 15% CPU is evaluated at t=700,000 (below 2x mean=10)
    h.evaluate(&metrics_with_cpu(15.0), 700_000);

    // THEN no anomaly alert is raised
    assert!(
        !h.unacknowledged()
            .iter()
            .any(|alert| alert.indicator == "cpu" && alert.new_status == "yellow")
    );
}

#[test]
fn given_only_nine_baseline_samples_when_cpu_is_well_above_the_multiplier_then_no_anomaly_alert_is_raised() {
    // GIVEN an approved agent with CPU anomaly enabled but only 9 baseline samples
    let mut h = anomaly_fixture("agent-few-samples", 9);
    // Establish Green prior state without seeding an extra row (sparse baseline -> mean=-1 -> no anomaly).
    h.evaluate(&metrics_with_cpu(10.0), 300_000);

    // WHEN a reading well above the expected anomaly multiplier is evaluated
    h.evaluate(&metrics_with_cpu(40.0), 700_000);

    // THEN no anomaly alert is raised because the baseline is too sparse
    assert!(
        !h.unacknowledged()
            .iter()
            .any(|alert| alert.indicator == "cpu" && alert.new_status == "yellow")
    );
}

// -- Stale metric detection ---------------------------------------------------------------

fn stale_fixture() -> Harness {
    // GIVEN an approved agent with stale detection configured (stale_after_seconds=10)
    let mut h = Harness::new("agent-stale");
    h.configure(|config| config.stale_after_seconds = 10);
    // First evaluation: establishes Green state and seeds the staleness clock.
    h.record(&metrics_with_cpu(50.0), 1000);
    h
}

#[test]
fn given_stale_detection_when_the_same_cpu_value_is_reported_after_11_seconds_then_the_indicator_is_yellow() {
    let mut h = stale_fixture();

    // WHEN the same CPU value is reported again after 11 seconds
    h.evaluate(&metrics_with_cpu(50.0), 12_000);

    // THEN the CPU indicator is promoted to yellow by the stale detection
    assert_eq!(h.status("cpu").as_deref(), Some("yellow"));
}

#[test]
fn given_stale_detection_when_a_different_cpu_value_is_reported_after_11_seconds_then_the_indicator_remains_green() {
    let mut h = stale_fixture();

    // WHEN a different CPU value is reported after 11 seconds (changed by more than epsilon)
    h.evaluate(&metrics_with_cpu(51.0), 12_000);

    // THEN the CPU indicator remains green because the value changed
    assert_eq!(h.status("cpu").as_deref(), Some("green"));
}

#[test]
fn given_two_agents_with_stale_detection_and_one_engine_when_one_repeats_its_value_then_only_that_agent_is_stale() {
    // GIVEN two agents with stale detection at 10 seconds and one engine
    let store = memory_store();
    for id in ["agent-s1", "agent-s2"] {
        insert_approved_agent(store.as_ref(), id);
        configure_agent(store.as_ref(), id, |config| config.stale_after_seconds = 10);
    }
    let mut engine = StatusEngine::new(Arc::clone(&store));

    // WHEN agent 1 repeats its value for 11 s while agent 2 changes its value
    engine
        .evaluate_metrics("agent-s1", &metrics_with_cpu(50.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-s2", &metrics_with_cpu(50.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-s1", &metrics_with_cpu(50.0), 12_000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-s2", &metrics_with_cpu(60.0), 12_000)
        .expect("evaluate");

    // THEN only agent 1 is stale
    let cpu = |id: &str| {
        store
            .latest_status_for_indicator(id, "cpu")
            .expect("status")
            .expect("a cpu status")
            .new_status
    };
    assert_eq!(cpu("agent-s1"), "yellow");
    assert_eq!(cpu("agent-s2"), "green");
}

// -- Watched processes -----------------------------------------------------------------------

fn process_scope_fixture() -> Harness {
    // GIVEN an approved agent watching exactly one process name
    let mut h = Harness::new("agent-proc-scope");
    h.configure(|config| config.processes.push(watch("monitored.exe", 1)));
    // Establish green baseline: process is present.
    h.record(&metrics_with_processes(&["monitored.exe"]), 1);
    h
}

#[test]
fn given_a_watched_process_when_a_snapshot_has_no_running_processes_then_an_alert_fires_only_for_the_watched_process() {
    let mut h = process_scope_fixture();

    // WHEN a metrics snapshot has no running processes at all
    for i in 1..=3 {
        h.record(&metrics_with_processes(&[]), i * 1000);
    }

    // THEN an alert fires only for the watched process indicator
    let alerts = h.unacknowledged();
    assert!(!alerts.is_empty());
    assert!(alerts.iter().all(|alert| alert.indicator == "process:monitored.exe"));
}

#[test]
fn given_a_watched_process_when_it_is_present_but_other_processes_are_absent_then_no_alerts_fire() {
    let mut h = process_scope_fixture();

    // WHEN the watched process is present but other processes are absent
    for i in 1..=3 {
        h.record(&metrics_with_processes(&["monitored.exe", "other.exe"]), i * 1000);
    }

    // THEN no alerts fire because the watched process is present
    assert!(
        !h.unacknowledged()
            .iter()
            .any(|alert| alert.indicator == "process:monitored.exe")
    );
}

#[test]
fn given_process_readings_of_one_when_the_watched_process_disappears_then_a_red_alert_fires_at_once() {
    // GIVEN an approved agent with a watched process and process_readings=1
    let mut h = Harness::new("agent-proc-fast");
    h.configure(|config| {
        config.processes.push(watch("critical.exe", 1));
        config.process_readings = 1; // first miss -> immediate red
    });
    // Establish Green state by first evaluating with the process present.
    h.record(&metrics_with_processes(&["critical.exe"]), 1000);

    // WHEN the watched process disappears in the very next snapshot
    h.record(&metrics_with_processes(&["something-else.exe"]), 2000);

    // THEN a red alert fires immediately without waiting for multiple readings
    let alerts = h.unacknowledged();
    let alert = alerts
        .iter()
        .find(|alert| alert.indicator == "process:critical.exe")
        .expect("a process alert");
    assert_eq!(alert.new_status, "red");
}

#[test]
fn given_three_process_readings_when_the_process_stays_missing_then_it_steps_yellow_amber_red() {
    // GIVEN a watched process and the default process_readings=3
    let mut h = Harness::new("agent-proc-steps");
    h.configure(|config| config.processes.push(watch("svc", 1)));
    h.record(&metrics_with_processes(&["svc"]), 1000);

    // WHEN it stays missing over three readings
    let mut seen = Vec::new();
    for i in 2..=4 {
        h.record(&metrics_with_processes(&[]), i * 1000);
        seen.push(h.status("process:svc").expect("a status"));
    }

    // THEN the status escalates yellow, amber, red
    assert_eq!(seen, ["yellow", "amber", "red"]);
}

// -- Non-finite readings, runbooks, default interfaces -------------------------------------------

#[test]
fn given_an_established_green_cpu_when_a_nan_cpu_value_is_evaluated_then_the_indicator_is_grey() {
    // GIVEN an approved agent with an established green CPU state
    let mut h = Harness::new("agent-nan");
    h.record(&metrics_with_cpu(10.0), 1000);

    // WHEN a metrics snapshot with NaN CPU is evaluated
    h.record(&metrics_with_cpu(f64::NAN), 2000);

    // THEN the cpu indicator transitions to grey (non-finite -> grey classification)
    assert_eq!(h.status("cpu").as_deref(), Some("grey"));
}

#[test]
fn given_a_cpu_red_runbook_when_cpu_goes_from_green_to_red_then_the_alert_carries_the_runbook_url() {
    // GIVEN a store with a cpu/red runbook and an approved agent
    let mut h = Harness::new("agent-runbook");
    add_runbook(
        h.store.as_ref(),
        "",
        "cpu",
        "red",
        "https://wiki.example.com/cpu-runbook",
    );

    // WHEN cpu transitions from green to red
    h.evaluate(&metrics_with_cpu(10.0), 1000);
    h.evaluate(&metrics_with_cpu(99.0), 2000);

    // THEN an alert is generated with the runbook URL set
    let alerts = h.active();
    let alert = alerts
        .iter()
        .find(|alert| alert.indicator == "cpu" && alert.new_status == "red")
        .expect("a red cpu alert");
    assert_eq!(alert.runbook_url, "https://wiki.example.com/cpu-runbook");
}

#[test]
fn given_no_runbooks_when_cpu_goes_from_green_to_red_then_the_alert_has_an_empty_runbook_url() {
    // GIVEN a store with no runbooks and an approved agent
    let mut h = Harness::new("agent-no-runbook");

    // WHEN cpu transitions from green to red
    h.evaluate(&metrics_with_cpu(10.0), 1000);
    h.evaluate(&metrics_with_cpu(99.0), 2000);

    // THEN the generated alert has an empty runbook_url
    let alerts = h.active();
    let alert = alerts
        .iter()
        .find(|alert| alert.indicator == "cpu" && alert.new_status == "red")
        .expect("a red cpu alert");
    assert!(alert.runbook_url.is_empty());
}

fn interface(name: &str, is_up: bool, is_loopback: bool) -> NetworkMetrics {
    NetworkMetrics {
        interface_name: name.to_string(),
        is_up,
        is_loopback,
        ..NetworkMetrics::default()
    }
}

#[test]
fn given_no_network_configuration_when_evaluated_then_loopback_pseudo_and_down_interfaces_are_skipped() {
    // GIVEN an approved agent with no explicit network configuration
    let mut h = Harness::new("agent-default-net");
    let mut metrics = metrics_with_cpu(10.0);
    metrics.networks = vec![
        interface("eth0", true, false),
        interface("lo", true, true),
        interface("lo0", true, false),      // BSD loopback, name only
        interface("weirdloop", true, true), // loopback by flag only
        interface("pflog0", false, false),  // BSD pseudo, down
        interface("enc0", true, false),     // BSD pseudo
        interface("Loopback Pseudo-Interface 1", true, false),
        interface("Wi-Fi", false, false), // disconnected adapter
    ];

    // WHEN metrics are evaluated
    h.record(&metrics, 1000);

    // THEN only the real, up interface gets a status
    assert!(h.status("network:eth0").is_some());
    for name in [
        "lo",
        "lo0",
        "weirdloop",
        "pflog0",
        "enc0",
        "Loopback Pseudo-Interface 1",
        "Wi-Fi",
    ] {
        assert!(h.status(&format!("network:{name}")).is_none(), "{name}");
    }
}

#[test]
fn given_a_configuration_naming_a_down_interface_when_evaluated_then_it_is_still_reported_red() {
    // GIVEN an agent whose configuration explicitly names a down interface
    let mut h = Harness::new("agent-explicit-net");
    h.configure(|config| {
        config.networks.push(NetworkInterfaceConfig {
            interface_name: "eth1".to_string(),
            ..NetworkInterfaceConfig::default()
        });
    });
    let mut metrics = metrics_with_cpu(10.0);
    metrics.networks = vec![interface("eth1", false, false)];

    // WHEN metrics are evaluated
    h.record(&metrics, 1000);

    // THEN the down interface is still reported red
    assert_eq!(h.status("network:eth1").as_deref(), Some("red"));
}

#[test]
fn given_an_old_metrics_row_when_a_frame_is_evaluated_long_afterwards_then_evaluation_does_not_prune_it() {
    // GIVEN an agent with a metrics row far older than the retention period
    let mut h = Harness::new("agent-no-prune");
    h.store
        .insert_metrics(&thewatcher_server::store::MetricsRow {
            agent_id: "agent-no-prune".to_string(),
            timestamp_ms: 1000,
            metrics_cbor: vec![0x01],
        })
        .expect("insert metrics");

    // WHEN a frame is evaluated long after the old row
    h.evaluate(&metrics_with_cpu(10.0), 5_000_000_000);

    // THEN the old row is still there (retention is a separate periodic task)
    assert_eq!(h.store.get_metrics("agent-no-prune", 10).expect("metrics").len(), 1);
}

// -- Out-of-range values and storage failures (PR #203 review) ------------------

#[test]
fn given_interface_rates_whose_sum_exceeds_u64_when_evaluated_then_the_interface_is_red() {
    // GIVEN an approved agent watching eth0
    let mut h = Harness::new("agent-huge-rate");
    h.configure(|config| {
        config.networks.push(NetworkInterfaceConfig {
            interface_name: "eth0".to_string(),
            ..NetworkInterfaceConfig::default()
        });
    });

    // WHEN the received and sent rates add up to more than u64::MAX bytes per second
    let mut metrics = metrics_with_cpu(10.0);
    metrics.networks[0].bytes_recv_per_sec = u64::MAX;
    metrics.networks[0].bytes_sent_per_sec = 1;
    h.record(&metrics, 1000);

    // THEN the rate is classified as the enormous value it is, not wrapped to zero
    assert_eq!(h.status("network:eth0").as_deref(), Some("red"));
}

#[test]
fn given_a_stored_missing_count_at_the_maximum_when_the_process_is_missing_again_then_it_is_red_without_overflow() {
    // GIVEN a watched process whose stored missing count is already i32::MAX
    let mut h = Harness::new("agent-max-missing");
    h.configure(|config| config.processes.push(watch("TheWatcherAgent.exe", 1)));
    h.store
        .set_pending_status("agent-max-missing", "process:TheWatcherAgent.exe", "missing", i32::MAX)
        .expect("store the pending count");

    // WHEN the process is missing once more
    h.record(&metrics_with_processes(&["other.exe"]), 1000);

    // THEN the count stays at its maximum and the process is red
    assert_eq!(h.status("process:TheWatcherAgent.exe").as_deref(), Some("red"));
}

#[test]
fn given_process_readings_at_the_maximum_when_the_process_goes_missing_then_it_is_yellow_without_overflow() {
    // GIVEN a watched process that needs i32::MAX missing readings to turn red
    let mut h = Harness::new("agent-max-readings");
    h.configure(|config| {
        config.processes.push(watch("TheWatcherAgent.exe", 1));
        config.process_readings = i32::MAX;
    });

    // WHEN the process is missing once
    h.record(&metrics_with_processes(&["other.exe"]), 1000);

    // THEN the amber threshold is worked out without overflowing: still yellow
    assert_eq!(h.status("process:TheWatcherAgent.exe").as_deref(), Some("yellow"));
}

#[test]
fn given_a_stored_confirmation_count_at_the_maximum_when_another_high_reading_arrives_then_red_is_committed() {
    // GIVEN a green CPU whose stored count of red readings is already i32::MAX
    let mut h = Harness::new("agent-max-pending");
    h.record(&metrics_with_cpu(10.0), 1000);
    h.store
        .set_pending_status("agent-max-pending", "cpu", "red", i32::MAX)
        .expect("store the pending count");

    // WHEN another high reading arrives
    h.record(&metrics_with_cpu(96.0), 2000);

    // THEN the reading is confirmed without overflowing the count
    assert_eq!(h.status("cpu").as_deref(), Some("red"));
}

#[test]
fn given_alert_storage_failing_when_a_status_worsens_then_a_later_reading_still_raises_the_alert() {
    // GIVEN an approved agent with a green CPU, on a database that refuses new alerts
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "agent-retry");
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    engine
        .evaluate_metrics("agent-retry", &metrics_with_cpu(10.0), 1000)
        .expect("evaluate");
    faulty.fail("INSERT", "alerts");

    // WHEN the CPU goes red while its alert cannot be stored, and the same
    // reading arrives again once the database has recovered
    let failed = engine.evaluate_metrics("agent-retry", &metrics_with_cpu(96.0), 2000);
    faulty.repair();
    engine
        .evaluate_metrics("agent-retry", &metrics_with_cpu(96.0), 3000)
        .expect("evaluate");

    // THEN the first attempt failed without recording the transition, and the
    // retry recorded it once and raised its alert
    assert!(failed.is_err());
    let history = faulty.store.list_status_history("agent-retry", 100).expect("history");
    let red_transitions = history
        .iter()
        .filter(|row| row.indicator == "cpu" && row.new_status == "red")
        .count();
    assert_eq!(red_transitions, 1);
    let alerts = faulty.store.list_unacknowledged_alerts().expect("alerts");
    assert_eq!(alerts.iter().filter(|alert| alert.indicator == "cpu").count(), 1);
}

#[test]
fn given_two_readings_required_and_alert_storage_failing_when_red_is_confirmed_then_the_next_reading_raises_it_without_counting_again()
 {
    // GIVEN an approved agent requiring two CPU readings, with a green CPU and
    // one high reading counted, on a database that refuses new alerts
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "agent-confirmed");
    configure_agent(faulty.store.as_ref(), "agent-confirmed", |config| {
        config.cpu_readings = 2
    });
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    engine
        .evaluate_metrics("agent-confirmed", &metrics_with_cpu(10.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-confirmed", &metrics_with_cpu(96.0), 2000)
        .expect("evaluate");
    faulty.fail("INSERT", "alerts");

    // WHEN the second high reading confirms red while its alert cannot be
    // stored, and a third arrives once the database has recovered
    let failed = engine.evaluate_metrics("agent-confirmed", &metrics_with_cpu(96.0), 3000);
    faulty.repair();
    engine
        .evaluate_metrics("agent-confirmed", &metrics_with_cpu(96.0), 4000)
        .expect("evaluate");

    // THEN the confirmation survived the failure: the third reading commits
    // red and raises its alert instead of starting the count again
    assert!(failed.is_err());
    let latest = faulty
        .store
        .latest_status_for_indicator("agent-confirmed", "cpu")
        .expect("latest");
    assert_eq!(latest.map(|row| row.new_status).as_deref(), Some("red"));
    let alerts = faulty.store.list_unacknowledged_alerts().expect("alerts");
    assert_eq!(alerts.iter().filter(|alert| alert.indicator == "cpu").count(), 1);
}

#[test]
fn given_two_readings_required_and_alert_storage_failing_when_amber_is_confirmed_after_red_then_the_next_red_reading_raises_amber()
 {
    // GIVEN an approved agent requiring two CPU readings, with a green CPU and
    // one red reading counted, on a database that refuses new alerts
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "agent-least");
    configure_agent(faulty.store.as_ref(), "agent-least", |config| config.cpu_readings = 2);
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    engine
        .evaluate_metrics("agent-least", &metrics_with_cpu(10.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-least", &metrics_with_cpu(96.0), 2000)
        .expect("evaluate");
    faulty.fail("INSERT", "alerts");

    // WHEN an amber reading confirms amber while its alert cannot be stored,
    // and a red reading arrives once the database has recovered
    let failed = engine.evaluate_metrics("agent-least", &metrics_with_cpu(91.0), 3000);
    faulty.repair();
    engine
        .evaluate_metrics("agent-least", &metrics_with_cpu(96.0), 4000)
        .expect("evaluate");

    // THEN the run red, amber, red confirms amber, the level every reading reached
    assert!(failed.is_err());
    let latest = faulty
        .store
        .latest_status_for_indicator("agent-least", "cpu")
        .expect("latest");
    assert_eq!(latest.map(|row| row.new_status).as_deref(), Some("amber"));
}
