//! StatusEngine maintenance: the one state machine for manual and scheduled
//! maintenance (#44, #45), grey meaning no data (#55) and the engine's
//! per-agent state (#43). Port of the maintenance scenarios of
//! `server_tests/status_engine_test.cpp`.

mod support;

use std::sync::Arc;

use support::engine::{configure_agent, insert_approved_agent, memory_store, metrics_with_cpu};
use support::faulty_sqlite::FaultySqlite;
use thewatcher::collector_config::ProcessWatchConfig;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::status_engine::StatusEngine;
use thewatcher_server::store::{AlertRecord, MaintenanceWindowRecord, Store};

struct Harness {
    store: Arc<dyn Store>,
    engine: StatusEngine,
}

impl Harness {
    fn new(agent: &str) -> Self {
        let store = memory_store();
        insert_approved_agent(store.as_ref(), agent);
        let engine = StatusEngine::new(Arc::clone(&store));
        Self { store, engine }
    }

    fn evaluate(&mut self, agent: &str, cpu: f64, at: i64) {
        self.engine
            .evaluate_metrics(agent, &metrics_with_cpu(cpu), at)
            .expect("evaluate");
    }

    fn enter(&mut self, agent: &str, reason: &str, until_ms: i64, now_ms: i64) {
        self.engine
            .enter_maintenance(agent, reason, until_ms, now_ms)
            .expect("enter");
    }

    fn exit(&mut self, agent: &str) {
        self.engine.exit_maintenance(agent).expect("exit");
    }

    /// Runs the maintenance pass and returns the agents it took out of maintenance.
    fn reconcile(&mut self, now_ms: i64) -> Vec<String> {
        let pass = self.engine.reconcile_maintenance(now_ms).expect("reconcile");
        assert!(pass.failed.is_empty(), "{:?}", pass.failed);
        pass.ended
    }

    fn status(&self, agent: &str, indicator: &str) -> Option<String> {
        self.store
            .latest_status_for_indicator(agent, indicator)
            .expect("status")
            .map(|row| row.new_status)
    }

    fn agent(&self, agent: &str) -> thewatcher_server::store::AgentRecord {
        self.store.get_agent(agent).expect("agent").expect("the agent exists")
    }

    fn has_alert(&self, indicator: &str, new_status: &str) -> bool {
        self.store
            .list_alerts(false)
            .expect("alerts")
            .iter()
            .any(|alert| alert.indicator == indicator && alert.new_status == new_status)
    }

    fn add_window(&self, agent_id: &str, start_ms: i64, end_ms: i64, reason: &str) {
        self.store
            .create_maintenance_window(&MaintenanceWindowRecord {
                agent_id: agent_id.to_string(),
                start_ms,
                end_ms,
                reason: reason.to_string(),
                tenant_id: GLOBAL_TENANT_ID,
                ..MaintenanceWindowRecord::default()
            })
            .expect("create a window");
    }
}

// -- Entering and leaving maintenance ------------------------------------------------

fn agent_with_active_alert() -> Harness {
    // GIVEN an approved agent with an active alert
    let h = Harness::new("agent-maint");
    h.store
        .insert_alert(&AlertRecord {
            agent_id: "agent-maint".to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: "red".to_string(),
            message: "cpu changed from green to red".to_string(),
            created_at: 1000,
            ..AlertRecord::default()
        })
        .expect("insert an alert");
    h
}

#[test]
fn given_an_active_alert_when_the_engine_enters_maintenance_then_active_alerts_are_cleared() {
    let mut h = agent_with_active_alert();

    // WHEN the status engine enters maintenance
    h.enter("agent-maint", "patch window", 5000, 2000);

    // THEN active alerts are cleared
    assert!(h.store.list_unacknowledged_alerts().expect("alerts").is_empty());
}

#[test]
fn given_an_active_alert_when_the_engine_enters_maintenance_then_the_agent_and_indicators_are_in_maintenance_state() {
    let mut h = agent_with_active_alert();

    // WHEN the status engine enters maintenance
    h.enter("agent-maint", "patch window", 5000, 2000);

    // THEN the agent and indicators are put into maintenance state
    let agent = h.agent("agent-maint");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "patch window");
    assert_eq!(agent.maintenance_until, 5000);
    assert_eq!(h.status("agent-maint", "cpu").as_deref(), Some("blue"));
}

#[test]
fn given_an_agent_in_maintenance_when_exit_maintenance_is_called_then_the_agent_is_no_longer_in_maintenance() {
    // GIVEN an approved agent in maintenance mode
    let mut h = Harness::new("agent-exit-maint");
    h.enter("agent-exit-maint", "planned downtime", 99_999, 1000);
    assert!(h.agent("agent-exit-maint").maintenance);

    // WHEN exit_maintenance is called
    h.exit("agent-exit-maint");

    // THEN the agent is no longer in maintenance mode
    let after = h.agent("agent-exit-maint");
    assert!(!after.maintenance);
    assert!(after.maintenance_reason.is_empty());
    assert_eq!(after.maintenance_until, 0);
}

fn exited_maintenance() -> Harness {
    // GIVEN an approved agent in maintenance mode (indicators are blue)
    let mut h = Harness::new("agent-exit-maint2");
    h.enter("agent-exit-maint2", "patching", 99_999, 1000);
    assert_eq!(h.status("agent-exit-maint2", "cpu").as_deref(), Some("blue"));

    // WHEN exit_maintenance is called
    h.exit("agent-exit-maint2");
    h
}

#[test]
fn given_an_agent_in_maintenance_when_exit_maintenance_is_called_then_the_flag_is_cleared() {
    let h = exited_maintenance();

    // THEN the agent maintenance flag is cleared
    assert!(!h.agent("agent-exit-maint2").maintenance);
}

#[test]
fn given_an_agent_in_maintenance_when_exit_maintenance_is_called_then_the_cpu_indicator_is_still_blue() {
    let h = exited_maintenance();

    // THEN the cpu indicator status is still blue (no re-evaluation has occurred)
    assert_eq!(h.status("agent-exit-maint2", "cpu").as_deref(), Some("blue"));
}

#[test]
fn given_an_exited_maintenance_when_a_normal_snapshot_is_evaluated_then_the_cpu_indicator_returns_to_green() {
    let mut h = exited_maintenance();

    // WHEN a new normal metrics snapshot is evaluated after exiting maintenance
    h.evaluate("agent-exit-maint2", 10.0, 2000);

    // THEN the cpu indicator returns to green after the first post-maintenance evaluation
    assert_eq!(h.status("agent-exit-maint2", "cpu").as_deref(), Some("green"));
}

fn green_cpu_then_maintenance() -> Harness {
    // GIVEN an agent whose CPU was green before it entered maintenance
    let mut h = Harness::new("agent-after-maint");
    h.evaluate("agent-after-maint", 10.0, 1000);
    h.enter("agent-after-maint", "patching", 0, 2000);
    h
}

#[test]
fn given_a_green_cpu_before_maintenance_when_maintenance_ends_and_cpu_is_red_then_a_red_alert_is_raised() {
    let mut h = green_cpu_then_maintenance();

    // WHEN maintenance ends and the next CPU reading is red
    h.exit("agent-after-maint");
    h.evaluate("agent-after-maint", 99.0, 3000);

    // THEN a red alert is raised for cpu
    assert!(h.has_alert("cpu", "red"));
}

#[test]
fn given_a_green_cpu_before_maintenance_when_maintenance_ends_and_cpu_is_green_then_no_alert_is_raised() {
    let mut h = green_cpu_then_maintenance();

    // WHEN maintenance ends and the next CPU reading is green
    h.exit("agent-after-maint");
    h.evaluate("agent-after-maint", 10.0, 3000);

    // THEN no alert is raised and the indicator returns to green
    assert!(h.store.list_alerts(false).expect("alerts").is_empty());
    assert_eq!(h.status("agent-after-maint", "cpu").as_deref(), Some("green"));
}

#[test]
fn given_disk_network_and_process_indicators_when_the_agent_enters_maintenance_then_every_existing_indicator_is_blue() {
    // GIVEN an agent with disk, network and process indicators on record
    let mut h = Harness::new("agent-real-ind");
    configure_agent(h.store.as_ref(), "agent-real-ind", |config| {
        config.processes.push(ProcessWatchConfig {
            name: "init".to_string(),
            expected_count: 1,
            ..ProcessWatchConfig::default()
        });
    });
    h.evaluate("agent-real-ind", 10.0, 1000);
    assert!(h.status("agent-real-ind", "disk:/").is_some());

    // WHEN the agent enters maintenance
    h.enter("agent-real-ind", "patching", 0, 2000);

    // THEN every existing indicator is blue
    for name in ["cpu", "memory", "disk:/", "network:eth0", "process:init"] {
        assert_eq!(h.status("agent-real-ind", name).as_deref(), Some("blue"), "{name}");
    }
}

#[test]
fn given_an_agent_entering_maintenance_then_no_indicator_named_after_a_whole_category_is_created() {
    // GIVEN an agent with disk, network and process indicators on record
    let mut h = Harness::new("agent-real-ind");
    configure_agent(h.store.as_ref(), "agent-real-ind", |config| {
        config.processes.push(ProcessWatchConfig {
            name: "init".to_string(),
            expected_count: 1,
            ..ProcessWatchConfig::default()
        });
    });
    h.evaluate("agent-real-ind", 10.0, 1000);
    assert!(h.status("agent-real-ind", "disk:/").is_some());

    // WHEN the agent enters maintenance
    h.enter("agent-real-ind", "patching", 0, 2000);

    // THEN no indicator named after a whole category is created
    for name in ["disk", "network", "processes"] {
        assert!(h.status("agent-real-ind", name).is_none(), "{name}");
    }
}

// -- Timed manual maintenance (#45) ---------------------------------------------------------

fn timed_maintenance() -> Harness {
    // GIVEN an agent put into maintenance until t=5000
    let mut h = Harness::new("agent-timed");
    h.enter("agent-timed", "patching", 5000, 1000);
    h
}

#[test]
fn given_timed_maintenance_when_the_tick_runs_before_the_until_time_then_the_agent_is_still_in_maintenance() {
    let mut h = timed_maintenance();

    // WHEN the maintenance tick runs before the until time
    let ended = h.reconcile(4000);

    // THEN the agent is still in maintenance and is not sent RESUME
    assert!(h.agent("agent-timed").maintenance);
    assert!(ended.is_empty());
}

#[test]
fn given_timed_maintenance_when_the_tick_runs_after_the_until_time_then_maintenance_is_cleared() {
    let mut h = timed_maintenance();

    // WHEN the maintenance tick runs after the until time
    let ended = h.reconcile(5000);

    // THEN maintenance is cleared, and the agent is named so it is sent RESUME
    let agent = h.agent("agent-timed");
    assert!(!agent.maintenance);
    assert_eq!(agent.maintenance_until, 0);
    assert_eq!(ended, vec!["agent-timed".to_string()]);
    // AND only once
    assert!(h.reconcile(6000).is_empty());
}

#[test]
fn given_expired_timed_maintenance_when_the_next_cpu_reading_is_red_then_evaluation_has_resumed_and_alerts() {
    let mut h = timed_maintenance();
    h.reconcile(5000);

    // WHEN the next CPU reading is red
    h.evaluate("agent-timed", 99.0, 6000);

    // THEN evaluation has resumed and alerts
    assert!(h.has_alert("cpu", "red"));
}

#[test]
fn given_open_ended_manual_maintenance_when_the_tick_runs_much_later_then_the_agent_stays_in_maintenance() {
    // GIVEN an agent in open-ended manual maintenance (until=0)
    let mut h = Harness::new("agent-open");
    h.enter("agent-open", "command", 0, 1000);

    // WHEN the maintenance tick runs much later
    h.reconcile(999_999_999);

    // THEN the agent stays in maintenance
    assert!(h.agent("agent-open").maintenance);
}

// -- Scheduled windows ------------------------------------------------------------------------

fn window_fixture() -> Harness {
    // GIVEN an agent with a CPU alert and a window from t=2000 to t=4000 covering all agents
    let mut h = Harness::new("agent-window");
    h.evaluate("agent-window", 10.0, 1000);
    h.evaluate("agent-window", 99.0, 1500);
    assert_eq!(h.store.list_unacknowledged_alerts().expect("alerts").len(), 1);
    h.add_window("*", 2000, 4000, "nightly");
    h
}

#[test]
fn given_a_window_when_the_tick_runs_inside_it_then_the_agent_is_in_maintenance_with_the_window_reason_and_blue_indicators()
 {
    let mut h = window_fixture();

    // WHEN the tick runs inside the window
    h.reconcile(3000);

    // THEN the agent is in maintenance with the window reason and its indicators are blue
    let agent = h.agent("agent-window");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "mw:nightly");
    assert_eq!(h.status("agent-window", "cpu").as_deref(), Some("blue"));
}

#[test]
fn given_a_window_when_the_tick_runs_inside_it_then_active_alerts_are_cleared_like_manual_maintenance() {
    let mut h = window_fixture();

    // WHEN the tick runs inside the window
    h.reconcile(3000);

    // THEN active alerts are cleared like manual maintenance
    assert!(h.store.list_unacknowledged_alerts().expect("alerts").is_empty());
}

#[test]
fn given_a_window_in_force_when_the_tick_runs_after_it_ended_then_the_agent_leaves_maintenance() {
    let mut h = window_fixture();
    h.reconcile(3000);

    // WHEN the tick runs after the window ended
    h.reconcile(4000);

    // THEN the agent leaves maintenance
    assert!(!h.agent("agent-window").maintenance);
}

#[test]
fn given_a_window_that_ended_when_a_red_reading_arrives_afterwards_then_it_alerts() {
    let mut h = window_fixture();
    h.reconcile(3000);
    h.reconcile(4000);

    // WHEN a red reading arrives afterwards
    h.evaluate("agent-window", 99.0, 5000);

    // THEN a red reading afterwards alerts
    assert!(h.has_alert("cpu", "red"));
}

#[test]
fn given_manual_maintenance_and_no_window_when_the_tick_runs_then_the_window_logic_does_not_end_it() {
    // GIVEN an agent in manual maintenance and no window
    let mut h = Harness::new("agent-manual");
    h.enter("agent-manual", "by hand", 0, 1000);

    // WHEN the tick runs
    h.reconcile(2000);

    // THEN the manual maintenance is not ended by the window logic
    assert!(h.agent("agent-manual").maintenance);
}

#[test]
fn given_a_maintenance_flag_set_by_the_api_when_the_tick_runs_then_the_cpu_indicator_is_blue() {
    // GIVEN an agent with a green CPU whose maintenance flag was set by the API
    let mut h = Harness::new("agent-api-flag");
    h.evaluate("agent-api-flag", 10.0, 1000);
    h.store
        .set_agent_maintenance("agent-api-flag", true, "from api", 0)
        .expect("maintenance");

    // WHEN the maintenance tick runs
    h.reconcile(2000);

    // THEN the CPU indicator is blue
    assert_eq!(h.status("agent-api-flag", "cpu").as_deref(), Some("blue"));
}

// -- Grey means no data (#55) -----------------------------------------------------------------------

#[test]
fn given_a_green_cpu_when_a_nan_reading_and_then_a_normal_one_arrive_then_no_alert_exists_at_all() {
    // GIVEN an agent with an established green CPU
    let mut h = Harness::new("agent-grey");
    h.evaluate("agent-grey", 10.0, 1000);

    // WHEN a NaN reading arrives and then a normal one
    h.evaluate("agent-grey", f64::NAN, 2000);
    h.evaluate("agent-grey", 10.0, 3000);

    // THEN no alert exists at all
    assert!(h.store.list_alerts(false).expect("alerts").is_empty());
}

#[test]
fn given_a_green_cpu_when_an_infinite_reading_arrives_then_the_indicator_is_grey_and_no_alert_exists() {
    // GIVEN an agent with an established green CPU
    let mut h = Harness::new("agent-grey");
    h.evaluate("agent-grey", 10.0, 1000);

    // WHEN an infinite reading arrives
    h.evaluate("agent-grey", f64::INFINITY, 2000);

    // THEN the indicator is grey and no alert exists
    assert_eq!(h.status("agent-grey", "cpu").as_deref(), Some("grey"));
    assert!(h.store.list_alerts(false).expect("alerts").is_empty());
}

// -- Review follow-ups for PR #174 ----------------------------------------------------------------------

#[test]
fn given_stale_detection_and_a_value_reported_before_maintenance_when_the_same_value_is_reported_afterwards_then_it_is_not_flagged_stale()
 {
    // GIVEN an agent with stale detection at 10 s that reported 50% before maintenance
    let mut h = Harness::new("agent-stale-maint");
    configure_agent(h.store.as_ref(), "agent-stale-maint", |config| {
        config.stale_after_seconds = 10
    });
    h.evaluate("agent-stale-maint", 50.0, 1000);

    // WHEN maintenance lasts a long time and the same value is reported afterwards
    h.enter("agent-stale-maint", "patching", 0, 2000);
    h.exit("agent-stale-maint");
    h.evaluate("agent-stale-maint", 50.0, 60_000);

    // THEN the indicator is not flagged stale
    assert_eq!(h.status("agent-stale-maint", "cpu").as_deref(), Some("green"));
}

#[test]
fn given_three_readings_required_when_three_red_readings_arrive_after_maintenance_then_the_alert_is_raised_on_the_third()
 {
    // GIVEN an agent needing 3 consecutive red CPU readings that was in maintenance
    let mut h = Harness::new("agent-confirm");
    configure_agent(h.store.as_ref(), "agent-confirm", |config| config.cpu_readings = 3);
    h.evaluate("agent-confirm", 10.0, 1000);
    h.enter("agent-confirm", "patching", 0, 2000);
    h.exit("agent-confirm");

    // WHEN three red readings arrive after maintenance
    h.evaluate("agent-confirm", 99.0, 3000);
    h.evaluate("agent-confirm", 99.0, 4000);
    let alerted_before_third = h.has_alert("cpu", "red");
    h.evaluate("agent-confirm", 99.0, 5000);

    // THEN the alert is raised on the third reading, not the fourth
    assert!(!alerted_before_third);
    assert!(h.has_alert("cpu", "red"));
}

#[test]
fn given_timed_maintenance_stored_by_the_api_when_the_agent_acknowledges_the_pause_then_the_reason_and_expiry_are_preserved()
 {
    // GIVEN an agent put into timed maintenance through the API
    let mut h = Harness::new("agent-pause");
    h.store
        .set_agent_maintenance("agent-pause", true, "kernel patch", 9000)
        .expect("maintenance");

    // WHEN the agent acknowledges the pause command
    h.engine.pause_agent("agent-pause", 2000).expect("pause");

    // THEN the reason and expiry are preserved and the indicators are blue
    let agent = h.agent("agent-pause");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "kernel patch");
    assert_eq!(agent.maintenance_until, 9000);
    assert_eq!(h.status("agent-pause", "cpu").as_deref(), Some("blue"));
}

#[test]
fn given_an_agent_not_in_maintenance_when_it_acknowledges_a_pause_then_it_enters_open_ended_maintenance_for_the_command()
 {
    // GIVEN an agent not in maintenance
    let mut h = Harness::new("agent-pause2");

    // WHEN the agent acknowledges a pause command
    h.engine.pause_agent("agent-pause2", 2000).expect("pause");

    // THEN it enters open-ended maintenance with the reason command
    let agent = h.agent("agent-pause2");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "command");
    assert_eq!(agent.maintenance_until, 0);
}

#[test]
fn given_an_engine_that_evaluated_two_agents_when_one_is_deleted_and_the_tick_runs_then_only_the_remaining_agent_is_tracked()
 {
    // GIVEN an engine that evaluated two agents
    let store = memory_store();
    for id in ["agent-keep", "agent-gone"] {
        insert_approved_agent(store.as_ref(), id);
        configure_agent(store.as_ref(), id, |config| config.stale_after_seconds = 10);
    }
    let mut engine = StatusEngine::new(Arc::clone(&store));
    engine
        .evaluate_metrics("agent-keep", &metrics_with_cpu(50.0), 1000)
        .expect("evaluate");
    engine
        .evaluate_metrics("agent-gone", &metrics_with_cpu(50.0), 1000)
        .expect("evaluate");
    assert_eq!(engine.tracked_agent_count(), 2);

    // WHEN one agent is deleted and the tick runs
    store.delete_agent("agent-gone").expect("delete");
    engine.reconcile_maintenance(2000).expect("reconcile");

    // THEN only the remaining agent is tracked
    assert_eq!(engine.tracked_agent_count(), 1);
}

#[test]
fn given_timed_maintenance_expiring_inside_an_active_window_when_the_tick_runs_then_the_agent_re_enters_for_the_window_at_once()
 {
    // GIVEN an agent in timed manual maintenance until t=3000 and a window from 2000 to 4000
    let mut h = Harness::new("agent-overlap");
    h.enter("agent-overlap", "by hand", 3000, 1000);
    h.add_window("*", 2000, 4000, "nightly");

    // WHEN the tick runs when the timed maintenance expires
    let ended = h.reconcile(3000);

    // THEN the agent is in scheduled maintenance without a gap, and stays paused
    let agent = h.agent("agent-overlap");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "mw:nightly");
    assert!(ended.is_empty());
    // AND when the window ends it is out of maintenance and named for RESUME
    assert_eq!(h.reconcile(4000), vec!["agent-overlap".to_string()]);
    assert!(!h.agent("agent-overlap").maintenance);
}

// -- Storage failures (PR #203 review) --------------------------------------------

fn active_cpu_alert(agent_id: &str) -> AlertRecord {
    AlertRecord {
        agent_id: agent_id.to_string(),
        indicator: "cpu".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        message: "cpu changed from green to red".to_string(),
        created_at: 1000,
        ..AlertRecord::default()
    }
}

#[test]
fn given_clearing_alerts_fails_when_the_engine_enters_maintenance_then_the_agent_is_not_left_in_maintenance() {
    // GIVEN an agent with an active alert, on a database that refuses to change alerts
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "agent-maint");
    faulty
        .store
        .insert_alert(&active_cpu_alert("agent-maint"))
        .expect("insert an alert");
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    faulty.fail("UPDATE", "alerts");

    // WHEN the engine enters maintenance
    let entered = engine.enter_maintenance("agent-maint", "patch window", 5000, 2000);

    // THEN it fails without putting the agent in maintenance, so the whole
    // step is retried, and the retry clears the alert
    assert!(entered.is_err());
    let agent = faulty
        .store
        .get_agent("agent-maint")
        .expect("agent")
        .expect("the agent");
    assert!(!agent.maintenance);
    faulty.repair();
    engine
        .enter_maintenance("agent-maint", "patch window", 5000, 2000)
        .expect("enter");
    assert!(faulty.store.list_unacknowledged_alerts().expect("alerts").is_empty());
}

#[test]
fn given_marking_indicators_blue_fails_when_maintenance_is_reconciled_then_the_next_pass_marks_them() {
    // GIVEN an agent with a green CPU put in maintenance outside the engine
    // (the API), on a database that refuses new status history
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "agent-blue");
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    engine
        .evaluate_metrics("agent-blue", &metrics_with_cpu(10.0), 1000)
        .expect("evaluate");
    faulty
        .store
        .set_agent_maintenance("agent-blue", true, "api", 0)
        .expect("set maintenance");
    faulty.fail("INSERT", "status_history");

    // WHEN a maintenance pass fails for it, and the next runs after the database recovers
    let failed = engine.reconcile_maintenance(2000).expect("reconcile");
    faulty.repair();
    let retried = engine.reconcile_maintenance(3000).expect("reconcile");

    // THEN the second pass marks the indicators blue
    assert_eq!(failed.failed.len(), 1);
    assert_eq!(failed.failed[0].0, "agent-blue");
    assert!(retried.failed.is_empty());
    let cpu = faulty
        .store
        .latest_status_for_indicator("agent-blue", "cpu")
        .expect("status")
        .map(|row| row.new_status);
    assert_eq!(cpu.as_deref(), Some("blue"));
}

#[test]
fn given_one_agent_fails_when_maintenance_is_reconciled_then_another_agents_exit_is_still_reported() {
    // GIVEN an agent whose timed maintenance has run out, and another put in
    // maintenance outside the engine whose blue marking the database refuses
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "agent-blue");
    insert_approved_agent(faulty.store.as_ref(), "agent-timed");
    let mut engine = StatusEngine::new(Arc::clone(&faulty.store));
    engine
        .evaluate_metrics("agent-blue", &metrics_with_cpu(10.0), 1000)
        .expect("evaluate");
    faulty
        .store
        .set_agent_maintenance("agent-blue", true, "api", 0)
        .expect("set maintenance");
    faulty
        .store
        .set_agent_maintenance("agent-timed", true, "patching", 1500)
        .expect("set maintenance");
    faulty.fail("INSERT", "status_history");

    // WHEN the maintenance pass runs
    let pass = engine.reconcile_maintenance(2000).expect("reconcile");

    // THEN the expired agent's exit is reported, so it is sent RESUME, and
    // the failing agent is reported apart
    assert_eq!(pass.ended, vec!["agent-timed".to_string()]);
    assert_eq!(pass.failed.len(), 1);
    assert_eq!(pass.failed[0].0, "agent-blue");
    let timed = faulty
        .store
        .get_agent("agent-timed")
        .expect("agent")
        .expect("the agent");
    assert!(!timed.maintenance);
}
