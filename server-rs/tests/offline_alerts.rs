//! OfflineAlerts: operator disconnects do not alert (issue #156) and the
//! offline rule (#46). Port of the offline scenarios of
//! `server_tests/alert_pipeline_test.cpp`.

mod support;

use std::sync::Arc;

use support::engine::memory_store;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::alert_pipeline::{AlertOutcome, AlertPipeline, AlertRequest};
use thewatcher_server::offline_alerts::{OfflineAlerts, effective_offline_timeout_seconds};
use thewatcher_server::status_engine::StatusEngine;
use thewatcher_server::store::{AgentRecord, MaintenanceWindowRecord, Store};

fn put_agent(store: &dyn Store, agent_id: &str, last_seen: i64, heartbeat_interval: i32, connected: bool) {
    put_agent_in(
        store,
        GLOBAL_TENANT_ID,
        agent_id,
        last_seen,
        heartbeat_interval,
        connected,
    );
}

fn put_agent_in(
    store: &dyn Store,
    tenant_id: i64,
    agent_id: &str,
    last_seen: i64,
    heartbeat_interval: i32,
    connected: bool,
) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: agent_id.to_string(),
            tenant_id,
            hostname: "status-host".to_string(),
            platform: "linux".to_string(),
            approved: true,
            connected,
            first_seen: 1,
            last_seen,
            heartbeat_interval,
            ..AgentRecord::default()
        })
        .expect("insert an agent");
}

fn add_agent(store: &dyn Store, id: &str, connected: bool) {
    put_agent(store, id, 1000, 5, connected);
}

fn pipeline_for(store: &Arc<dyn Store>) -> Arc<AlertPipeline> {
    Arc::new(AlertPipeline::new(Arc::clone(store)))
}

fn offline_alerts(store: &Arc<dyn Store>, default_seconds: i32) -> OfflineAlerts {
    OfflineAlerts::new(Arc::clone(store), pipeline_for(store), default_seconds)
        .expect("read the operator-disconnected agents")
}

fn connected(store: &dyn Store, agent_id: &str) -> bool {
    store
        .get_agent(agent_id)
        .expect("agent")
        .expect("the agent exists")
        .connected
}

// -- Operator disconnects (#156) ----------------------------------------------

fn operator_disconnected_a1() -> (Arc<dyn Store>, OfflineAlerts) {
    // GIVEN an agent that an operator disconnected on purpose
    let store = memory_store();
    add_agent(store.as_ref(), "a1", false);
    add_agent(store.as_ref(), "a2", false);
    let mut offline = offline_alerts(&store, 60);
    offline.mark_operator_disconnect("a1").expect("mark");
    (store, offline)
}

#[test]
fn given_an_operator_disconnected_agent_when_the_offline_scan_runs_then_only_the_agent_that_dropped_alerts() {
    let (store, offline) = operator_disconnected_a1();

    // WHEN the offline scan runs
    let raised = offline.raise_for_offline_agents(5000).expect("scan");

    // THEN only the agent that dropped without being disconnected alerts
    assert_eq!(raised, 1);
    let alerts = store.list_alerts(false).expect("alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].agent_id, "a2");
}

#[test]
fn given_an_operator_disconnected_agent_when_the_server_restarts_then_the_agent_is_still_known_as_operator_disconnected()
 {
    let (store, _offline) = operator_disconnected_a1();

    // WHEN the server restarts
    let restarted = offline_alerts(&store, 60);

    // THEN the agent is still known as operator-disconnected
    assert!(restarted.is_operator_disconnected("a1"));
    assert!(!restarted.is_operator_disconnected("a2"));
}

#[test]
fn given_an_operator_disconnected_agent_when_it_connects_again_and_later_drops_then_the_next_loss_alerts_as_usual() {
    let (_store, mut offline) = operator_disconnected_a1();

    // WHEN the agent connects again and later drops
    offline.agent_seen("a1").expect("seen");
    let raised = offline.raise_for_offline_agents(6000).expect("scan");

    // THEN the next unexpected loss alerts as usual
    assert!(!offline.is_operator_disconnected("a1"));
    assert_eq!(raised, 2);
}

#[test]
fn given_a_malformed_operator_disconnected_setting_when_the_server_starts_then_it_is_treated_as_empty() {
    // GIVEN a stored setting that is not JSON
    let store = memory_store();
    store
        .set_setting("agents.operator_disconnected", "{not json")
        .expect("set");

    // WHEN the server starts
    let offline = offline_alerts(&store, 60);

    // THEN nothing is marked
    assert!(!offline.is_operator_disconnected("a1"));
}

#[test]
fn given_a_setting_with_a_non_string_entry_when_the_server_starts_then_no_agent_is_marked() {
    // GIVEN a stored list with a number among the ids
    let store = memory_store();
    store
        .set_setting("agents.operator_disconnected", "[\"a1\", 5]")
        .expect("set");

    // WHEN the server starts
    let offline = offline_alerts(&store, 60);

    // THEN the whole setting is ignored, as the C++ did
    assert!(!offline.is_operator_disconnected("a1"));
}

// -- Suspended tenants (ADR-0018) ---------------------------------------------

#[test]
fn given_agents_of_a_suspended_tenant_when_the_offline_scan_runs_past_their_timeout_then_none_goes_offline_or_alerts() {
    // GIVEN a suspended tenant with an agent still counted as connected and one already offline, both silent
    // since long before the timeout, and a silent agent of the global tenant
    let store = memory_store();
    let tenant = store.create_tenant("Remote", 1).unwrap().expect("a free name");
    put_agent_in(store.as_ref(), tenant, "cut-off", 1000, 5, true);
    put_agent_in(store.as_ref(), tenant, "dropped", 1000, 5, false);
    put_agent(store.as_ref(), "global-silent", 1000, 5, true);
    assert_eq!(store.set_tenant_suspended(tenant, true).unwrap(), 1);
    let offline = offline_alerts(&store, 60);

    // WHEN the offline scan runs an hour later
    let raised = offline.raise_for_offline_agents(3_601_000).expect("scan");

    // THEN only the global agent goes offline and alerts: the suspended tenant's agents are silent on purpose
    assert_eq!(raised, 1);
    let alerts = store.list_alerts(false).expect("alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].agent_id, "global-silent");
    assert!(connected(store.as_ref(), "cut-off"));

    // WHEN the tenant is resumed and its agents stay silent
    assert_eq!(store.set_tenant_suspended(tenant, false).unwrap(), 1);
    let raised = offline.raise_for_offline_agents(3_602_000).expect("scan");

    // THEN they are offline detection's again
    assert_eq!(raised, 2);
    assert!(!connected(store.as_ref(), "cut-off"));
}

// -- Offline detection (#46) ----------------------------------------------------

#[test]
fn given_the_setting_and_a_short_heartbeat_when_the_timeout_is_computed_then_the_setting_wins() {
    // GIVEN the dashboard setting and an agent heartbeat interval
    // WHEN the effective timeout is computed
    // THEN the setting wins for short heartbeats
    assert_eq!(effective_offline_timeout_seconds(60, 5), 60);
    assert_eq!(effective_offline_timeout_seconds(300, 60), 300);
}

#[test]
fn given_the_setting_and_a_long_heartbeat_when_the_timeout_is_computed_then_three_heartbeat_intervals_win() {
    // GIVEN the dashboard setting and an agent heartbeat interval
    // WHEN the effective timeout is computed
    // THEN three heartbeat intervals win for long heartbeats
    assert_eq!(effective_offline_timeout_seconds(60, 60), 180);
    assert_eq!(effective_offline_timeout_seconds(10, 30), 90);
}

const NOW: i64 = 1_000_000;

#[test]
fn given_offline_after_300_saved_and_an_agent_silent_120s_when_checked_with_default_60_then_it_is_still_online() {
    // GIVEN offline_after_seconds=300 set in the store and an agent silent for 120 s
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "300")])
        .expect("set");
    put_agent(store.as_ref(), "agent-quiet", NOW - 120_000, 5, true);

    // WHEN the offline check runs with a configured default of 60 s
    let gone = offline_alerts(&store, 60)
        .mark_silent_agents_offline(NOW)
        .expect("mark");

    // THEN the agent is still online
    assert!(gone.is_empty());
    assert!(connected(store.as_ref(), "agent-quiet"));
}

#[test]
fn given_offline_after_300_saved_when_the_agent_has_been_silent_301s_then_it_goes_offline() {
    // GIVEN offline_after_seconds=300 set in the store
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "300")])
        .expect("set");

    // WHEN the agent has been silent for 301 s
    put_agent(store.as_ref(), "agent-quiet", NOW - 301_000, 5, true);
    let gone = offline_alerts(&store, 60)
        .mark_silent_agents_offline(NOW)
        .expect("mark");

    // THEN it goes offline
    assert_eq!(gone, ["agent-quiet"]);
    assert!(!connected(store.as_ref(), "agent-quiet"));
}

#[test]
fn given_agents_with_different_heartbeats_when_both_are_silent_100s_then_only_the_fast_agent_goes_offline() {
    // GIVEN no setting in the store and agents with different heartbeat intervals
    let store = memory_store();
    put_agent(store.as_ref(), "agent-fast", NOW - 100_000, 5, true);
    put_agent(store.as_ref(), "agent-slow", NOW - 100_000, 60, true);

    // WHEN both have been silent for 100 s and the default is 60 s
    let gone = offline_alerts(&store, 60)
        .mark_silent_agents_offline(NOW)
        .expect("mark");

    // THEN only the fast agent goes offline; the 60 s heartbeat agent has 180 s
    assert_eq!(gone, ["agent-fast"]);
    assert!(connected(store.as_ref(), "agent-slow"));
}

#[test]
fn given_an_agent_in_maintenance_silent_for_a_long_time_when_the_offline_check_runs_then_it_is_not_marked_offline() {
    // GIVEN an agent in maintenance that has been silent for a long time
    let store = memory_store();
    put_agent(store.as_ref(), "agent-maint-quiet", NOW - 900_000, 5, true);
    store
        .set_agent_maintenance("agent-maint-quiet", true, "patching", 0)
        .expect("maintenance");

    // WHEN the offline check runs
    let gone = offline_alerts(&store, 60)
        .mark_silent_agents_offline(NOW)
        .expect("mark");

    // THEN it is not marked offline
    assert!(gone.is_empty());
}

#[test]
fn given_a_non_positive_default_and_no_setting_when_the_offline_check_runs_then_detection_is_disabled() {
    // GIVEN a non-positive default and no setting
    let store = memory_store();
    put_agent(store.as_ref(), "agent-disabled", 1, 5, true);

    // WHEN the offline check runs
    let gone = offline_alerts(&store, 0).mark_silent_agents_offline(NOW).expect("mark");

    // THEN offline detection is disabled
    assert!(gone.is_empty());
}

#[test]
fn given_a_saved_non_positive_setting_when_the_offline_check_runs_with_a_positive_default_then_the_agent_stays_online()
{
    // GIVEN an agent silent for a long time and offline_after_seconds=0 saved in the store
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "0")])
        .expect("set");
    put_agent(store.as_ref(), "agent-never-off", 1, 5, true);

    // WHEN the offline check runs with a positive configured default
    let gone = offline_alerts(&store, 60)
        .mark_silent_agents_offline(10_000_000)
        .expect("mark");

    // THEN the agent stays online
    assert!(gone.is_empty());
    assert!(connected(store.as_ref(), "agent-never-off"));
}

#[test]
fn given_no_setting_when_the_timeout_is_computed_then_the_configured_default_is_used() {
    // GIVEN a store without the setting
    let store = memory_store();

    // WHEN the timeout is computed
    // THEN the configured default is used when no setting is saved
    assert_eq!(
        offline_alerts(&store, 60)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 5)
            .expect("timeout"),
        60
    );
    assert_eq!(
        offline_alerts(&store, 60)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 60)
            .expect("timeout"),
        180
    );
}

#[test]
fn given_a_saved_setting_when_the_timeout_is_computed_then_it_replaces_the_default() {
    // GIVEN the setting is saved
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "300")])
        .expect("set");

    // WHEN the timeout is computed
    // THEN it replaces the default
    assert_eq!(
        offline_alerts(&store, 60)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 5)
            .expect("timeout"),
        300
    );
}

#[test]
fn given_detection_disabled_by_the_setting_or_the_default_when_the_timeout_is_computed_then_it_is_zero() {
    // GIVEN detection disabled by the default or by the setting
    let store = memory_store();

    // WHEN the timeout is computed
    // THEN the timeout is 0
    assert_eq!(
        offline_alerts(&store, 0)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 5)
            .expect("timeout"),
        0
    );
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "-1")])
        .expect("set");
    assert_eq!(
        offline_alerts(&store, 60)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 5)
            .expect("timeout"),
        0
    );
}

#[test]
fn given_an_unparsable_setting_when_the_timeout_is_computed_then_the_configured_default_is_used() {
    // GIVEN a saved setting that is not a number
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "soon")])
        .expect("set");

    // WHEN the timeout is computed
    // THEN the configured default is used
    assert_eq!(
        offline_alerts(&store, 60)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 5)
            .expect("timeout"),
        60
    );
}

#[test]
fn given_detection_disabled_in_the_config_and_120_saved_when_the_timeout_is_computed_then_the_saved_setting_decides() {
    // GIVEN a config with offline detection disabled and offline_after_seconds=120 saved in the store
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")])
        .expect("set");

    // WHEN the timeout is computed
    // THEN the timeout is the saved setting, which also decides route expiry
    assert_eq!(
        offline_alerts(&store, 0)
            .timeout_seconds_for(GLOBAL_TENANT_ID, 5)
            .expect("timeout"),
        120
    );
}

#[test]
fn given_detection_disabled_in_the_config_and_120_saved_when_the_agent_is_silent_past_it_then_it_is_marked_offline() {
    // GIVEN a config with offline detection disabled and offline_after_seconds=120 saved in the store
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")])
        .expect("set");
    put_agent(store.as_ref(), "agent-runtime-on", 1_000_000 - 200_000, 5, true);

    // WHEN the agent has been silent past the saved setting
    let gone = offline_alerts(&store, 0)
        .mark_silent_agents_offline(1_000_000)
        .expect("mark");

    // THEN it is marked offline
    assert_eq!(gone, ["agent-runtime-on"]);
    assert!(!connected(store.as_ref(), "agent-runtime-on"));
}

fn scan_fixture() -> (Arc<dyn Store>, OfflineAlerts) {
    // GIVEN a silent agent, a recently seen agent and a silent agent an operator disconnected
    let store = memory_store();
    put_agent(store.as_ref(), "agent-silent", NOW - 120_000, 5, true);
    put_agent(store.as_ref(), "agent-fresh", NOW - 10_000, 5, true);
    put_agent(store.as_ref(), "agent-operator", NOW - 120_000, 5, true);
    let mut offline = offline_alerts(&store, 60);
    offline.mark_operator_disconnect("agent-operator").expect("mark");
    (store, offline)
}

#[test]
fn given_a_silent_a_fresh_and_an_operator_disconnected_agent_when_the_scan_runs_then_only_the_silent_agent_alerts() {
    let (store, offline) = scan_fixture();

    // WHEN the scan runs
    let raised = offline.raise_for_offline_agents(NOW).expect("scan");

    // THEN only the silent agent is marked offline and alerted
    assert_eq!(raised, 1);
    assert!(!connected(store.as_ref(), "agent-silent"));
    assert!(connected(store.as_ref(), "agent-fresh"));
    let alerts = store.list_alerts(false).expect("alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].agent_id, "agent-silent");
    assert_eq!(alerts[0].indicator, "Heartbeat");
}

#[test]
fn given_a_scan_that_raised_an_alert_when_it_runs_again_then_no_second_alert_is_raised() {
    let (store, offline) = scan_fixture();
    offline.raise_for_offline_agents(NOW).expect("scan");

    // WHEN the scan runs again
    let again = offline.raise_for_offline_agents(NOW + 1000).expect("scan");

    // THEN no second alert is raised
    assert_eq!(again, 0);
    assert_eq!(store.list_alerts(false).expect("alerts").len(), 1);
}

#[test]
fn given_detection_disabled_by_a_non_positive_default_when_the_scan_runs_then_nothing_is_marked_offline_and_nothing_alerts()
 {
    // GIVEN offline detection disabled by a non-positive default
    let store = memory_store();
    put_agent(store.as_ref(), "agent-silent", 1, 5, true);
    put_agent(store.as_ref(), "agent-gone", 1, 5, false);
    let offline = offline_alerts(&store, 0);

    // WHEN the scan runs
    let raised = offline.raise_for_offline_agents(NOW).expect("scan");

    // THEN nothing is marked offline and nothing alerts
    assert!(!offline.detection_enabled(GLOBAL_TENANT_ID).expect("enabled"));
    assert_eq!(raised, 0);
    assert!(connected(store.as_ref(), "agent-silent"));
    assert!(store.list_alerts(false).expect("alerts").is_empty());
}

// -- Maintenance windows and the pipeline (#44, #52) ----------------------------

const WINDOW_START: i64 = 100_000;
const WINDOW_END: i64 = 200_000;

fn window_fixture() -> (Arc<dyn Store>, Arc<AlertPipeline>, StatusEngine) {
    // GIVEN an agent with a scheduled maintenance window and a status engine using the pipeline
    let store = memory_store();
    put_agent(store.as_ref(), "agent-window", WINDOW_START, 5, true);
    store
        .create_maintenance_window(&MaintenanceWindowRecord {
            agent_id: "agent-window".to_string(),
            start_ms: WINDOW_START,
            end_ms: WINDOW_END,
            reason: "patching".to_string(),
            created_by: "admin".to_string(),
            created_at: 1,
            tenant_id: GLOBAL_TENANT_ID,
            ..MaintenanceWindowRecord::default()
        })
        .expect("create a window");
    let pipeline = pipeline_for(&store);
    let engine = StatusEngine::with_pipeline(Arc::clone(&store), Arc::clone(&pipeline));
    (store, pipeline, engine)
}

fn red_cpu(created_at: i64) -> AlertRequest {
    AlertRequest {
        agent_id: "agent-window".to_string(),
        indicator: "cpu".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        message: "high".to_string(),
        created_at,
        ..AlertRequest::default()
    }
}

#[test]
fn given_a_scheduled_window_when_it_opens_then_the_agent_is_in_maintenance_and_the_pipeline_suppresses_its_alerts() {
    let (store, pipeline, mut engine) = window_fixture();

    // WHEN the window opens
    engine.reconcile_maintenance(WINDOW_START).expect("reconcile");

    // THEN the agent is in maintenance and the pipeline suppresses its alerts
    assert!(
        store
            .get_agent("agent-window")
            .expect("agent")
            .expect("exists")
            .maintenance
    );
    assert_eq!(
        pipeline.raise(&red_cpu(WINDOW_START)).expect("raise"),
        AlertOutcome::SuppressedMaintenance
    );
}

#[test]
fn given_a_scheduled_window_when_it_has_closed_then_the_agent_is_out_of_maintenance_and_the_pipeline_raises_its_alerts_again()
 {
    let (store, pipeline, mut engine) = window_fixture();

    // WHEN the window has closed
    engine.reconcile_maintenance(WINDOW_START).expect("reconcile");
    engine.reconcile_maintenance(WINDOW_END).expect("reconcile");

    // THEN the agent is out of maintenance and the pipeline raises its alerts again
    assert!(
        !store
            .get_agent("agent-window")
            .expect("agent")
            .expect("exists")
            .maintenance
    );
    assert_eq!(
        pipeline.raise(&red_cpu(WINDOW_END)).expect("raise"),
        AlertOutcome::Raised
    );
}

// ── Storage faults (PR #203 review) ──────────────────────────────────────────

const DISCONNECTED_SETTING: &str = "agents.operator_disconnected";

/// A file store and a second connection to its database, to take the
/// settings table away behind the store's back and give it back.
struct FaultyStore {
    store: Arc<dyn Store>,
    raw: rusqlite::Connection,
    _dir: tempfile::TempDir,
}

impl FaultyStore {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("faults.db");
        let store = thewatcher_server::store::make_store(
            "sqlite",
            &path.to_string_lossy(),
            &crate::support::initial_admin_password,
        )
        .unwrap();
        let raw = rusqlite::Connection::open(&path).unwrap();
        Self { store, raw, _dir: dir }
    }

    fn break_settings(&self) {
        self.raw
            .execute_batch(
                "ALTER TABLE server_settings RENAME TO server_settings_away; \
                 ALTER TABLE tenant_settings RENAME TO tenant_settings_away;",
            )
            .unwrap();
    }

    fn repair_settings(&self) {
        self.raw
            .execute_batch(
                "ALTER TABLE server_settings_away RENAME TO server_settings; \
                 ALTER TABLE tenant_settings_away RENAME TO tenant_settings;",
            )
            .unwrap();
    }

    fn stored_marks(&self) -> String {
        self.store.get_setting(DISCONNECTED_SETTING, "[]").unwrap()
    }
}

#[test]
fn given_a_settings_table_that_cannot_be_read_when_the_offline_alerts_start_then_the_storage_error_is_reported() {
    // GIVEN a database whose settings cannot be read
    let faulty = FaultyStore::new();
    faulty.break_settings();

    // WHEN the offline alerts start
    let started = OfflineAlerts::new(Arc::clone(&faulty.store), pipeline_for(&faulty.store), 60);

    // THEN they fail rather than start as if no agent had been disconnected on purpose
    assert!(started.is_err());
}

#[test]
fn given_a_malformed_disconnect_setting_when_the_offline_alerts_start_then_they_start_with_no_marks() {
    // GIVEN a disconnect setting that is not a JSON list of ids
    let store = memory_store();
    store.set_setting(DISCONNECTED_SETTING, "{not json").unwrap();

    // WHEN the offline alerts start
    let offline = OfflineAlerts::new(Arc::clone(&store), pipeline_for(&store), 60).expect("start");

    // THEN they start, with no agent marked
    assert!(!offline.is_operator_disconnected("a1"));
}

#[test]
fn given_a_disconnect_mark_that_failed_to_save_when_it_is_recorded_again_then_it_is_saved() {
    // GIVEN offline alerts whose first attempt to save a mark failed
    let faulty = FaultyStore::new();
    let mut offline = OfflineAlerts::new(Arc::clone(&faulty.store), pipeline_for(&faulty.store), 60).unwrap();
    faulty.break_settings();
    assert!(offline.mark_operator_disconnect("a1").is_err());
    faulty.repair_settings();

    // WHEN the same disconnect is recorded again
    offline.mark_operator_disconnect("a1").expect("record the mark");

    // THEN the mark is in the store, so it survives a restart
    assert_eq!(faulty.stored_marks(), r#"["a1"]"#);
    assert!(offline.is_operator_disconnected("a1"));
}

#[test]
fn given_a_mark_whose_clear_failed_to_save_when_the_agent_is_seen_again_then_the_mark_is_cleared_in_the_store() {
    // GIVEN a saved mark whose first clear could not be saved
    let faulty = FaultyStore::new();
    let mut offline = OfflineAlerts::new(Arc::clone(&faulty.store), pipeline_for(&faulty.store), 60).unwrap();
    offline.mark_operator_disconnect("a1").unwrap();
    faulty.break_settings();
    assert!(offline.agent_seen("a1").is_err());

    // THEN memory still matches the store until the clear is saved
    assert!(offline.is_operator_disconnected("a1"));

    // WHEN the agent is seen again once the store works
    faulty.repair_settings();
    offline.agent_seen("a1").expect("clear the mark");

    // THEN the mark is gone from memory and from the store
    assert!(!offline.is_operator_disconnected("a1"));
    assert_eq!(faulty.stored_marks(), "[]");
}

// ── Route timeouts ──────────────────────────────────────────────────────────

#[test]
fn given_route_timeouts_read_for_a_tick_when_the_setting_changes_then_they_keep_the_value_read() {
    // GIVEN route timeouts read once, with offline_after_seconds saved as 120
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")])
        .unwrap();
    let mut alerts = offline_alerts(&store, 60);
    let timeouts = alerts.route_timeouts().unwrap();

    // WHEN the setting is changed to 0, turning offline detection off
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "0")])
        .unwrap();

    // THEN every route of that tick still gets the value read (the store is not
    // read again per route), and the next tick's read sees the change
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 5), 120);
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 60), 180);
    assert_eq!(alerts.route_timeouts().unwrap().seconds_for(GLOBAL_TENANT_ID, 5), 15);
}

#[test]
fn given_offline_detection_off_when_a_route_timeout_is_computed_then_it_is_three_heartbeats_and_never_under_three_seconds()
 {
    // GIVEN offline detection turned off by the saved setting
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "0")])
        .unwrap();
    let mut alerts = offline_alerts(&store, 60);
    let timeouts = alerts.route_timeouts().unwrap();

    // WHEN route timeouts are computed for several heartbeat intervals
    // THEN each is three heartbeats, with a missing or invalid heartbeat taken
    // as the shortest valid one (1 s)
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 5), 15);
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 60), 180);
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 0), 3);
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, -4), 3);
}

#[test]
fn given_offline_detection_on_with_a_one_second_base_when_the_heartbeat_is_not_positive_then_the_route_timeout_is_three_seconds()
 {
    // GIVEN offline detection on with the shortest base, 1 s
    let store = memory_store();
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "1")])
        .unwrap();
    let mut alerts = offline_alerts(&store, 60);
    let timeouts = alerts.route_timeouts().unwrap();

    // WHEN route timeouts are computed for a missing or invalid heartbeat
    // THEN the heartbeat counts as the shortest valid one (1 s), as with
    // detection off: three heartbeats, never the 1 s base alone
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 0), 3);
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, -4), 3);
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 1), 3);
}

#[test]
fn given_route_timeouts_read_once_when_the_settings_can_no_longer_be_read_then_the_last_read_ones_are_kept() {
    // GIVEN route timeouts read once with offline_after_seconds saved as 120
    let faulty = FaultyStore::new();
    faulty
        .store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")])
        .unwrap();
    let mut alerts = OfflineAlerts::new(Arc::clone(&faulty.store), pipeline_for(&faulty.store), 60).unwrap();
    alerts.route_timeouts().unwrap();

    // WHEN the settings can no longer be read
    faulty.break_settings();
    let read = alerts.route_timeouts();

    // THEN the read fails, and the timeouts read before are the ones to use
    assert!(read.is_err());
    assert_eq!(alerts.last_route_timeouts().seconds_for(GLOBAL_TENANT_ID, 5), 120);
}

#[test]
fn given_settings_that_have_never_been_read_when_the_route_timeouts_are_needed_then_the_configured_default_is_used() {
    // GIVEN offline alerts with a configured default of 45 s whose settings cannot be read
    let faulty = FaultyStore::new();
    let mut alerts = OfflineAlerts::new(Arc::clone(&faulty.store), pipeline_for(&faulty.store), 45).unwrap();
    faulty.break_settings();

    // WHEN the route timeouts cannot be read
    let read = alerts.route_timeouts();

    // THEN the configured default is the one to use
    assert!(read.is_err());
    assert_eq!(alerts.last_route_timeouts().seconds_for(GLOBAL_TENANT_ID, 5), 45);
}

// -- Each tenant's own offline timeout (ADR-0018) ------------------------------

#[test]
fn given_two_tenants_with_their_own_offline_timeouts_when_both_agents_are_silent_200s_then_only_the_shorter_ones_goes_offline()
 {
    // GIVEN the global tenant at 120 s and another tenant at 600 s, each with
    // an agent silent for 200 s
    let store = memory_store();
    let other = store.create_tenant("Other", 1).expect("create").expect("a free name");
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")])
        .expect("set");
    store
        .set_tenant_settings(other, &[("offline_after_seconds", "600")])
        .expect("set");
    put_agent(store.as_ref(), "global-agent", NOW - 200_000, 5, true);
    put_agent_in(store.as_ref(), other, "other-agent", NOW - 200_000, 5, true);

    // WHEN the scan runs
    let raised = offline_alerts(&store, 60).raise_for_offline_agents(NOW).expect("scan");

    // THEN only the global tenant's agent goes offline and alerts
    assert_eq!(raised, 1);
    assert!(!connected(store.as_ref(), "global-agent"));
    assert!(connected(store.as_ref(), "other-agent"));
}

#[test]
fn given_one_tenant_with_offline_detection_off_when_the_scan_runs_then_its_agents_neither_go_offline_nor_alert() {
    // GIVEN another tenant that turned offline detection off, with a silent
    // agent and a disconnected one, and a silent agent in the global tenant
    let store = memory_store();
    let other = store.create_tenant("Other", 1).expect("create").expect("a free name");
    store
        .set_tenant_settings(other, &[("offline_after_seconds", "0")])
        .expect("set");
    put_agent_in(store.as_ref(), other, "other-silent", 1, 5, true);
    put_agent_in(store.as_ref(), other, "other-gone", 1, 5, false);
    put_agent(store.as_ref(), "global-silent", 1, 5, true);
    let offline = offline_alerts(&store, 60);

    // WHEN the scan runs
    let raised = offline.raise_for_offline_agents(NOW).expect("scan");

    // THEN only the global tenant's agent is marked offline and alerted
    assert!(!offline.detection_enabled(other).expect("enabled"));
    assert!(offline.detection_enabled(GLOBAL_TENANT_ID).expect("enabled"));
    assert_eq!(raised, 1);
    assert!(connected(store.as_ref(), "other-silent"));
    let alerts = store.list_alerts(false).expect("alerts");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].agent_id, "global-silent");
}

#[test]
fn given_route_timeouts_read_for_a_tick_then_each_tenant_has_its_own_and_the_rest_the_default() {
    // GIVEN two tenants with their own settings and one without
    let store = memory_store();
    let other = store.create_tenant("Other", 1).expect("create").expect("a free name");
    let plain = store.create_tenant("Plain", 1).expect("create").expect("a free name");
    store
        .set_tenant_settings(GLOBAL_TENANT_ID, &[("offline_after_seconds", "120")])
        .expect("set");
    store
        .set_tenant_settings(other, &[("offline_after_seconds", "0")])
        .expect("set");
    let mut alerts = offline_alerts(&store, 45);

    // WHEN the route timeouts are read
    let timeouts = alerts.route_timeouts().unwrap();

    // THEN each tenant's route timeout follows its own setting, and the
    // tenant without one follows the configured default
    assert_eq!(timeouts.seconds_for(GLOBAL_TENANT_ID, 5), 120);
    assert_eq!(timeouts.seconds_for(other, 5), 15);
    assert_eq!(timeouts.seconds_for(plain, 5), 45);
    assert_eq!(timeouts.offline_seconds_for(other, 5), 0);
}
