//! AlertPipeline: every alert kind takes one path that applies maintenance,
//! silences, severity validation, de-duplication and the webhook (issue #52).
//! Port of the pipeline scenarios of `server_tests/alert_pipeline_test.cpp`.

mod support;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::Value;
use support::captured_log::CapturedLog;
use support::engine::{add_runbook, memory_store};
use support::faulty_sqlite::FaultySqlite;
use support::timing::eventually;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::alert_pipeline::{AlertOutcome, AlertPipeline, AlertRequest};
use thewatcher_server::notification_worker::{Notification, NotificationWorker, Options};
use thewatcher_server::offline_alerts::OfflineAlerts;
use thewatcher_server::store::{AgentRecord, AlertRecord, SilenceRecord, Store};

const LONG: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);

fn add_agent(store: &dyn Store, id: &str, maintenance: bool, connected: bool) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: id.to_string(),
            hostname: format!("{id}-host"),
            platform: "linux".to_string(),
            approved: true,
            connected,
            maintenance,
            first_seen: 1,
            last_seen: 1000,
            ..AgentRecord::default()
        })
        .expect("insert an agent");
}

fn log_alert(agent: &str, severity: &str) -> AlertRequest {
    AlertRequest {
        agent_id: agent.to_string(),
        indicator: "app-errors".to_string(),
        old_status: "green".to_string(),
        new_status: severity.to_string(),
        message: "Log match in /var/log/app.log: boom".to_string(),
        created_at: 5000,
        deduplicate: true,
        single_open_heartbeat: false,
    }
}

/// Captures what the worker would POST.
#[derive(Clone, Default)]
struct Capture {
    bodies: Arc<Mutex<Vec<Value>>>,
}

impl Capture {
    fn worker(&self) -> Arc<NotificationWorker> {
        let bodies = Arc::clone(&self.bodies);
        Arc::new(
            NotificationWorker::with_deliverer(
                Options::default(),
                Box::new(move |notification: &Notification| {
                    let body = serde_json::from_str(&notification.body).expect("a JSON body");
                    bodies.lock().unwrap_or_else(PoisonError::into_inner).push(body);
                    200
                }),
            )
            .expect("start the worker"),
        )
    }

    fn size(&self) -> usize {
        self.bodies.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    fn body(&self, index: usize) -> Value {
        self.bodies.lock().unwrap_or_else(PoisonError::into_inner)[index].clone()
    }
}

fn alerts(store: &dyn Store, include_deleted: bool) -> Vec<AlertRecord> {
    store.list_alerts(include_deleted).expect("alerts")
}

#[test]
fn given_an_agent_in_maintenance_when_a_log_match_raises_an_alert_then_no_alert_is_stored() {
    // GIVEN an agent in maintenance
    let store = memory_store();
    add_agent(store.as_ref(), "a1", true, true);
    let pipeline = AlertPipeline::new(Arc::clone(&store));

    // WHEN a log match raises an alert
    let outcome = pipeline.raise(&log_alert("a1", "red")).expect("raise");

    // THEN no alert is stored
    assert_eq!(outcome, AlertOutcome::SuppressedMaintenance);
    assert!(alerts(store.as_ref(), false).is_empty());
}

#[test]
fn given_a_silence_on_heartbeat_when_the_offline_scan_runs_then_the_offline_alert_is_silenced() {
    // GIVEN an agent with a silence on the Heartbeat indicator
    let store = memory_store();
    add_agent(store.as_ref(), "a1", false, false);
    store
        .create_silence(&SilenceRecord {
            agent_id: "a1".to_string(),
            indicator: "Heartbeat".to_string(),
            reason: "planned".to_string(),
            until_ms: 10_000_000,
            created_by: "admin".to_string(),
            created_at: 1,
            tenant_id: GLOBAL_TENANT_ID,
            ..SilenceRecord::default()
        })
        .expect("create a silence");
    let pipeline = Arc::new(AlertPipeline::new(Arc::clone(&store)));
    let offline = OfflineAlerts::new(Arc::clone(&store), pipeline, 60).expect("read the operator-disconnected agents");

    // WHEN the offline scan runs
    let raised = offline.raise_for_offline_agents(5000).expect("scan");

    // THEN the offline alert is silenced
    assert_eq!(raised, 0);
    assert!(alerts(store.as_ref(), false).is_empty());
}

#[test]
fn given_a_severity_that_is_not_yellow_amber_or_red_when_raised_then_it_is_refused_and_nothing_is_stored() {
    // GIVEN a pipeline on a store with one agent
    let store = memory_store();
    add_agent(store.as_ref(), "a1", false, true);
    let pipeline = AlertPipeline::new(Arc::clone(&store));

    // WHEN an alert has a severity that is not yellow, amber or red
    let outcome = pipeline.raise(&log_alert("a1", "catastrophic")).expect("raise");

    // THEN it is refused and nothing is stored
    assert_eq!(outcome, AlertOutcome::InvalidSeverity);
    assert!(alerts(store.as_ref(), false).is_empty());
}

fn chatty_log() -> (Arc<dyn Store>, AlertPipeline) {
    // GIVEN an agent with no alerts
    let store = memory_store();
    add_agent(store.as_ref(), "a1", false, true);
    let pipeline = AlertPipeline::new(Arc::clone(&store));

    // WHEN 100 matching lines raise alerts in one tick
    let raised = (0..100)
        .filter(|_| pipeline.raise(&log_alert("a1", "red")).expect("raise") == AlertOutcome::Raised)
        .count();
    assert_eq!(raised, 1);
    (store, pipeline)
}

#[test]
fn given_a_chatty_log_when_100_lines_match_in_one_tick_then_one_open_alert_exists() {
    let (store, _pipeline) = chatty_log();

    // THEN one open alert exists
    assert_eq!(alerts(store.as_ref(), false).len(), 1);
}

#[test]
fn given_a_chatty_log_when_the_alert_is_acknowledged_and_the_log_matches_again_then_a_new_alert_is_raised() {
    let (store, pipeline) = chatty_log();

    // WHEN the alert is acknowledged and the log matches again
    let first = alerts(store.as_ref(), false)[0].alert_id;
    store.acknowledge_alert(first, "op", 6000, "").expect("acknowledge");
    let outcome = pipeline.raise(&log_alert("a1", "red")).expect("raise");

    // THEN a new alert is raised
    assert_eq!(outcome, AlertOutcome::Raised);
    assert_eq!(alerts(store.as_ref(), false).len(), 2);
}

#[test]
fn given_a_chatty_log_when_the_same_indicator_turns_more_severe_then_the_new_severity_is_raised_too() {
    let (_store, pipeline) = chatty_log();

    // WHEN the same indicator turns more severe
    let outcome = pipeline.raise(&log_alert("a1", "amber")).expect("raise");

    // THEN the new severity is raised too
    assert_eq!(outcome, AlertOutcome::Raised);
}

fn webhook_store(connected: bool) -> Arc<dyn Store> {
    // GIVEN a configured webhook and an agent
    let store = memory_store();
    add_agent(store.as_ref(), "a1", false, connected);
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[("notifications.webhook_url", "http://hooks.example.net/alert")],
        )
        .expect("set");
    store
}

#[test]
fn given_a_webhook_and_an_offline_agent_when_the_offline_scan_runs_then_the_webhook_is_called_with_the_alert() {
    let store = webhook_store(false);
    let capture = Capture::default();
    let pipeline = Arc::new(AlertPipeline::with_worker(Arc::clone(&store), capture.worker()));
    let offline = OfflineAlerts::new(Arc::clone(&store), pipeline, 60).expect("read the operator-disconnected agents");

    // WHEN the offline scan runs
    assert_eq!(offline.raise_for_offline_agents(5000).expect("scan"), 1);

    // THEN the webhook is called with the alert
    assert!(eventually(|| capture.size() == 1, LONG, POLL));
    let body = capture.body(0);
    assert_eq!(body["indicator"], "Heartbeat");
    assert_eq!(body["new_status"], "red");
    assert_eq!(body["agent_id"], "a1");
}

#[test]
fn given_a_webhook_when_a_log_match_raises_an_alert_then_the_webhook_is_called_as_well() {
    let store = webhook_store(false);
    let capture = Capture::default();
    let pipeline = AlertPipeline::with_worker(Arc::clone(&store), capture.worker());

    // WHEN a log match raises an alert
    assert_eq!(
        pipeline.raise(&log_alert("a1", "red")).expect("raise"),
        AlertOutcome::Raised
    );

    // THEN the webhook is called as well
    assert!(eventually(|| capture.size() == 1, LONG, POLL));
    assert_eq!(capture.body(0)["indicator"], "app-errors");
}

#[test]
fn given_a_heartbeat_alert_from_another_node_when_this_node_raises_one_then_the_insert_is_refused_and_no_webhook_is_sent()
 {
    // GIVEN an agent that already has a live Heartbeat alert from another node and a configured webhook
    let store = webhook_store(false);
    let other_node = AlertRecord {
        agent_id: "a1".to_string(),
        indicator: "Heartbeat".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        created_at: 4000,
        ..AlertRecord::default()
    };
    assert!(store.insert_heartbeat_alert_if_absent(&other_node).expect("insert") > 0);
    let capture = Capture::default();
    let pipeline = AlertPipeline::with_worker(Arc::clone(&store), capture.worker());

    // WHEN this node raises a Heartbeat alert without its own open-alert check having seen the first one
    let request = AlertRequest {
        agent_id: "a1".to_string(),
        indicator: "Heartbeat".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        message: "Agent has gone offline".to_string(),
        created_at: 5000,
        single_open_heartbeat: true,
        ..AlertRequest::default()
    };
    let outcome = pipeline.raise(&request).expect("raise");

    // THEN the insert is refused, only one alert exists and no webhook is sent
    assert_eq!(outcome, AlertOutcome::Deduplicated);
    assert_eq!(alerts(store.as_ref(), false).len(), 1);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(capture.size(), 0);
}

#[test]
fn given_a_webhook_url_that_fails_validation_when_an_alert_is_raised_then_it_is_stored_and_nothing_is_queued() {
    // GIVEN a webhook URL that fails validation
    let store = memory_store();
    add_agent(store.as_ref(), "a1", false, true);
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[("notifications.webhook_url", "http://127.0.0.1/alert")],
        )
        .expect("set");
    let worker = Arc::new(NotificationWorker::new().expect("start the worker"));
    let pipeline = AlertPipeline::with_worker(Arc::clone(&store), Arc::clone(&worker));

    // WHEN an alert is raised
    let outcome = pipeline.raise(&log_alert("a1", "red")).expect("raise");

    // THEN the alert is stored and nothing is queued
    assert_eq!(outcome, AlertOutcome::Raised);
    assert_eq!(alerts(store.as_ref(), false).len(), 1);
    assert_eq!(worker.pending(), 0);
}

#[test]
fn given_a_webhook_alert_when_it_is_raised_then_the_payload_is_exactly_the_documented_object() {
    // GIVEN a configured webhook, an agent with a markdown runbook and a global runbook for a log indicator
    let store = memory_store();
    store
        .upsert_agent(&AgentRecord {
            agent_id: "a1".to_string(),
            hostname: "a1-host".to_string(),
            platform: "linux".to_string(),
            approved: true,
            first_seen: 1,
            last_seen: 1000,
            runbook_markdown: "# App errors\nRestart the app".to_string(),
            ..AgentRecord::default()
        })
        .expect("insert an agent");
    add_runbook(store.as_ref(), "", "app-errors", "red", "https://wiki/app-errors");
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[("notifications.webhook_url", "http://hooks.example.net/alert")],
        )
        .expect("set");
    let capture = Capture::default();
    let pipeline = AlertPipeline::with_worker(Arc::clone(&store), capture.worker());

    // WHEN a log-match alert is raised
    assert_eq!(
        pipeline.raise(&log_alert("a1", "red")).expect("raise"),
        AlertOutcome::Raised
    );

    // THEN the stored alert and the webhook payload both carry the runbook, and
    // the payload has exactly the documented keys and types
    assert!(eventually(|| capture.size() == 1, LONG, POLL));
    let stored = &alerts(store.as_ref(), true)[0];
    assert_eq!(stored.runbook_url, "https://wiki/app-errors");
    assert_eq!(
        capture.body(0),
        serde_json::json!({
            "alert_id": stored.alert_id,
            "agent_id": "a1",
            "indicator": "app-errors",
            "old_status": "green",
            "new_status": "red",
            "message": "Log match in /var/log/app.log: boom",
            "created_at": 5000,
            "runbook_url": "https://wiki/app-errors",
            "runbook_markdown": "# App errors\nRestart the app",
        })
    );
}

#[test]
fn given_a_webhook_url_the_client_refuses_when_an_alert_is_raised_then_the_warning_shows_only_its_scheme_and_host() {
    // GIVEN an https webhook (the client sends plain http only) with a token in its path and query
    let log = CapturedLog::new();
    let store = webhook_store(false);
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[(
                "notifications.webhook_url",
                "https://hooks.example.net/T0/secret-token?key=hunter2",
            )],
        )
        .expect("set");
    let capture = Capture::default();
    let pipeline = AlertPipeline::with_worker(Arc::clone(&store), capture.worker());

    // WHEN an alert is raised
    assert_eq!(
        pipeline.raise(&log_alert("a1", "red")).expect("raise"),
        AlertOutcome::Raised
    );

    // THEN the skipped URL is logged without its path and query (PR #203 review)
    log.settle();
    let text = log.read();
    assert!(text.contains("https://hooks.example.net/"), "{text}");
    assert!(!text.contains("secret-token") && !text.contains("hunter2"), "{text}");
}

#[test]
fn given_the_webhook_setting_unreadable_when_an_alert_is_raised_then_the_stored_alert_is_reported_as_raised() {
    // GIVEN a configured webhook whose setting can no longer be read once the
    // checks are done (its table is renamed away under the store)
    let faulty = FaultySqlite::new();
    add_agent(faulty.store.as_ref(), "a1", false, true);
    faulty
        .store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[("notifications.webhook_url", "http://hooks.example.net/alert")],
        )
        .expect("set");
    let capture = Capture::default();
    let pipeline = AlertPipeline::with_worker(Arc::clone(&faulty.store), capture.worker());
    faulty
        .raw()
        .execute_batch("ALTER TABLE tenant_settings RENAME TO tenant_settings_gone;")
        .expect("rename the settings table");

    // WHEN an alert is raised
    let outcome = pipeline.raise(&log_alert("a1", "red"));

    // THEN the alert is stored and reported as raised: only its webhook is lost
    assert_eq!(outcome.expect("raise"), AlertOutcome::Raised);
    assert_eq!(alerts(faulty.store.as_ref(), false).len(), 1);
    assert_eq!(capture.size(), 0);
}

// ── Each tenant's own webhook (ADR-0018) ─────────────────────────────────────

#[test]
fn given_two_tenants_with_their_own_webhooks_when_each_raises_an_alert_then_each_goes_to_its_tenants_webhook_only() {
    // GIVEN the global tenant with a webhook, another tenant with its own, and
    // a third tenant with none, each with an agent
    let store = memory_store();
    let other = store.create_tenant("Other", 1).expect("create").expect("a free name");
    let quiet = store.create_tenant("Quiet", 1).expect("create").expect("a free name");
    for (tenant_id, agent_id) in [
        (GLOBAL_TENANT_ID, "global-agent"),
        (other, "other-agent"),
        (quiet, "quiet-agent"),
    ] {
        store
            .upsert_agent(&AgentRecord {
                agent_id: agent_id.to_string(),
                tenant_id,
                approved: true,
                connected: true,
                ..AgentRecord::default()
            })
            .expect("insert an agent");
    }
    store
        .set_tenant_settings(
            GLOBAL_TENANT_ID,
            &[("notifications.webhook_url", "http://global.example.net/alert")],
        )
        .expect("set");
    store
        .set_tenant_settings(
            other,
            &[("notifications.webhook_url", "http://other.example.net/alert")],
        )
        .expect("set");
    let sent: Arc<Mutex<Vec<(i64, String, String)>>> = Arc::default();
    let worker = {
        let sent = Arc::clone(&sent);
        Arc::new(
            NotificationWorker::with_deliverer(
                Options::default(),
                Box::new(move |notification: &Notification| {
                    let body: Value = serde_json::from_str(&notification.body).expect("a JSON body");
                    sent.lock().unwrap_or_else(PoisonError::into_inner).push((
                        notification.tenant_id,
                        notification.target.host.clone(),
                        body["agent_id"].as_str().unwrap_or_default().to_string(),
                    ));
                    200
                }),
            )
            .expect("start the worker"),
        )
    };
    let pipeline = AlertPipeline::with_worker(Arc::clone(&store), worker);

    // WHEN an agent of each tenant raises an alert
    for agent_id in ["global-agent", "other-agent", "quiet-agent"] {
        assert_eq!(
            pipeline.raise(&log_alert(agent_id, "red")).expect("raise"),
            AlertOutcome::Raised
        );
    }

    // THEN each alert of a tenant with a webhook goes to that tenant's
    // webhook, and the tenant without one sends nothing
    assert!(eventually(
        || sent.lock().unwrap_or_else(PoisonError::into_inner).len() == 2,
        LONG,
        POLL
    ));
    std::thread::sleep(Duration::from_millis(100));
    let mut sent = sent.lock().unwrap_or_else(PoisonError::into_inner).clone();
    sent.sort();
    assert_eq!(
        sent,
        vec![
            (
                GLOBAL_TENANT_ID,
                "global.example.net".to_string(),
                "global-agent".to_string()
            ),
            (other, "other.example.net".to_string(), "other-agent".to_string()),
        ]
    );
}
