//! The agent routes' happy paths and answers: lists scoped to groups,
//! commands and what they store, maintenance, description, runbook,
//! thresholds, uptime, history and log matches (the behaviour of the routes of
//! `server/api.cpp` that the C++ tests only reach through other scenarios).

mod support;

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use support::api_agents::{online_agent, queued, sign_in_default_admin};
use thewatcher::commands::{CommandType, SetIntervalArgs, SetProcessLimitArgs};
use thewatcher_server::store::{LogMatchRecord, MetricsRow, StatusHistoryRow};

fn admin_with_agent(agent_id: &str) -> ApiFixture {
    let mut fx = ApiFixture::new();
    fx.store.upsert_agent(&online_agent(agent_id)).unwrap();
    sign_in_default_admin(&mut fx);
    fx
}

fn post(fx: &ApiFixture, path: &str, body: serde_json::Value) -> support::api::HttpReply {
    support::api_agents::post(fx, path, &body)
}

#[test]
fn given_agents_in_two_groups_when_a_group_operator_lists_agents_then_only_their_groups_agents_come_back() {
    // GIVEN agents in group A and group B and a group A operator
    let fx = ApiFixture::new();
    let group_a = fx.add_group("A");
    let group_b = fx.add_group("B");
    fx.add_user("a_op", "group_operator", &[group_a]);
    fx.add_agent("agent-a", true, &[group_a]);
    fx.add_agent("agent-b", true, &[group_b]);

    // WHEN they list agents and the agents' metrics
    let agents = fx.request("GET", "/api/agents", "a_op", None);

    // THEN they see agent-a only, with its group ids and revision
    assert_eq!(agents.status, 200);
    let list = agents.body.as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["agent_id"], "agent-a");
    assert_eq!(list[0]["group_ids"], json!([group_a]));
    assert_eq!(list[0]["config_revision"].as_str().unwrap().len(), 64);
}

#[test]
fn given_an_online_agent_when_set_interval_is_posted_then_it_is_stored_and_a_set_interval_command_is_queued() {
    // GIVEN an online agent
    let fx = admin_with_agent("a1");

    // WHEN its interval is set
    let res = post(&fx, "/api/agents/a1/set_interval", json!({ "interval_seconds": 45 }));

    // THEN the interval is stored and the command carries it
    assert_eq!(res.status, 200);
    assert_eq!(res.json(), json!({ "ok": true }));
    assert_eq!(fx.store.get_agent("a1").unwrap().unwrap().collection_interval, 45);
    let commands = queued(&fx);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].cmd.command_type, CommandType::SetInterval as u8);
    assert_eq!(
        thewatcher::proto::unpack::<SetIntervalArgs>(&commands[0].cmd.args).unwrap(),
        SetIntervalArgs { interval_seconds: 45 }
    );
    assert_eq!(commands[0].cmd.command_id.len(), 16);
}

#[test]
fn given_an_online_agent_when_set_process_limit_is_posted_then_it_is_stored_and_a_command_is_queued() {
    // GIVEN an online agent
    let fx = admin_with_agent("a1");

    // WHEN its process limit is set
    let res = post(&fx, "/api/agents/a1/set_process_limit", json!({ "limit": 12 }));

    // THEN the limit is stored and the command carries it
    assert_eq!(res.status, 200);
    assert_eq!(fx.store.get_agent("a1").unwrap().unwrap().process_limit, 12);
    let commands = queued(&fx);
    assert_eq!(
        thewatcher::proto::unpack::<SetProcessLimitArgs>(&commands[0].cmd.args).unwrap(),
        SetProcessLimitArgs { limit: 12 }
    );
}

#[test]
fn given_an_online_agent_when_it_is_paused_and_resumed_then_maintenance_follows_and_both_commands_are_queued() {
    // GIVEN an online agent
    let fx = admin_with_agent("a1");

    // WHEN it is paused
    let paused = post(&fx, "/api/agents/a1/pause", json!({}));

    // THEN it is in maintenance with the reason "command"
    assert_eq!(paused.status, 200);
    let agent = fx.store.get_agent("a1").unwrap().unwrap();
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "command");

    // WHEN it is resumed
    let resumed = post(&fx, "/api/agents/a1/resume", json!({}));

    // THEN maintenance is over and both commands were queued
    assert_eq!(resumed.status, 200);
    assert!(!fx.store.get_agent("a1").unwrap().unwrap().maintenance);
    let types: Vec<u8> = queued(&fx).iter().map(|command| command.cmd.command_type).collect();
    assert_eq!(types, vec![CommandType::Pause as u8, CommandType::Resume as u8]);
}

#[test]
fn given_an_offline_agent_when_maintenance_is_started_then_it_applies_at_once_without_a_pause_command() {
    // GIVEN an agent that cannot receive commands
    let fx = admin_with_agent("a1");
    fx.agents_reachable.store(false, std::sync::atomic::Ordering::SeqCst);

    // WHEN maintenance is started with a reason and an end
    let until = now_ms() + 60_000;
    let res = post(
        &fx,
        "/api/agents/a1/maintenance",
        json!({ "reason": "patching", "until_ms": until }),
    );

    // THEN it is stored and no command is queued (#54)
    assert_eq!(res.status, 200);
    let agent = fx.store.get_agent("a1").unwrap().unwrap();
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "patching");
    assert_eq!(agent.maintenance_until, until);
    assert!(queued(&fx).is_empty());
}

#[test]
fn given_an_online_agent_when_maintenance_is_started_then_a_pause_command_is_queued() {
    // GIVEN an online agent
    let fx = admin_with_agent("a1");

    // WHEN maintenance is started
    let res = post(&fx, "/api/agents/a1/maintenance", json!({}));

    // THEN a PAUSE command is queued
    assert_eq!(res.status, 200);
    let commands = queued(&fx);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].cmd.command_type, CommandType::Pause as u8);
}

#[test]
fn given_an_agent_when_the_description_and_runbook_are_set_then_both_are_stored() {
    // GIVEN an agent
    let fx = admin_with_agent("a1");

    // WHEN the description and runbook are posted
    let description = post(&fx, "/api/agents/a1/description", json!({ "description": "db host" }));
    let runbook = post(&fx, "/api/agents/a1/runbook", json!({ "markdown": "# steps" }));

    // THEN both are stored
    assert_eq!(description.status, 200);
    assert_eq!(runbook.status, 200);
    let agent = fx.store.get_agent("a1").unwrap().unwrap();
    assert_eq!(agent.description, "db host");
    assert_eq!(agent.runbook_markdown, "# steps");
}

#[test]
fn given_an_agent_when_a_description_is_over_4096_bytes_then_it_is_a_400() {
    // GIVEN an agent
    let fx = admin_with_agent("a1");

    // WHEN a description of 4097 bytes is posted
    let res = post(
        &fx,
        "/api/agents/a1/description",
        json!({ "description": "d".repeat(4097) }),
    );

    // THEN it is a 400
    assert_eq!(res.status, 400);
}

#[test]
fn given_an_agent_when_thresholds_are_posted_then_they_are_stored_and_unordered_ones_are_a_400() {
    // GIVEN an agent
    let fx = admin_with_agent("a1");
    let thresholds = |cpu: [f64; 3]| {
        let ordered =
            json!({ "warning_pct_of_avg": 110.0, "degraded_pct_of_avg": 130.0, "critical_pct_of_avg": 150.0 });
        json!({ "thresholds": {
            "cpu": { "warning_pct_of_avg": cpu[0], "degraded_pct_of_avg": cpu[1], "critical_pct_of_avg": cpu[2] },
            "memory": ordered, "disk": ordered, "network": ordered,
        } })
    };

    // WHEN ordered thresholds are posted
    let good = post(&fx, "/api/agents/a1/thresholds", thresholds([120.0, 140.0, 160.0]));
    // AND unordered ones
    let bad = post(&fx, "/api/agents/a1/thresholds", thresholds([140.0, 120.0, 160.0]));

    // THEN the first is stored and the second is a 400 naming the indicator
    assert_eq!(good.status, 200);
    assert_eq!(fx.store.get_agent("a1").unwrap().unwrap().cpu_warning_pct_of_avg, 120.0);
    assert_eq!(bad.status, 400);
    assert_eq!(
        bad.json(),
        json!({ "error": "cpu thresholds must be ordered warning < degraded < critical" })
    );
}

#[test]
fn given_a_global_operator_when_the_collector_save_changes_the_log_monitors_then_it_is_a_403_and_a_global_admin_may() {
    // GIVEN an agent with no log monitors and a global operator
    let fx = ApiFixture::new();
    fx.store.upsert_agent(&online_agent("a1")).unwrap();
    fx.add_user("admin", "global_admin", &[]);
    fx.add_user("g_op", "global_operator", &[]);
    let mut config = thewatcher::collector_config::CollectorConfig::default();
    config.logs.push(thewatcher::collector_config::LogMonitorConfig {
        path: "/var/log/syslog".to_string(),
        pattern: "error".to_string(),
        indicator_name: "syslog".to_string(),
        severity: "red".to_string(),
        ..Default::default()
    });
    let body = json!({
        "collection_interval": 30,
        "process_limit": 10,
        "collector_config": thewatcher_server::json::ToJson::to_json(&config),
    });

    // WHEN the operator and then the admin save it
    let operator = fx.request("POST", "/api/agents/a1/collector_config", "g_op", Some(&body));
    let admin = fx.request("POST", "/api/agents/a1/collector_config", "admin", Some(&body));

    // THEN the operator gets the 403 message and the admin's save is stored
    assert_eq!(operator.status, 403);
    assert_eq!(
        operator.body,
        json!({ "error": "log monitor paths can only be configured by a global admin" })
    );
    assert_eq!(admin.status, 200);
    assert_eq!(
        fx.store.get_agent("a1").unwrap().unwrap().collector_config.logs.len(),
        1
    );
}

#[test]
fn given_metrics_in_the_window_when_uptime_is_requested_then_the_percentage_is_samples_over_expected() {
    // GIVEN an agent first seen a day ago with a 60 s interval and 720 samples
    let fx = ApiFixture::new();
    let now = now_ms();
    let mut agent = online_agent("a1");
    agent.first_seen = now - 86_400_000;
    agent.collection_interval = 60;
    fx.store.upsert_agent(&agent).unwrap();
    let cbor = thewatcher::proto::pack(&thewatcher::metrics::SystemMetrics::default());
    for index in 0..720 {
        fx.store
            .insert_metrics(&MetricsRow {
                agent_id: "a1".to_string(),
                timestamp_ms: now - 1000 - index,
                metrics_cbor: cbor.clone(),
            })
            .unwrap();
    }
    let mut fx = fx;
    sign_in_default_admin(&mut fx);

    // WHEN uptime is requested for 7 days
    let res = support::api_agents::get(&fx, "/api/uptime/a1?days=7");

    // THEN the window starts at first_seen: 1440 samples expected, 720 seen, 50 percent
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body["agent_id"], "a1");
    assert_eq!(body["days"], 7);
    assert_eq!(body["actual_samples"], 720);
    let expected = body["expected_samples"].as_i64().unwrap();
    assert!((1439..=1441).contains(&expected), "{expected}");
    assert!((body["uptime_percent"].as_f64().unwrap() - 50.0).abs() < 0.5);
}

#[test]
fn given_status_history_and_log_matches_when_requested_then_they_are_listed_for_the_agent() {
    // GIVEN an agent with two status transitions and a log match
    let fx = admin_with_agent("a1");
    for (index, new) in ["yellow", "red"].into_iter().enumerate() {
        fx.store
            .insert_status_history(&StatusHistoryRow {
                id: 0,
                agent_id: "a1".to_string(),
                indicator: "cpu".to_string(),
                old_status: "green".to_string(),
                new_status: new.to_string(),
                message: "m".to_string(),
                created_at: 1000 + index as i64,
            })
            .unwrap();
    }
    fx.store
        .insert_log_match(&LogMatchRecord {
            agent_id: "a1".to_string(),
            indicator_name: "syslog".to_string(),
            path: "/var/log/syslog".to_string(),
            matched_line: "boom".to_string(),
            severity: "red".to_string(),
            created_at: 5,
            ..LogMatchRecord::default()
        })
        .unwrap();

    // WHEN history and log matches are requested
    let history = support::api_agents::get(&fx, "/api/agents/a1/history?limit=1");
    let matches = support::api_agents::get(&fx, "/api/agents/a1/log-matches");

    // THEN history honours the limit and matches carry their fields
    assert_eq!(history.status, 200);
    assert_eq!(history.json().as_array().unwrap().len(), 1);
    assert_eq!(matches.status, 200);
    assert_eq!(matches.json()[0]["matched_line"], "boom");
    assert_eq!(matches.json()[0]["indicator_name"], "syslog");
}

#[test]
fn given_a_pending_agent_when_a_global_viewer_lists_pending_enrollments_then_the_agent_is_rendered() {
    // GIVEN a pending agent
    let fx = ApiFixture::new();
    fx.add_user("global_viewer", "global_viewer", &[]);
    fx.add_agent("pending-host", false, &[]);

    // WHEN a global viewer lists pending enrollments
    let res = fx.request("GET", "/api/pending-enrollments", "global_viewer", None);

    // THEN the agent is rendered with its record fields
    assert_eq!(res.status, 200);
    assert_eq!(res.body[0]["agent_id"], "pending-host");
    assert_eq!(res.body[0]["approved"], false);
}

#[test]
fn given_a_signed_out_client_when_agent_routes_are_requested_then_each_is_401() {
    // GIVEN a server and no session
    let fx = ApiFixture::new();

    // WHEN agent routes are requested without a session
    // THEN each is 401
    for path in [
        "/api/agents",
        "/api/pending-enrollments",
        "/api/metrics",
        "/api/maintenance-windows",
    ] {
        assert_eq!(fx.request("GET", path, "", None).status, 401, "{path}");
    }
    assert_eq!(fx.request("POST", "/api/agents/a1/pause", "", None).status, 401);
}
