//! Collector-config API security tests (SEC-10). Port of
//! `integration_tests/server_collector_config_security_test.cpp`.
//!
//! A log-monitor path makes the agent read a local file and surface its
//! contents on the dashboard, so the server both validates entries strictly
//! and reserves log paths for global admins.

mod support;

use serde_json::{Value, json};
use support::api::HttpReply;
use support::server_fixture::{ServerFixture, find_agent};

const OPERATOR_PASSWORD: &str = "operator-password!";

fn collector_config_body(logs: Value, cpu_readings: i64) -> Value {
    json!({
        "collection_interval": 30,
        "process_limit": 5,
        "collector_config": { "logs": logs, "cpu_readings": cpu_readings },
    })
}

fn valid_log_entry() -> Value {
    json!({
        "path": "/var/log/app.log",
        "pattern": "ERROR",
        "indicator_name": "log:app",
        "severity": "red",
    })
}

fn running() -> ServerFixture {
    let mut fx = ServerFixture::default();
    fx.start_and_login();
    fx
}

/// POSTs a collector config carrying `logs` to the agent's collector_config endpoint.
fn post_collector_config(fx: &ServerFixture, agent_id: &str, logs: Value, cpu_readings: i64) -> HttpReply {
    fx.client
        .post_json(
            &format!("/api/agents/{agent_id}/collector_config"),
            &[],
            &collector_config_body(logs, cpu_readings).to_string(),
        )
        .expect("the API answers")
}

fn post_logs(fx: &ServerFixture, agent_id: &str, logs: Value) -> u16 {
    post_collector_config(fx, agent_id, logs, 1).status
}

/// Enrolls `agent_id` and approves it; it joins the global tenant, where the
/// operator below works.
fn enroll_and_approve_for_operator(fx: &ServerFixture, agent_id: &str) {
    assert!(fx.enroll_and_approve(agent_id, "collector-test-host"));
}

/// Creates an operator in the global tenant; leaves the admin session logged in.
fn create_operator(fx: &ServerFixture, login: &str) {
    let body = json!({
        "login": login,
        "password": OPERATOR_PASSWORD,
        "group": "operator",
    });
    let created = fx
        .client
        .post_json("/api/users", &[], &body.to_string())
        .expect("the API answers");
    assert_eq!(created.status, 200);
}

/// A server with an approved agent and an admin session.
fn with_approved_agent(agent_id: &str) -> ServerFixture {
    let fx = running();
    assert!(fx.enroll_and_approve(agent_id, "collector-test-host"));
    fx
}

// ── Validation and the admin restriction ─────────────────────────────────────

#[test]
fn given_an_approved_agent_when_the_admin_submits_a_valid_log_monitor_entry_then_it_is_accepted() {
    let fx = with_approved_agent("cfg-sec-agent");
    assert_eq!(post_logs(&fx, "cfg-sec-agent", json!([valid_log_entry()])), 200);
}

#[test]
fn given_an_approved_agent_when_the_admin_submits_an_invalid_log_severity_then_it_is_rejected_with_400() {
    let fx = with_approved_agent("cfg-sec-agent");
    let mut entry = valid_log_entry();
    entry["severity"] = json!("purple");
    assert_eq!(post_logs(&fx, "cfg-sec-agent", json!([entry])), 400);
}

#[test]
fn given_an_approved_agent_when_the_admin_names_a_log_monitor_after_a_built_in_indicator_then_it_is_rejected_with_400()
{
    let fx = with_approved_agent("cfg-sec-agent");

    // A log alert under a built-in name would be taken for that alert: one
    // called "Heartbeat" would stop the agent's offline alerts.
    for reserved in [
        "Heartbeat",
        "heartbeat",
        "cpu",
        "memory",
        "disk:/",
        "network:eth0",
        "process:nginx",
    ] {
        let mut entry = valid_log_entry();
        entry["indicator_name"] = json!(reserved);
        let reply = post_collector_config(&fx, "cfg-sec-agent", json!([entry]), 1);

        assert_eq!(reply.status, 400, "{reserved}");
        assert!(
            reply.text().contains("built-in indicator"),
            "{reserved}: {}",
            reply.text()
        );
    }
}

#[test]
fn given_an_approved_agent_when_the_admin_submits_an_oversized_log_pattern_then_it_is_rejected_with_400() {
    let fx = with_approved_agent("cfg-sec-agent");
    let mut entry = valid_log_entry();
    entry["pattern"] = json!("a".repeat(300));
    assert_eq!(post_logs(&fx, "cfg-sec-agent", json!([entry])), 400);
}

#[test]
fn given_an_approved_agent_when_the_admin_submits_patterns_that_backtrack_or_use_back_references_then_each_is_rejected_with_400_and_the_reason()
 {
    let fx = with_approved_agent("cfg-sec-agent");

    for bad in [
        "(a+)+$",
        "(a|aa)*c",
        r"(\w+\s?)*$",
        ".*.*.*z",
        r"(a)\1",
        "(.*)(.*)(.*)z",
        ".*x?.*z",
        "[[:alpha:]]+[[:alpha:]]+x",
    ] {
        // WHEN the admin submits the pattern
        let mut entry = valid_log_entry();
        entry["pattern"] = json!(bad);
        let reply = post_collector_config(&fx, "cfg-sec-agent", json!([entry]), 1);

        // THEN it is rejected with 400 and the reason (#169)
        assert_eq!(reply.status, 400, "{bad}");
        assert!(reply.text().contains("log pattern rejected"), "{bad}: {}", reply.text());
    }
}

#[test]
fn given_an_approved_agent_when_the_admin_submits_an_ordinary_pattern_with_two_wildcards_then_it_is_accepted() {
    let fx = with_approved_agent("cfg-sec-agent");
    let mut entry = valid_log_entry();
    entry["pattern"] = json!("ERROR.*disk.*full");
    assert_eq!(post_logs(&fx, "cfg-sec-agent", json!([entry])), 200);
}

// ── Journal and Event Log monitors ───────────────────────────────────────────

fn source_entry(source: &str, target: &str) -> Value {
    json!({
        "path": "",
        "pattern": "failed",
        "indicator_name": "log:src",
        "severity": "amber",
        "source": source,
        "target": target,
    })
}

#[test]
fn given_an_approved_agent_when_the_admin_submits_a_journal_and_an_event_log_monitor_then_both_are_accepted_and_stored()
{
    // GIVEN an approved agent
    let fx = with_approved_agent("cfg-sec-agent");

    // WHEN the admin submits a journal monitor and an Event Log monitor
    let logs = json!([
        source_entry("journal", "nginx.service"),
        source_entry("eventlog", "Microsoft-Windows-Sysmon/Operational")
    ]);
    let reply = post_collector_config(&fx, "cfg-sec-agent", logs, 1);

    // THEN they are accepted, with their source and target kept
    assert_eq!(reply.status, 200, "{}", reply.text());
    let agent = find_agent(&fx.client, "cfg-sec-agent").expect("the agent is listed");
    let stored = &agent["collector_config"]["logs"];
    assert_eq!(stored[0]["source"], "journal");
    assert_eq!(stored[0]["target"], "nginx.service");
    assert_eq!(stored[1]["source"], "eventlog");
    assert_eq!(stored[1]["target"], "Microsoft-Windows-Sysmon/Operational");
}

#[test]
fn given_an_approved_agent_when_the_admin_submits_log_monitors_that_misuse_source_path_or_target_then_each_is_rejected_with_the_reason()
 {
    let fx = with_approved_agent("cfg-sec-agent");
    let mut journal_with_path = source_entry("journal", "nginx.service");
    journal_with_path["path"] = json!("/var/log/syslog");
    let mut file_with_target = valid_log_entry();
    file_with_target["target"] = json!("System");

    let cases = [
        (source_entry("syslog", "x"), "log source must be"),
        (journal_with_path, "log path must be empty"),
        (file_with_target, "log target rejected"),
        (source_entry("journal", ""), "log target rejected"),
        (source_entry("journal", "../../etc/shadow"), "log target rejected"),
        (
            source_entry("eventlog", r"C:\Windows\System32\winevt\Logs\Security.evtx"),
            "log target rejected",
        ),
        (source_entry("eventlog", ""), "log target rejected"),
    ];
    for (entry, reason) in cases {
        // WHEN the admin submits the entry
        let reply = post_collector_config(&fx, "cfg-sec-agent", json!([entry.clone()]), 1);

        // THEN it is rejected with 400 and says why
        assert_eq!(reply.status, 400, "{entry}");
        assert!(reply.text().contains(reason), "{entry}: {}", reply.text());
    }
}

#[test]
fn given_an_operator_when_it_submits_a_journal_monitor_then_the_server_rejects_it_with_403() {
    // GIVEN a operator: a journal or Event Log monitor surfaces system
    // logs on the dashboard just as a file monitor does
    let fx = operator_session("cfg-sec-agent-2", "log_op@x.test");

    // WHEN / THEN it may not add one
    assert_eq!(
        post_logs(&fx, "cfg-sec-agent-2", json!([source_entry("journal", "sshd.service")])),
        403
    );
}

// ── Non-admin operators ──────────────────────────────────────────────────────

/// An approved agent and an operator, signed in.
fn operator_session(agent_id: &str, login: &str) -> ServerFixture {
    let mut fx = running();
    enroll_and_approve_for_operator(&fx, agent_id);
    create_operator(&fx, login);
    // Switch the HTTP session to the operator.
    assert!(fx.login_as(login, OPERATOR_PASSWORD));
    fx
}

#[test]
fn given_an_operator_when_it_submits_a_collector_config_that_includes_a_log_path_then_the_server_rejects_it_with_403() {
    let fx = operator_session("cfg-sec-agent-2", "log_op@x.test");
    assert_eq!(post_logs(&fx, "cfg-sec-agent-2", json!([valid_log_entry()])), 403);
}

#[test]
fn given_an_operator_when_it_submits_the_same_config_without_log_entries_then_the_other_collector_settings_are_accepted()
 {
    let fx = operator_session("cfg-sec-agent-2", "log_op@x.test");
    assert_eq!(post_logs(&fx, "cfg-sec-agent-2", json!([])), 200);
}

// ── Operators keep admin-set log monitors intact ─────────────────────────────

/// An agent whose admin-set collector config already has a log monitor, and a
/// operator; the admin session is still signed in.
fn agent_with_admin_log_monitor() -> ServerFixture {
    let fx = running();
    enroll_and_approve_for_operator(&fx, "cfg-sec-agent-3");
    assert_eq!(post_logs(&fx, "cfg-sec-agent-3", json!([valid_log_entry()])), 200);
    create_operator(&fx, "log_op3@x.test");
    fx
}

#[test]
fn given_an_admin_set_log_monitor_when_the_admin_changes_the_log_monitors_then_it_is_accepted() {
    let fx = agent_with_admin_log_monitor();
    let mut entry = valid_log_entry();
    entry["pattern"] = json!("FATAL");
    assert_eq!(post_logs(&fx, "cfg-sec-agent-3", json!([entry])), 200);
}

#[test]
fn given_an_admin_set_log_monitor_when_the_operator_resubmits_it_unchanged_with_another_setting_edited_then_it_is_accepted()
 {
    let mut fx = agent_with_admin_log_monitor();
    assert!(fx.login_as("log_op3@x.test", OPERATOR_PASSWORD));
    let reply = post_collector_config(&fx, "cfg-sec-agent-3", json!([valid_log_entry()]), 2);
    assert_eq!(reply.status, 200);
}

#[test]
fn given_an_admin_set_log_monitor_when_the_operator_sends_an_empty_log_list_to_wipe_the_monitors_then_it_is_rejected_with_403()
 {
    let mut fx = agent_with_admin_log_monitor();
    assert!(fx.login_as("log_op3@x.test", OPERATOR_PASSWORD));
    assert_eq!(post_logs(&fx, "cfg-sec-agent-3", json!([])), 403);
}

#[test]
fn given_an_admin_set_log_monitor_when_the_operator_changes_a_log_monitor_then_it_is_rejected_with_403() {
    let mut fx = agent_with_admin_log_monitor();
    assert!(fx.login_as("log_op3@x.test", OPERATOR_PASSWORD));
    let mut entry = valid_log_entry();
    entry["path"] = json!("/var/log/other.log");
    assert_eq!(post_logs(&fx, "cfg-sec-agent-3", json!([entry])), 403);
}

// ── Ranges ───────────────────────────────────────────────────────────────────

fn post_settings(fx: &ServerFixture, interval: i64, heartbeat: i64, process_limit: i64) -> u16 {
    let body = json!({
        "collection_interval": interval,
        "heartbeat_interval": heartbeat,
        "process_limit": process_limit,
        "collector_config": { "logs": [] },
    });
    fx.client
        .post_json("/api/agents/cfg-range-agent/collector_config", &[], &body.to_string())
        .expect("the API answers")
        .status
}

#[test]
fn given_an_approved_agent_when_the_settings_are_at_the_edges_of_their_ranges_then_they_are_accepted() {
    let fx = with_approved_agent("cfg-range-agent");
    assert_eq!(post_settings(&fx, 1, 1, 1), 200);
    assert_eq!(post_settings(&fx, 3600, 60, 1000), 200);
}

#[test]
fn given_an_approved_agent_when_an_interval_heartbeat_or_process_limit_is_out_of_range_then_each_is_rejected_with_400()
{
    let fx = with_approved_agent("cfg-range-agent");
    assert_eq!(post_settings(&fx, 3601, 5, 5), 400);
    assert_eq!(post_settings(&fx, 30, 0, 5), 400);
    assert_eq!(post_settings(&fx, 30, 61, 5), 400);
    assert_eq!(post_settings(&fx, 30, 5, 1001), 400);
    assert_eq!(post_settings(&fx, 0, 5, 5), 400);
}

#[test]
fn given_an_approved_agent_when_the_dedicated_interval_and_process_limit_endpoints_receive_out_of_range_values_then_both_are_rejected_with_400()
 {
    let fx = with_approved_agent("cfg-range-agent");

    let interval = fx
        .client
        .post_json(
            "/api/agents/cfg-range-agent/set_interval",
            &[],
            &json!({ "interval_seconds": 99999 }).to_string(),
        )
        .expect("the API answers");
    let limit = fx
        .client
        .post_json(
            "/api/agents/cfg-range-agent/set_process_limit",
            &[],
            &json!({ "limit": 5000 }).to_string(),
        )
        .expect("the API answers");

    assert_eq!(interval.status, 400);
    assert_eq!(limit.status, 400);
}
