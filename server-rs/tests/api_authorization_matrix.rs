//! Role x endpoint authorization matrix (issue #71; port of
//! `server_tests/api_authorization_matrix_test.cpp`).
//!
//! Every route registered by the API server is called once per role, and each
//! row states the status that role must get. The table IS the policy: it is
//! mirrored in docs/authorization.md. A new route needs a row here; a policy
//! change needs an edited row.
//!
//! Rules the table encodes (see docs/authorization.md):
//!   401  no session
//!   403  the role may never use the route, or the resource is outside the
//!        caller's groups (the API answers 403, not 404, for a resource that
//!        exists but is out of scope; 404 means the id does not exist)
//!   400  a valid request shape is not needed to prove a refusal, so rows send
//!        valid bodies and an allowed role sees the success status
//!
//! Each role runs against its own fresh server, so rows may consume the
//! resource they name (delete, approve, ...) without affecting other rows.

mod support;

use std::collections::BTreeMap;

use serde_json::{Value, json};
use support::api::{ApiFixture, now_ms};
use support::api_agents::collector_body;
use thewatcher_server::sodium;
use thewatcher_server::store::{AlertRecord, MaintenanceWindowRecord, RunbookRecord, SilenceRecord, ViewRecord};

const SUBJECT_PASSWORD: &str = "the-current-password";
const HOUR_MS: i64 = 3_600_000;

/// Column order of every expectation row: none, global admin, global operator,
/// global viewer, group admin, group operator, group viewer.
type Expect = [u16; 7];

struct Row {
    method: &'static str,
    /// May hold {placeholders}, see `World::expand`.
    path: &'static str,
    /// JSON text with placeholders, "COLLECTOR", "THRESHOLDS", or "" for no body.
    body: &'static str,
    expect: Expect,
}

const fn row(method: &'static str, path: &'static str, body: &'static str, expect: Expect) -> Row {
    Row {
        method,
        path,
        body,
        expect,
    }
}

// Shorthands for the rows below. Columns: none, global admin, global
// operator, global viewer, group admin, group operator, group viewer.
//   ANYONE      every logged-in role
//   OPERATORS   global admin/operator and group admin/operator
//   GLOBAL_OPS  global admin/operator
//   ADMIN       global admin only
const ANYONE: Expect = [401, 200, 200, 200, 200, 200, 200];
const OPERATORS: Expect = [401, 200, 200, 403, 200, 200, 403];
const GLOBAL_OPS: Expect = [401, 200, 200, 403, 403, 403, 403];
const GLOBAL_ANY: Expect = [401, 200, 200, 200, 403, 403, 403];
const ADMIN: Expect = [401, 200, 403, 403, 403, 403, 403];
const GLOBAL_READ: Expect = [401, 200, 200, 200, 403, 403, 403];
// Views are created with 201.
const CREATE_OPERATORS: Expect = [401, 201, 201, 403, 201, 201, 403];

#[rustfmt::skip]
const ROWS: &[Row] = &[
    // ── Session ───────────────────────────────────────────────────────────
    // Login and logout are public; an empty login body is a 400 for everyone.
    row("POST", "/api/login", r#"{}"#, [400, 400, 400, 400, 400, 400, 400]),
    row("GET", "/api/session", "", [401, 200, 200, 200, 200, 200, 200]),
    // ── Groups ────────────────────────────────────────────────────────────
    row("GET", "/api/groups", "", ANYONE),
    row("POST", "/api/groups", r#"{"name":"New group"}"#, [401, 200, 403, 403, 403, 403, 403]),
    // ── Users ─────────────────────────────────────────────────────────────
    row("GET", "/api/users", "", ANYONE),
    row("POST", "/api/users", r#"{"username":"newuser","password":"a-long-password","role":"group_viewer","group_ids":[{group_a}]}"#, [401, 200, 403, 403, 200, 403, 403]),
    row("PUT", "/api/users/{victim_disable}/disable", "", ADMIN),
    row("PUT", "/api/users/{victim_enable}/enable", "", ADMIN),
    row("DELETE", "/api/users/{victim_delete}", "", ADMIN),
    // Anyone may change their own password (proving the current one); only a global admin may change another
    // user's.
    row("PUT", "/api/users/{self}/password", r#"{"password":"another-long-password","current_password":"the-current-password"}"#, [401, 200, 200, 200, 200, 200, 200]),
    row("PUT", "/api/users/{victim_password}/password", r#"{"password":"another-long-password"}"#, ADMIN),
    // Permission before existence: only a global admin learns that an id is unknown (404).
    row("PUT", "/api/users/999999/password", r#"{"password":"another-long-password"}"#, [401, 404, 403, 403, 403, 403, 403]),
    // ── Alerts ────────────────────────────────────────────────────────────
    row("GET", "/api/alerts", "", ANYONE),
    row("GET", "/api/alerts/unacknowledged", "", ANYONE),
    row("POST", "/api/alerts/{alert_ack_a}/ack", r#"{}"#, OPERATORS),
    row("POST", "/api/alerts/{alert_ack_b}/ack", r#"{}"#, GLOBAL_OPS),
    row("POST", "/api/alerts/bulk-ack", r#"{"alert_ids":[{alert_bulk_ack}]}"#, OPERATORS),
    row("POST", "/api/alerts/bulk-archive", r#"{"alert_ids":[{alert_bulk_archive}]}"#, OPERATORS),
    row("DELETE", "/api/alerts/{alert_del_a}", "", OPERATORS),
    row("DELETE", "/api/alerts/{alert_del_b}", "", GLOBAL_OPS),
    // ── Enrollment ────────────────────────────────────────────────────────
    // Pending agents belong to no group yet, so only global roles see them;
    // only global operators and admins decide on them.
    row("GET", "/api/pending-enrollments", "", GLOBAL_ANY),
    row("POST", "/api/agents/pending-1/approve", r#"{"group_ids":[{group_a}]}"#, GLOBAL_OPS),
    row("POST", "/api/agents/pending-2/reject", "", GLOBAL_OPS),
    // A missing alert is a 404 (roles that may act), an out-of-scope one a 403.
    row("POST", "/api/alerts/999999/ack", r#"{}"#, [401, 404, 404, 403, 404, 404, 403]),
    row("DELETE", "/api/alerts/999999", "", [401, 404, 404, 403, 404, 404, 403]),
    // Reject needs a pending agent: unknown is 404, approved is 409 (global operators); others are refused first.
    row("POST", "/api/agents/ghost/reject", "", [401, 404, 404, 403, 403, 403, 403]),
    row("POST", "/api/agents/{agent_b}/reject", "", [401, 409, 409, 403, 403, 403, 403]),
    // ── Agents ────────────────────────────────────────────────────────────
    row("GET", "/api/agents", "", ANYONE),
    row("POST", "/api/agents/{agent_a}/groups", r#"{"group_ids":[{group_a}]}"#, GLOBAL_OPS),
    row("DELETE", "/api/agents/agent-del-a", "", [401, 200, 403, 403, 200, 403, 403]),
    row("DELETE", "/api/agents/agent-del-b", "", [401, 200, 403, 403, 403, 403, 403]),
    row("DELETE", "/api/agents/ghost-agent", "", [401, 404, 403, 403, 403, 403, 403]),
    row("GET", "/api/metrics", "", ANYONE),
    row("GET", "/api/metrics/{agent_a}", "", ANYONE),
    row("GET", "/api/metrics/{agent_b}", "", GLOBAL_READ),
    row("POST", "/api/agents/{agent_a}/command", r#"{"command_type":6}"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/command", r#"{"command_type":6}"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/set_interval", r#"{"interval_seconds":30}"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/set_interval", r#"{"interval_seconds":30}"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/set_process_limit", r#"{"limit":10}"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/set_process_limit", r#"{"limit":10}"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/thresholds", r#"THRESHOLDS"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/thresholds", r#"THRESHOLDS"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/collector_config", r#"COLLECTOR"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/collector_config", r#"COLLECTOR"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/maintenance", r#"{"reason":"patching"}"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/maintenance", r#"{"reason":"patching"}"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/pause", "", OPERATORS),
    row("POST", "/api/agents/{agent_b}/pause", "", GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/resume", "", OPERATORS),
    row("POST", "/api/agents/{agent_b}/resume", "", GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/restart_collectors", "", OPERATORS),
    row("POST", "/api/agents/{agent_b}/restart_collectors", "", GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/disconnect", "", OPERATORS),
    row("POST", "/api/agents/{agent_b}/disconnect", "", GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/get_status", "", OPERATORS),
    row("POST", "/api/agents/{agent_b}/get_status", "", GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/description", r#"{"description":"web"}"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/description", r#"{"description":"web"}"#, GLOBAL_OPS),
    row("POST", "/api/agents/{agent_a}/runbook", r#"{"markdown":"restart it"}"#, OPERATORS),
    row("POST", "/api/agents/{agent_b}/runbook", r#"{"markdown":"restart it"}"#, GLOBAL_OPS),
    row("GET", "/api/agents/{agent_a}/log-matches", "", ANYONE),
    row("GET", "/api/agents/{agent_b}/log-matches", "", GLOBAL_READ),
    row("GET", "/api/agents/{agent_a}/history", "", ANYONE),
    row("GET", "/api/agents/{agent_b}/history", "", GLOBAL_READ),
    row("GET", "/api/uptime/{agent_a}", "", ANYONE),
    row("GET", "/api/uptime/{agent_b}", "", GLOBAL_READ),
    // ── Maintenance windows ───────────────────────────────────────────────
    // Group users see all-agents ("*") windows read-only but only manage their agents'.
    row("GET", "/api/maintenance-windows", "", ANYONE),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"agent-a","start_ms":1,"end_ms":2}"#, OPERATORS),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"agent-b","start_ms":1,"end_ms":2}"#, GLOBAL_OPS),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"*","start_ms":1,"end_ms":2}"#, GLOBAL_OPS),
    row("DELETE", "/api/maintenance-windows/{mw_del_a}", "", OPERATORS),
    row("DELETE", "/api/maintenance-windows/{mw_del_b}", "", GLOBAL_OPS),
    row("DELETE", "/api/maintenance-windows/{mw_del_all}", "", GLOBAL_OPS),
    // ── Silences ──────────────────────────────────────────────────────────
    row("GET", "/api/silences", "", ANYONE),
    row("POST", "/api/silences", r#"{"agent_id":"agent-a","until_ms":4102444800000}"#, OPERATORS),
    row("POST", "/api/silences", r#"{"agent_id":"agent-b","until_ms":4102444800000}"#, GLOBAL_OPS),
    row("POST", "/api/silences", r#"{"agent_id":"*","until_ms":4102444800000}"#, GLOBAL_OPS),
    row("DELETE", "/api/silences/{silence_del_a}", "", OPERATORS),
    row("DELETE", "/api/silences/{silence_del_b}", "", GLOBAL_OPS),
    row("DELETE", "/api/silences/{silence_del_all}", "", GLOBAL_OPS),
    // ── Settings and reports ──────────────────────────────────────────────
    row("GET", "/api/settings", "", GLOBAL_OPS),
    row("PUT", "/api/settings", r#"{"offline_after_seconds":120}"#, GLOBAL_OPS),
    // Webhook URLs belong to admins: operators may save other keys but not these.
    row("PUT", "/api/settings", r#"{"webhook_url":"https://other.example/hook"}"#, [401, 200, 403, 403, 403, 403, 403]),
    row("PUT", "/api/settings", r#"{"reports_webhook_url":""}"#, [401, 200, 403, 403, 403, 403, 403]),
    row("POST", "/api/reports/send", "", GLOBAL_OPS),
    // ── Runbooks ──────────────────────────────────────────────────────────
    row("GET", "/api/runbooks", "", ANYONE),
    row("POST", "/api/runbooks", r#"{"status":"red","url":"https://runbooks.example/two"}"#, [401, 201, 403, 403, 403, 403, 403]),
    row("DELETE", "/api/runbooks/{runbook_del}", "", ADMIN),
    // ── Views ─────────────────────────────────────────────────────────────
    // Group users see public and own ungrouped views plus their groups' views;
    // they manage views of their own groups (any author) and views they own.
    row("GET", "/api/views", "", ANYONE),
    row("POST", "/api/views", r#"{"name":"new","group_id":{group_a}}"#, CREATE_OPERATORS),
    row("POST", "/api/views", r#"{"name":"new","group_id":0}"#, [401, 201, 201, 403, 400, 400, 403]),
    row("GET", "/api/views/{view_a}", "", ANYONE),
    row("GET", "/api/views/{view_b}", "", GLOBAL_READ),
    row("GET", "/api/views/{view_public}", "", ANYONE),
    row("GET", "/api/views/{view_private}", "", GLOBAL_READ),
    row("PUT", "/api/views/{view_put_a}", r#"{"name":"renamed"}"#, OPERATORS),
    row("PUT", "/api/views/{view_put_b}", r#"{"name":"renamed"}"#, GLOBAL_OPS),
    row("PUT", "/api/views/{view_put_public}", r#"{"name":"renamed"}"#, GLOBAL_OPS),
    row("DELETE", "/api/views/{view_del_a}", "", OPERATORS),
    row("DELETE", "/api/views/{view_del_b}", "", GLOBAL_OPS),
    row("DELETE", "/api/views/{view_del_public}", "", GLOBAL_OPS),
    // ── Logout ────────────────────────────────────────────────────────────
    // Last: it ends the session the rows above use.
    row("POST", "/api/logout", "", [200, 200, 200, 200, 200, 200, 200]),
];

/// The resources the rows refer to. "a" belongs to group A, which every
/// group-scoped test user is a member of; "b" belongs to group B, which none is.
#[derive(Default)]
struct World {
    names: BTreeMap<String, String>,
}

impl World {
    fn set(&mut self, key: &str, value: impl ToString) {
        self.names.insert(format!("{{{key}}}"), value.to_string());
    }

    fn expand(&self, text: &str) -> String {
        self.names.iter().fold(text.to_string(), |text, (placeholder, value)| {
            text.replace(placeholder, value)
        })
    }
}

fn make_alert(fx: &ApiFixture, agent_id: &str) -> i64 {
    fx.store
        .insert_alert(&AlertRecord {
            agent_id: agent_id.to_string(),
            indicator: "cpu".to_string(),
            new_status: "red".to_string(),
            message: "cpu high".to_string(),
            created_at: now_ms(),
            ..AlertRecord::default()
        })
        .expect("insert alert")
}

fn make_view(fx: &ApiFixture, name: &str, group_id: i64, is_public: bool) -> i64 {
    fx.store
        .create_view(&ViewRecord {
            name: name.to_string(),
            owner_user_id: fx.store.get_user_by_username("owner").unwrap().unwrap().user_id,
            group_id,
            is_public,
            created_at: now_ms(),
            ..ViewRecord::default()
        })
        .expect("create view")
}

fn make_window(fx: &ApiFixture, agent_id: &str) -> i64 {
    let start_ms = now_ms();
    fx.store
        .create_maintenance_window(&MaintenanceWindowRecord {
            agent_id: agent_id.to_string(),
            start_ms,
            end_ms: start_ms + HOUR_MS,
            ..MaintenanceWindowRecord::default()
        })
        .expect("create maintenance window")
}

fn make_silence(fx: &ApiFixture, agent_id: &str) -> i64 {
    let created_at = now_ms();
    fx.store
        .create_silence(&SilenceRecord {
            agent_id: agent_id.to_string(),
            indicator: "*".to_string(),
            created_at,
            until_ms: created_at + HOUR_MS,
            ..SilenceRecord::default()
        })
        .expect("create silence")
}

/// The group an agent-scoped placeholder suffix names: "_a", "_b", or none ("*" / ungrouped).
fn suffix_target(key: &str, in_a: &'static str, in_b: &'static str, other: &'static str) -> &'static str {
    if key.ends_with("_a") {
        in_a
    } else if key.ends_with("_b") {
        in_b
    } else {
        other
    }
}

/// Builds the groups, agents and other resources every row may name. `fx`
/// already holds the session user under test, added as "subject".
fn build_world(fx: &ApiFixture, group_a: i64, group_b: i64, self_id: i64) -> World {
    let mut w = World::default();
    w.set("group_a", group_a);
    w.set("group_b", group_b);
    w.set("self", self_id);

    // A stored webhook URL, so a request that clears or replaces it is a change.
    fx.store
        .set_setting("reports.webhook_url", "https://hooks.example/secret-token")
        .expect("set webhook");
    fx.add_agent("agent-a", true, &[group_a]);
    fx.add_agent("agent-b", true, &[group_b]);
    fx.add_agent("agent-del-a", true, &[group_a]);
    fx.add_agent("agent-del-b", true, &[group_b]);
    fx.add_agent("pending-1", false, &[]);
    fx.add_agent("pending-2", false, &[]);
    fx.add_agent("pending-3", false, &[]);
    w.set("agent_a", "agent-a");
    w.set("agent_b", "agent-b");

    w.set("alert_ack_a", make_alert(fx, "agent-a"));
    w.set("alert_ack_b", make_alert(fx, "agent-b"));
    w.set("alert_bulk_ack", make_alert(fx, "agent-a"));
    w.set("alert_bulk_archive", make_alert(fx, "agent-a"));
    w.set("alert_del_a", make_alert(fx, "agent-a"));
    w.set("alert_del_b", make_alert(fx, "agent-b"));

    fx.store
        .create_user("owner", "not-a-real-hash", "global_admin")
        .expect("create owner");
    w.set("view_a", make_view(fx, "in-a", group_a, false));
    w.set("view_b", make_view(fx, "in-b", group_b, false));
    w.set("view_public", make_view(fx, "public", 0, true));
    w.set("view_private", make_view(fx, "private", 0, false));
    for key in ["put_a", "put_b", "put_public", "del_a", "del_b", "del_public"] {
        let group = if key.ends_with("_a") {
            group_a
        } else if key.ends_with("_b") {
            group_b
        } else {
            0
        };
        w.set(
            &format!("view_{key}"),
            make_view(fx, key, group, key.ends_with("public")),
        );
    }

    for key in ["mw_del_a", "mw_del_b", "mw_del_all"] {
        w.set(key, make_window(fx, suffix_target(key, "agent-a", "agent-b", "*")));
    }
    for key in ["silence_del_a", "silence_del_b", "silence_del_all"] {
        w.set(key, make_silence(fx, suffix_target(key, "agent-a", "agent-b", "*")));
    }

    // Victims of the user-management rows, one per row.
    for key in ["victim_disable", "victim_enable", "victim_delete", "victim_password"] {
        let id = fx
            .store
            .create_user(key, "not-a-real-hash", "group_viewer")
            .expect("create victim");
        w.set(key, id);
    }

    let runbook_id = fx
        .store
        .create_runbook(&RunbookRecord {
            status: "red".to_string(),
            indicator: "*".to_string(),
            url: "https://runbooks.example/one".to_string(),
            ..RunbookRecord::default()
        })
        .expect("create runbook");
    w.set("runbook_del", runbook_id);
    w
}

/// A complete, valid thresholds payload (every indicator needs all three values).
fn thresholds_body() -> Value {
    let levels = json!({
        "warning_pct_of_avg": 125.0,
        "degraded_pct_of_avg": 150.0,
        "critical_pct_of_avg": 200.0,
    });
    json!({ "thresholds": { "cpu": levels, "memory": levels, "disk": levels, "network": levels } })
}

/// Calls every row as `stored_role` (empty: no session) and returns every
/// mismatch as "METHOD path (body) as role: expected X, got Y".
fn mismatches_for(label: &str, stored_role: &str, column: usize, group_scoped: bool) -> Vec<String> {
    let fx = ApiFixture::new();
    let group_a = fx.add_group("Group A");
    let group_b = fx.add_group("Group B");
    let subject = if stored_role.is_empty() { "" } else { "subject" };
    let mut self_id = 0;
    if !subject.is_empty() {
        let groups = if group_scoped { vec![group_a] } else { Vec::new() };
        let hash = sodium::hash_password(SUBJECT_PASSWORD).expect("hash the subject's password");
        self_id = fx.add_user_with_hash(subject, stored_role, &groups, &hash);
    }
    let world = build_world(&fx, group_a, group_b, self_id);

    let mut mismatches = Vec::new();
    for row in ROWS {
        let path = world.expand(row.path);
        let body_text = match row.body {
            "COLLECTOR" => collector_body(30, json!({})).to_string(),
            "THRESHOLDS" => thresholds_body().to_string(),
            other => world.expand(other),
        };
        let body: Option<Value> = if body_text.is_empty() {
            None
        } else {
            Some(serde_json::from_str(&body_text).expect("a row's body is valid JSON"))
        };

        let reply = fx.request(row.method, &path, subject, body.as_ref());

        let expected = row.expect[column];
        if reply.status != expected {
            mismatches.push(format!(
                "{} {path} ({body_text}) as {label}: expected {expected}, got {}",
                row.method, reply.status
            ));
        }
    }
    mismatches
}

#[test]
fn given_no_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and no session
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("no session", "", 0, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_global_admin_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for global admin
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("global admin", "global_admin", 1, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_global_operator_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for global operator
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("global operator", "global_operator", 2, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_global_viewer_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for global viewer
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("global viewer", "global_viewer", 3, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_group_admin_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for group admin
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("group admin", "group_admin", 4, true);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_group_operator_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for group operator
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("group operator", "group_operator", 5, true);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_group_viewer_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for group viewer
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("group viewer", "group_viewer", 6, true);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_legacy_admin_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for legacy admin
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("legacy admin", "admin", 1, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_legacy_operator_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for legacy operator
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("legacy operator", "operator", 2, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_legacy_viewer_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with two groups, agents in each, and a session for legacy viewer
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("legacy viewer", "viewer", 3, false);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
