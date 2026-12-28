//! Level x endpoint authorization matrix (issue #71; port of
//! `server_tests/api_authorization_matrix_test.cpp`, in the tenant model of
//! ADR-0018 and ADR-0019).
//!
//! Every route registered by the API server is called once per level (no
//! session, viewer, operator, admin), against a record of the caller's own
//! tenant and against one of another tenant. Each row states the status each
//! level must get. The table IS the policy: it is mirrored in
//! docs/authorization.md. A new route needs a row here; a policy change needs
//! an edited row.
//!
//! Rules the table encodes (see docs/authorization.md):
//!   401  no session
//!   403  the level may never use the route, or the record belongs to another
//!        tenant (the level is checked first, so a viewer gets 403 for a
//!        route that needs an operator whatever the record)
//!   404  the id does not exist (existence is checked before the tenant, so
//!        an unknown agent is a 404 for every level that may use the route),
//!        or the route is not there any more
//!   400  a valid request shape is not needed to prove a refusal, so rows send
//!        valid bodies and an allowed level sees the success status
//!
//! Each level runs against its own fresh server, so rows may consume the
//! record they name (delete, approve, ...) without affecting other rows. The
//! matrix runs for a caller of a tenant of its own and for a caller of the
//! global tenant (Control Panel and its retention settings belong to the
//! global tenant alone; every tenant has its own settings and reports).

mod support;

use std::collections::BTreeMap;

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level, now_ms};
use support::api_agents::collector_body;
use thewatcher_server::sodium;
use thewatcher_server::store::{AlertRecord, MaintenanceWindowRecord, RunbookRecord, SilenceRecord, ViewRecord};

const SUBJECT_PASSWORD: &str = "the-current-password";
const HOUR_MS: i64 = 3_600_000;

/// Column order of every expectation row: none, viewer, operator, admin.
type Expect = [u16; 4];

struct Row {
    method: &'static str,
    /// May hold {placeholders}, see `World::expand`.
    path: &'static str,
    /// JSON text with placeholders, "COLLECTOR", "THRESHOLDS", or "" for no body.
    body: &'static str,
    expect: Expect,
    /// A route of the global tenant alone: in any other tenant every signed-in
    /// level gets 403 whatever the row says.
    global_only: bool,
}

const fn row(method: &'static str, path: &'static str, body: &'static str, expect: Expect) -> Row {
    Row {
        method,
        path,
        body,
        expect,
        global_only: false,
    }
}

const fn global_row(method: &'static str, path: &'static str, body: &'static str, expect: Expect) -> Row {
    Row {
        method,
        path,
        body,
        expect,
        global_only: true,
    }
}

// Shorthands for the rows below. Columns: none, viewer, operator, admin.
//   ANYONE      every signed-in level
//   OPERATORS   operator and admin of the record's tenant
//   ADMIN       admin of the record's tenant
//   OTHER       a record of another tenant: refused for every level
//   NO_ROUTE    the route was removed: the router's 404, signed in or not
//   UNKNOWN_*   the id does not exist: 404 for a level allowed to use the route
const ANYONE: Expect = [401, 200, 200, 200];
const OPERATORS: Expect = [401, 403, 200, 200];
const ADMIN: Expect = [401, 403, 403, 200];
const OTHER: Expect = [401, 403, 403, 403];
const NO_ROUTE: Expect = [404, 404, 404, 404];
const UNKNOWN_READ: Expect = [401, 404, 404, 404];
const UNKNOWN_OPERATORS: Expect = [401, 403, 404, 404];
const UNKNOWN_ADMIN: Expect = [401, 403, 403, 404];
const CREATE_OPERATORS: Expect = [401, 403, 201, 201];
const CREATE_ADMIN: Expect = [401, 403, 403, 201];

#[rustfmt::skip]
const ROWS: &[Row] = &[
    // ── Session ───────────────────────────────────────────────────────────
    // Login and logout are public; an empty login body is a 400 for everyone.
    row("POST", "/api/login", r#"{}"#, [400, 400, 400, 400]),
    row("GET", "/api/session", "", [401, 200, 200, 200]),
    // ── Groups ────────────────────────────────────────────────────────────
    // A tenant has three groups that nobody creates; admins change who is in them.
    row("GET", "/api/groups", "", ANYONE),
    row("POST", "/api/groups", r#"{"name":"New group"}"#, NO_ROUTE),
    row("POST", "/api/groups/{group_own_operator}/members", r#"{"user_id":{member_add}}"#, ADMIN),
    row("POST", "/api/groups/{group_other_operator}/members", r#"{"user_id":{member_add}}"#, OTHER),
    row("POST", "/api/groups/{group_own_operator}/members", r#"{"user_id":{user_other}}"#, OTHER),
    row("POST", "/api/groups/999999/members", r#"{"user_id":{member_add}}"#, UNKNOWN_ADMIN),
    row("POST", "/api/groups/{group_own_operator}/members", r#"{"user_id":999999}"#, UNKNOWN_ADMIN),
    row("DELETE", "/api/groups/{group_own_operator}/members/{member_remove}", "", ADMIN),
    row("DELETE", "/api/groups/{group_other_operator}/members/{user_other}", "", OTHER),
    row("DELETE", "/api/groups/{group_own_operator}/members/{user_other}", "", OTHER),
    row("DELETE", "/api/groups/999999/members/{member_remove}", "", UNKNOWN_ADMIN),
    // ── Users ─────────────────────────────────────────────────────────────
    row("GET", "/api/users", "", ANYONE),
    row("POST", "/api/users", r#"{"login":"newuser@example.com","password":"a-long-password","group":"viewer"}"#, ADMIN),
    // A user's level is the groups' business now: there is no route that edits it.
    row("PUT", "/api/users/{victim_disable}", r#"{"group":"admin"}"#, NO_ROUTE),
    row("PUT", "/api/users/{victim_disable}/disable", "", ADMIN),
    row("PUT", "/api/users/{victim_enable}/enable", "", ADMIN),
    row("DELETE", "/api/users/{victim_delete}", "", ADMIN),
    row("PUT", "/api/users/{user_other}/disable", "", OTHER),
    row("PUT", "/api/users/{user_other}/enable", "", OTHER),
    row("DELETE", "/api/users/{user_other}", "", OTHER),
    row("PUT", "/api/users/999999/disable", "", UNKNOWN_ADMIN),
    row("PUT", "/api/users/999999/enable", "", UNKNOWN_ADMIN),
    row("DELETE", "/api/users/999999", "", UNKNOWN_ADMIN),
    // Anyone may change their own password (proving the current one); only an admin may change another
    // user's of their tenant.
    row("PUT", "/api/users/{self}/password", r#"{"password":"another-long-password","current_password":"the-current-password"}"#, [401, 200, 200, 200]),
    row("PUT", "/api/users/{victim_password}/password", r#"{"password":"another-long-password"}"#, ADMIN),
    row("PUT", "/api/users/{user_other}/password", r#"{"password":"another-long-password"}"#, OTHER),
    // Permission before existence: only an admin learns that an id is unknown (404).
    row("PUT", "/api/users/999999/password", r#"{"password":"another-long-password"}"#, UNKNOWN_ADMIN),
    // ── Alerts ────────────────────────────────────────────────────────────
    row("GET", "/api/alerts", "", ANYONE),
    row("GET", "/api/alerts/unacknowledged", "", ANYONE),
    row("POST", "/api/alerts/{alert_ack_own}/ack", r#"{}"#, OPERATORS),
    row("POST", "/api/alerts/{alert_ack_other}/ack", r#"{}"#, OTHER),
    row("POST", "/api/alerts/bulk-ack", r#"{"alert_ids":[{alert_bulk_ack}]}"#, OPERATORS),
    row("POST", "/api/alerts/bulk-archive", r#"{"alert_ids":[{alert_bulk_archive}]}"#, OPERATORS),
    // Another tenant's ids in a bulk request are skipped, not refused.
    row("POST", "/api/alerts/bulk-ack", r#"{"alert_ids":[{alert_del_other}]}"#, OPERATORS),
    row("POST", "/api/alerts/bulk-archive", r#"{"alert_ids":[{alert_del_other}]}"#, OPERATORS),
    row("DELETE", "/api/alerts/{alert_del_own}", "", OPERATORS),
    row("DELETE", "/api/alerts/{alert_del_other}", "", OTHER),
    row("POST", "/api/alerts/999999/ack", r#"{}"#, UNKNOWN_OPERATORS),
    row("DELETE", "/api/alerts/999999", "", UNKNOWN_OPERATORS),
    // ── Enrollment ────────────────────────────────────────────────────────
    // An agent enrolls into a tenant; operators of that tenant decide on it.
    row("GET", "/api/pending-enrollments", "", ANYONE),
    // Approval takes no body: one that is sent is ignored.
    row("POST", "/api/agents/{pending_own_1}/approve", "", OPERATORS),
    row("POST", "/api/agents/{pending_own_2}/approve", r#"{"group_ids":[1,2]}"#, OPERATORS),
    row("POST", "/api/agents/{pending_other_1}/approve", "", OTHER),
    row("POST", "/api/agents/{pending_own_3}/reject", "", OPERATORS),
    row("POST", "/api/agents/{pending_other_2}/reject", "", OTHER),
    // Reject needs a pending agent: unknown is 404, approved is 409 (operators); others are refused first.
    row("POST", "/api/agents/ghost/approve", "", UNKNOWN_OPERATORS),
    row("POST", "/api/agents/ghost/reject", "", UNKNOWN_OPERATORS),
    row("POST", "/api/agents/{agent_own}/reject", "", [401, 403, 409, 409]),
    row("POST", "/api/agents/{agent_other}/reject", "", OTHER),
    // ── Agents ────────────────────────────────────────────────────────────
    row("GET", "/api/agents", "", ANYONE),
    // An agent belongs to one tenant and has no groups of its own.
    row("POST", "/api/agents/{agent_own}/groups", r#"{"group_ids":[1]}"#, NO_ROUTE),
    row("DELETE", "/api/agents/{agent_del_own}", "", ADMIN),
    row("DELETE", "/api/agents/{agent_del_other}", "", OTHER),
    row("DELETE", "/api/agents/ghost-agent", "", UNKNOWN_ADMIN),
    row("GET", "/api/metrics", "", ANYONE),
    row("GET", "/api/metrics/{agent_own}", "", ANYONE),
    row("GET", "/api/metrics/{agent_other}", "", OTHER),
    row("GET", "/api/metrics/ghost-agent", "", UNKNOWN_READ),
    row("GET", "/api/metrics/{agent_own}/series", "", ANYONE),
    row("GET", "/api/metrics/{agent_other}/series", "", OTHER),
    row("GET", "/api/metrics/ghost-agent/series", "", UNKNOWN_READ),
    row("POST", "/api/agents/{agent_own}/command", r#"{"command_type":6}"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/command", r#"{"command_type":6}"#, OTHER),
    row("POST", "/api/agents/ghost-agent/command", r#"{"command_type":6}"#, UNKNOWN_OPERATORS),
    row("POST", "/api/agents/{agent_own}/set_interval", r#"{"interval_seconds":30}"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/set_interval", r#"{"interval_seconds":30}"#, OTHER),
    row("POST", "/api/agents/{agent_own}/set_process_limit", r#"{"limit":10}"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/set_process_limit", r#"{"limit":10}"#, OTHER),
    row("POST", "/api/agents/{agent_own}/thresholds", r#"THRESHOLDS"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/thresholds", r#"THRESHOLDS"#, OTHER),
    row("POST", "/api/agents/{agent_own}/collector_config", r#"COLLECTOR"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/collector_config", r#"COLLECTOR"#, OTHER),
    row("POST", "/api/agents/{agent_own}/maintenance", r#"{"reason":"patching"}"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/maintenance", r#"{"reason":"patching"}"#, OTHER),
    row("POST", "/api/agents/{agent_own}/pause", "", OPERATORS),
    row("POST", "/api/agents/{agent_other}/pause", "", OTHER),
    row("POST", "/api/agents/{agent_own}/resume", "", OPERATORS),
    row("POST", "/api/agents/{agent_other}/resume", "", OTHER),
    row("POST", "/api/agents/{agent_own}/restart_collectors", "", OPERATORS),
    row("POST", "/api/agents/{agent_other}/restart_collectors", "", OTHER),
    row("POST", "/api/agents/{agent_own}/disconnect", "", OPERATORS),
    row("POST", "/api/agents/{agent_other}/disconnect", "", OTHER),
    row("POST", "/api/agents/{agent_own}/get_status", "", OPERATORS),
    row("POST", "/api/agents/{agent_other}/get_status", "", OTHER),
    row("POST", "/api/agents/{agent_own}/description", r#"{"description":"web"}"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/description", r#"{"description":"web"}"#, OTHER),
    row("POST", "/api/agents/{agent_own}/runbook", r#"{"markdown":"restart it"}"#, OPERATORS),
    row("POST", "/api/agents/{agent_other}/runbook", r#"{"markdown":"restart it"}"#, OTHER),
    row("GET", "/api/agents/{agent_own}/log-matches", "", ANYONE),
    row("GET", "/api/agents/{agent_other}/log-matches", "", OTHER),
    row("GET", "/api/agents/{agent_own}/history", "", ANYONE),
    row("GET", "/api/agents/{agent_other}/history", "", OTHER),
    row("GET", "/api/agents/ghost-agent/history", "", UNKNOWN_READ),
    row("GET", "/api/uptime/{agent_own}", "", ANYONE),
    row("GET", "/api/uptime/{agent_other}", "", OTHER),
    // ── Maintenance windows ───────────────────────────────────────────────
    // '*' means every agent of the caller's tenant, and operators may use it.
    row("GET", "/api/maintenance-windows", "", ANYONE),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"{agent_own}","start_ms":1,"end_ms":2}"#, OPERATORS),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"{agent_other}","start_ms":1,"end_ms":2}"#, OTHER),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"*","start_ms":1,"end_ms":2}"#, OPERATORS),
    row("POST", "/api/maintenance-windows", r#"{"agent_id":"ghost-agent","start_ms":1,"end_ms":2}"#, UNKNOWN_OPERATORS),
    row("DELETE", "/api/maintenance-windows/{mw_del_own}", "", OPERATORS),
    row("DELETE", "/api/maintenance-windows/{mw_del_all}", "", OPERATORS),
    row("DELETE", "/api/maintenance-windows/{mw_del_other}", "", OTHER),
    row("DELETE", "/api/maintenance-windows/{mw_del_other_all}", "", OTHER),
    row("DELETE", "/api/maintenance-windows/999999", "", UNKNOWN_OPERATORS),
    // ── Silences ──────────────────────────────────────────────────────────
    row("GET", "/api/silences", "", ANYONE),
    row("GET", "/api/indicators", "", ANYONE),
    row("POST", "/api/silences", r#"{"agent_id":"{agent_own}","until_ms":4102444800000}"#, OPERATORS),
    row("POST", "/api/silences", r#"{"agent_id":"{agent_other}","until_ms":4102444800000}"#, OTHER),
    row("POST", "/api/silences", r#"{"agent_id":"*","until_ms":4102444800000}"#, OPERATORS),
    row("POST", "/api/silences", r#"{"agent_id":"ghost-agent","until_ms":4102444800000}"#, UNKNOWN_OPERATORS),
    row("DELETE", "/api/silences/{silence_del_own}", "", OPERATORS),
    row("DELETE", "/api/silences/{silence_del_all}", "", OPERATORS),
    row("DELETE", "/api/silences/{silence_del_other}", "", OTHER),
    row("DELETE", "/api/silences/{silence_del_other_all}", "", OTHER),
    row("DELETE", "/api/silences/999999", "", UNKNOWN_OPERATORS),
    // ── Settings and reports ──────────────────────────────────────────────
    // The acting tenant's (ADR-0018): its operators and admins.
    row("GET", "/api/settings", "", OPERATORS),
    row("PUT", "/api/settings", r#"{"offline_after_seconds":120}"#, OPERATORS),
    // Webhook URLs belong to admins: operators may save other keys but not these.
    row("PUT", "/api/settings", r#"{"webhook_url":"http://other.example/hook"}"#, ADMIN),
    row("PUT", "/api/settings", r#"{"reports_webhook_url":""}"#, ADMIN),
    row("POST", "/api/reports/send", "", OPERATORS),
    // ── Runbooks ──────────────────────────────────────────────────────────
    // A generic runbook (no agent) covers the whole tenant and needs an admin; an agent's needs an operator.
    row("GET", "/api/runbooks", "", ANYONE),
    row("POST", "/api/runbooks", r#"{"status":"red","url":"https://runbooks.example/two"}"#, CREATE_ADMIN),
    row("POST", "/api/runbooks", r#"{"agent_id":"{agent_own}","status":"red","url":"https://runbooks.example/two"}"#, CREATE_OPERATORS),
    row("POST", "/api/runbooks", r#"{"agent_id":"{agent_other}","status":"red","url":"https://runbooks.example/two"}"#, OTHER),
    row("POST", "/api/runbooks", r#"{"agent_id":"ghost-agent","status":"red","url":"https://runbooks.example/two"}"#, UNKNOWN_OPERATORS),
    row("DELETE", "/api/runbooks/{runbook_del}", "", ADMIN),
    row("DELETE", "/api/runbooks/{runbook_del_agent}", "", OPERATORS),
    row("DELETE", "/api/runbooks/{runbook_del_other}", "", OTHER),
    row("DELETE", "/api/runbooks/{runbook_del_other_agent}", "", OTHER),
    row("DELETE", "/api/runbooks/999999", "", UNKNOWN_OPERATORS),
    // ── Views ─────────────────────────────────────────────────────────────
    // A view is visible to its owner, and to the whole tenant when public;
    // its owner changes it, and so does an operator when it is public.
    row("GET", "/api/views", "", ANYONE),
    row("POST", "/api/views", r#"{"name":"new"}"#, CREATE_OPERATORS),
    row("POST", "/api/views", r#"{"name":"new","agent_ids":["{agent_own}"]}"#, CREATE_OPERATORS),
    // A view may only name the tenant's agents: another tenant's is a 400, an unknown one a 404.
    row("POST", "/api/views", r#"{"name":"new","agent_ids":["{agent_other}"]}"#, [401, 403, 400, 400]),
    row("POST", "/api/views", r#"{"name":"new","agent_ids":["ghost-agent"]}"#, UNKNOWN_OPERATORS),
    row("GET", "/api/views/{view_mine}", "", ANYONE),
    row("GET", "/api/views/{view_public}", "", ANYONE),
    row("GET", "/api/views/{view_private}", "", OTHER),
    row("GET", "/api/views/{view_other_public}", "", OTHER),
    row("GET", "/api/views/999999", "", UNKNOWN_READ),
    row("PUT", "/api/views/{view_put_mine}", r#"{"name":"renamed"}"#, ANYONE),
    row("PUT", "/api/views/{view_put_mine_public}", r#"{"name":"renamed"}"#, ANYONE),
    row("PUT", "/api/views/{view_publish_mine}", r#"{"is_public":true}"#, OPERATORS),
    row("PUT", "/api/views/{view_put_public}", r#"{"name":"renamed"}"#, OPERATORS),
    row("PUT", "/api/views/{view_put_private}", r#"{"name":"renamed"}"#, OTHER),
    row("PUT", "/api/views/{view_other_public}", r#"{"name":"renamed"}"#, OTHER),
    row("PUT", "/api/views/999999", r#"{"name":"renamed"}"#, UNKNOWN_READ),
    row("DELETE", "/api/views/{view_del_mine}", "", ANYONE),
    row("DELETE", "/api/views/{view_del_mine_public}", "", ANYONE),
    row("DELETE", "/api/views/{view_del_public}", "", OPERATORS),
    row("DELETE", "/api/views/{view_del_private}", "", OTHER),
    row("DELETE", "/api/views/{view_other_public}", "", OTHER),
    row("DELETE", "/api/views/999999", "", UNKNOWN_READ),
    // ── Enrollment token ──────────────────────────────────────────────────
    // The acting tenant's own token (ADR-0021): its admins read and replace it.
    row("GET", "/api/enrollment-token", "", ADMIN),
    row("POST", "/api/enrollment-token", "", ADMIN),
    // ── Tenants and Control Panel ─────────────────────────────────────────
    // Everyone reads the tenants they may view; only the global tenant's admins,
    // acting in it, change tenants or read every agent and user on the server.
    row("GET", "/api/tenants", "", ANYONE),
    global_row("POST", "/api/tenants", r#"{"name":"New tenant","admin_login":"first-admin@example.com"}"#, CREATE_ADMIN),
    global_row("PUT", "/api/tenants/{tenant_other}", r#"{"name":"Renamed tenant"}"#, ADMIN),
    global_row("PUT", "/api/tenants/999999", r#"{"name":"Ghost tenant"}"#, UNKNOWN_ADMIN),
    global_row("POST", "/api/tenants/{tenant_other}/suspend", "", ADMIN),
    global_row("POST", "/api/tenants/{tenant_other}/resume", "", ADMIN),
    global_row("POST", "/api/tenants/999999/suspend", "", UNKNOWN_ADMIN),
    global_row("POST", "/api/tenants/999999/resume", "", UNKNOWN_ADMIN),
    // The global tenant is never suspended or deleted.
    global_row("POST", "/api/tenants/{tenant_global}/suspend", "", [401, 403, 403, 409]),
    global_row("DELETE", "/api/tenants/{tenant_global}", "", [401, 403, 403, 409]),
    // Only a suspended tenant with no agents is deleted.
    global_row("DELETE", "/api/tenants/{tenant_other}", "", [401, 403, 403, 409]),
    global_row("DELETE", "/api/tenants/{tenant_spare}", "", ADMIN),
    global_row("DELETE", "/api/tenants/999999", "", UNKNOWN_ADMIN),
    global_row("GET", "/api/control/agents", "", ADMIN),
    global_row("GET", "/api/control/users", "", ADMIN),
    // The server's retention periods, in Control Panel.
    global_row("GET", "/api/control/settings", "", ADMIN),
    global_row("PUT", "/api/control/settings", r#"{"metrics_retention_days":7}"#, ADMIN),
    // ── Logout ────────────────────────────────────────────────────────────
    // Last: it ends the session the rows above use.
    row("POST", "/api/logout", "", [200, 200, 200, 200]),
];

/// The resources the rows refer to. "own" belongs to the caller's tenant,
/// "other" to a third one.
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

fn make_view(fx: &ApiFixture, name: &str, tenant_id: i64, owner_id: i64, is_public: bool) -> i64 {
    fx.store
        .create_view(&ViewRecord {
            tenant_id,
            name: name.to_string(),
            owner_user_id: owner_id,
            is_public,
            created_at: now_ms(),
            ..ViewRecord::default()
        })
        .expect("create view")
}

fn make_window(fx: &ApiFixture, tenant_id: i64, agent_id: &str) -> i64 {
    let start_ms = now_ms();
    fx.store
        .create_maintenance_window(&MaintenanceWindowRecord {
            tenant_id,
            agent_id: agent_id.to_string(),
            start_ms,
            end_ms: start_ms + HOUR_MS,
            ..MaintenanceWindowRecord::default()
        })
        .expect("create maintenance window")
}

fn make_silence(fx: &ApiFixture, tenant_id: i64, agent_id: &str) -> i64 {
    let created_at = now_ms();
    fx.store
        .create_silence(&SilenceRecord {
            tenant_id,
            agent_id: agent_id.to_string(),
            indicator: "*".to_string(),
            created_at,
            until_ms: created_at + HOUR_MS,
            ..SilenceRecord::default()
        })
        .expect("create silence")
}

fn make_runbook(fx: &ApiFixture, tenant_id: i64, agent_id: &str) -> i64 {
    fx.store
        .create_runbook(&RunbookRecord {
            tenant_id,
            agent_id: agent_id.to_string(),
            status: "red".to_string(),
            indicator: "*".to_string(),
            url: "https://runbooks.example/one".to_string(),
            ..RunbookRecord::default()
        })
        .expect("create runbook")
}

/// Builds the groups, agents and other resources every row may name, in the
/// caller's tenant `own` and another tenant `other`. `fx` already holds the
/// session user under test, added as "subject" in `own`.
fn build_world(fx: &ApiFixture, own: i64, other: i64, self_id: i64) -> World {
    let mut w = World::default();
    w.set("self", self_id);
    w.set("group_own_operator", fx.group_id(own, Level::Operator));
    w.set("group_other_operator", fx.group_id(other, Level::Operator));

    // A stored webhook URL in each tenant, so a request that clears or
    // replaces it is a change. It is https://, which the server never sends
    // to, so the report row makes no request.
    for tenant in [own, other] {
        fx.store
            .set_tenant_settings(tenant, &[("reports.webhook_url", "https://hooks.example/secret-token")])
            .expect("set webhook");
    }
    for (tenant, side) in [(own, "own"), (other, "other")] {
        fx.add_agent_in(tenant, &format!("agent-{side}"), true);
        fx.add_agent_in(tenant, &format!("agent-del-{side}"), true);
        w.set(&format!("agent_{side}"), format!("agent-{side}"));
        w.set(&format!("agent_del_{side}"), format!("agent-del-{side}"));
        for number in 1..=3 {
            let id = format!("pending-{side}-{number}");
            fx.add_agent_in(tenant, &id, false);
            w.set(&format!("pending_{side}_{number}"), id);
        }
    }

    w.set("alert_ack_own", make_alert(fx, "agent-own"));
    w.set("alert_ack_other", make_alert(fx, "agent-other"));
    w.set("alert_bulk_ack", make_alert(fx, "agent-own"));
    w.set("alert_bulk_archive", make_alert(fx, "agent-own"));
    w.set("alert_del_own", make_alert(fx, "agent-own"));
    w.set("alert_del_other", make_alert(fx, "agent-other"));

    // Views of a user other than the caller, in each tenant; "mine" ones belong to the caller.
    let owner_own = fx.add_user_in(own, "owner-own", Level::Admin);
    let owner_other = fx.add_user_in(other, "owner-other", Level::Admin);
    w.set("view_public", make_view(fx, "public", own, owner_own, true));
    w.set("view_private", make_view(fx, "private", own, owner_own, false));
    w.set(
        "view_other_public",
        make_view(fx, "other-public", other, owner_other, true),
    );
    w.set("view_mine", make_view(fx, "mine", own, self_id, false));
    w.set("view_put_mine", make_view(fx, "put_mine", own, self_id, false));
    w.set(
        "view_put_mine_public",
        make_view(fx, "put_mine_public", own, self_id, true),
    );
    w.set("view_publish_mine", make_view(fx, "publish_mine", own, self_id, false));
    w.set("view_put_public", make_view(fx, "put_public", own, owner_own, true));
    w.set("view_put_private", make_view(fx, "put_private", own, owner_own, false));
    w.set("view_del_mine", make_view(fx, "del_mine", own, self_id, false));
    w.set(
        "view_del_mine_public",
        make_view(fx, "del_mine_public", own, self_id, true),
    );
    w.set("view_del_public", make_view(fx, "del_public", own, owner_own, true));
    w.set("view_del_private", make_view(fx, "del_private", own, owner_own, false));

    w.set("mw_del_own", make_window(fx, own, "agent-own"));
    w.set("mw_del_all", make_window(fx, own, "*"));
    w.set("mw_del_other", make_window(fx, other, "agent-other"));
    w.set("mw_del_other_all", make_window(fx, other, "*"));
    w.set("silence_del_own", make_silence(fx, own, "agent-own"));
    w.set("silence_del_all", make_silence(fx, own, "*"));
    w.set("silence_del_other", make_silence(fx, other, "agent-other"));
    w.set("silence_del_other_all", make_silence(fx, other, "*"));

    // Victims of the user-management rows, one per row, and users to move between groups.
    for key in ["victim_disable", "victim_enable", "victim_delete", "victim_password"] {
        let id = fx
            .store
            .create_user(own, key, "not-a-real-hash", Level::Viewer)
            .expect("create victim")
            .expect("a login not yet taken");
        w.set(key, id);
    }
    w.set("tenant_global", GLOBAL_TENANT_ID);
    w.set("tenant_other", other);
    // A suspended tenant with a user and no agents: one that can be deleted.
    let spare = fx.add_tenant("Spare tenant");
    fx.add_user_in(spare, "spare-admin", Level::Admin);
    assert_eq!(
        fx.store
            .set_tenant_suspended(spare, true)
            .expect("suspend the spare tenant"),
        1
    );
    w.set("tenant_spare", spare);
    w.set("member_add", fx.add_user_in(own, "member-add", Level::Viewer));
    w.set("member_remove", fx.add_user_in(own, "member-remove", Level::Operator));
    w.set("user_other", fx.add_user_in(other, "user-other", Level::Operator));

    w.set("runbook_del", make_runbook(fx, own, ""));
    w.set("runbook_del_agent", make_runbook(fx, own, "agent-own"));
    w.set("runbook_del_other", make_runbook(fx, other, ""));
    w.set("runbook_del_other_agent", make_runbook(fx, other, "agent-other"));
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

/// Where the session user lives, and which tenant its requests act in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Home {
    /// A user of a tenant of its own, acting in it.
    Tenant,
    /// A user of the global tenant, acting in it; the world's records are the
    /// global tenant's.
    Global,
    /// A user of the global tenant acting in another tenant through the tenant
    /// header (ADR-0018): it must get what that tenant's own users get.
    GlobalViewingTenant,
}

/// Calls every row as a user of `level` (`None`: no session) living as `home`
/// says, and returns every mismatch as "METHOD path (body) as label: expected
/// X, got Y".
fn mismatches_for(label: &str, level: Option<Level>, column: usize, home: Home) -> Vec<String> {
    let fx = ApiFixture::new();
    let own = if home == Home::Global {
        GLOBAL_TENANT_ID
    } else {
        fx.add_tenant("Own tenant")
    };
    let other = fx.add_tenant("Other tenant");
    let subject = if level.is_some() { "subject" } else { "" };
    let mut self_id = 0;
    if let Some(level) = level {
        let hash = sodium::hash_password(SUBJECT_PASSWORD).expect("hash the subject's password");
        let lives_in = if home == Home::Tenant { own } else { GLOBAL_TENANT_ID };
        self_id = fx.add_user_with_hash_in(lives_in, subject, level, &hash);
    }
    let in_global_tenant = home == Home::Global;
    let world = build_world(&fx, own, other, self_id);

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

        let reply = if home == Home::GlobalViewingTenant {
            fx.request_in(own, row.method, &path, subject, body.as_ref())
        } else {
            fx.request(row.method, &path, subject, body.as_ref())
        };

        let expected = if row.global_only && !in_global_tenant && column > 0 {
            403
        } else {
            row.expect[column]
        };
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
    // GIVEN a server with two tenants, agents in each, and no session
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("no session", None, 0, Home::Tenant);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_tenant_viewer_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with another tenant and a viewer of a tenant of its own
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("tenant viewer", Some(Level::Viewer), 1, Home::Tenant);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_tenant_operator_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with another tenant and an operator of a tenant of its own
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("tenant operator", Some(Level::Operator), 2, Home::Tenant);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_tenant_admin_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with another tenant and an admin of a tenant of its own
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("tenant admin", Some(Level::Admin), 3, Home::Tenant);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_global_viewer_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with another tenant and a viewer of the global tenant, which holds the same records
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("global viewer", Some(Level::Viewer), 1, Home::Global);

    // THEN the status matches the policy table
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_global_operator_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with another tenant and an operator of the global tenant
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("global operator", Some(Level::Operator), 2, Home::Global);

    // THEN the status matches the policy table, settings and reports included
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_global_admin_session_when_every_route_is_called_then_each_answers_the_documented_status() {
    // GIVEN a server with another tenant and an admin of the global tenant
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for("global admin", Some(Level::Admin), 3, Home::Global);

    // THEN the status matches the policy table, settings and reports included
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_global_viewer_acting_in_a_tenant_when_every_route_is_called_then_each_answers_as_for_that_tenants_viewer() {
    // GIVEN a global viewer who names another tenant in the tenant header
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for(
        "global viewer in a tenant",
        Some(Level::Viewer),
        1,
        Home::GlobalViewingTenant,
    );

    // THEN each answers as it does for that tenant's own viewer
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_global_operator_acting_in_a_tenant_when_every_route_is_called_then_each_answers_as_for_that_tenants_operator()
 {
    // GIVEN a global operator who names another tenant in the tenant header
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for(
        "global operator in a tenant",
        Some(Level::Operator),
        2,
        Home::GlobalViewingTenant,
    );

    // THEN each answers as it does for that tenant's own operator
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn given_a_global_admin_acting_in_a_tenant_when_every_route_is_called_then_each_answers_as_for_that_tenants_admin() {
    // GIVEN a global admin who names another tenant in the tenant header
    // WHEN each route is called with a valid request
    let mismatches = mismatches_for(
        "global admin in a tenant",
        Some(Level::Admin),
        3,
        Home::GlobalViewingTenant,
    );

    // THEN each answers as it does for that tenant's own admin
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// What is the user's own answers whatever tenant the request names
/// (ADR-0018): its session and its own password.
const SELF_SERVICE: [(&str, &str); 2] = [("GET", "/api/session"), ("PUT", "/api/users/{self}/password")];

#[test]
fn given_a_tenant_admin_naming_another_tenant_when_every_route_is_called_then_only_its_own_session_and_password_answer()
{
    // GIVEN an admin of a tenant who names another tenant in the tenant header
    let fx = ApiFixture::new();
    let own = fx.add_tenant("Own tenant");
    let other = fx.add_tenant("Other tenant");
    let hash = sodium::hash_password(SUBJECT_PASSWORD).expect("hash the subject's password");
    let self_id = fx.add_user_with_hash_in(own, "subject", Level::Admin, &hash);
    let world = build_world(&fx, own, other, self_id);

    // WHEN each route is called with a valid request
    let mut mismatches = Vec::new();
    for row in ROWS {
        // Routes that answer without a session do not read the header.
        if row.expect[0] != 401 {
            continue;
        }
        let path = world.expand(row.path);
        let body_text = match row.body {
            "COLLECTOR" => collector_body(30, json!({})).to_string(),
            "THRESHOLDS" => thresholds_body().to_string(),
            other => world.expand(other),
        };
        let body: Option<Value> =
            (!body_text.is_empty()).then(|| serde_json::from_str(&body_text).expect("valid JSON"));
        let reply = fx.request_in(other, row.method, &path, "subject", body.as_ref());

        // THEN every route that needs a session refuses it with 403, but the user's own session and password,
        // which do not read the header
        let expected = if SELF_SERVICE.contains(&(row.method, row.path)) {
            200
        } else {
            403
        };
        if reply.status != expected {
            mismatches.push(format!(
                "{} {path}: expected {expected}, got {}",
                row.method, reply.status
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}
