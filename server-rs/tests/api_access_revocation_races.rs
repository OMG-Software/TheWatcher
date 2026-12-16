//! Every route that checks the caller's access and then writes takes the API's
//! change lock and checks that access again under it (PR #203 review). Each
//! test holds the lock, sends the request (which must wait for it), revokes
//! the caller's access, releases the lock and checks that the request was
//! refused and wrote nothing: a write on access revoked while it waited.
//!
//! Access is revoked by taking the caller out of its level's group (the
//! level is read with the session on every request) or by disabling the
//! caller. An agent never changes tenant, so the old case of an agent moved
//! out of the caller's groups has no equivalent.

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, HttpClient, Level, now_ms};
use support::api_agents::{online_agent, stored_agent};
use support::background_call::BackgroundCall;
use thewatcher_server::store::{
    AgentRecord, AlertRecord, MaintenanceWindowRecord, RunbookRecord, SilenceRecord, Store,
};

/// How long a request is given to show that it waits for the change lock.
const WINDOW: Duration = Duration::from_millis(300);

/// A fixture with an operator `op` of a tenant `tenant`, who reaches the
/// connected agent `busy` of that tenant, a global operator `gop` and a global
/// admin `gadmin`.
struct Revocation {
    fx: ApiFixture,
    tenant: i64,
    operator: i64,
    global_operator: i64,
    global_admin: i64,
}

impl Revocation {
    fn new() -> Self {
        let fx = ApiFixture::new();
        let tenant = fx.add_tenant("t");
        let operator = fx.add_user_in(tenant, "op", Level::Operator);
        let global_operator = fx.add_user("gop", Level::Operator);
        let global_admin = fx.add_user("gadmin", Level::Admin);
        fx.store
            .upsert_agent(&AgentRecord {
                tenant_id: tenant,
                ..online_agent("busy")
            })
            .unwrap();
        Self {
            fx,
            tenant,
            operator,
            global_operator,
            global_admin,
        }
    }

    fn store(&self) -> &dyn Store {
        self.fx.store.as_ref()
    }

    /// Sends `method path` as `as_user` while the test holds the change lock,
    /// checks that it waits for the lock, runs `revoke` and releases the lock.
    /// Returns the request's status.
    fn send_then_revoke(
        &self,
        method: &'static str,
        path: String,
        as_user: &'static str,
        body: Value,
        revoke: impl FnOnce(&Self),
    ) -> u16 {
        let held = self.fx.api.api().change_lock();
        let port = self.fx.api.port();
        let call = BackgroundCall::new(move || send(port, method, &path, as_user, &body));
        // The test's name says which request this is; the path is left out of
        // the message, as some paths hold an id.
        assert!(!call.wait_for(WINDOW), "the {method} request waits for the change lock");
        revoke(self);
        drop(held);
        call.get()
    }

    /// The operator leaves its group, so its level drops to viewer.
    fn remove_operator_from_group(&self) {
        self.leave_group(self.tenant, Level::Operator, self.operator);
    }

    /// `user_id` leaves the `level` group of `tenant_id` and, having no other
    /// group, becomes a viewer.
    fn leave_group(&self, tenant_id: i64, level: Level, user_id: i64) {
        let group_id = self.fx.group_id(tenant_id, level);
        assert_eq!(
            self.store().remove_group_member(tenant_id, group_id, user_id).unwrap(),
            1
        );
    }

    fn busy(&self) -> thewatcher_server::store::AgentRecord {
        self.store().get_agent("busy").unwrap().unwrap()
    }

    fn alert_on_busy(&self) -> i64 {
        self.store()
            .insert_alert(&AlertRecord {
                agent_id: "busy".to_string(),
                indicator: "cpu".to_string(),
                old_status: "green".to_string(),
                new_status: "red".to_string(),
                message: "cpu high".to_string(),
                created_at: now_ms(),
                ..AlertRecord::default()
            })
            .unwrap()
    }

    fn alert(&self, alert_id: i64) -> AlertRecord {
        self.store().get_alert(alert_id).unwrap().unwrap()
    }
}

/// Sends `method path` as `as_user` (`token-<key>` session) and returns the status.
fn send(port: u16, method: &str, path: &str, as_user: &str, body: &Value) -> u16 {
    let client = HttpClient::new(port);
    let cookie = format!("tw_session=token-{as_user}");
    let payload = body.to_string();
    client
        .send(
            method,
            path,
            &[("Cookie", cookie.as_str())],
            Some(("application/json", payload.as_bytes())),
        )
        .map_or(0, |reply| reply.status)
}

// ── Agents ───────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_setting_a_description_when_its_access_is_revoked_while_it_waits_then_nothing_is_written() {
    // GIVEN an operator's description change for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the change gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/description".to_string(),
        "op",
        json!({ "description": "changed" }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and the description is unchanged
    assert_eq!(status, 403);
    assert_eq!(race.busy().description, "");
}

#[test]
fn given_a_global_operator_rejecting_an_agent_when_it_is_demoted_while_it_waits_then_the_agent_stays_pending() {
    // GIVEN a pending agent, and a global operator's rejection of it waiting for the change lock
    let race = Revocation::new();
    race.store()
        .upsert_agent(&stored_agent("pending", "pending-key", false))
        .unwrap();
    let global_operator = race.global_operator;

    // WHEN the operator is demoted before the rejection gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/pending/reject".to_string(),
        "gop",
        json!({}),
        |race| race.leave_group(GLOBAL_TENANT_ID, Level::Operator, global_operator),
    );

    // THEN the role is checked again under the lock: 403, and the agent is still pending
    assert_eq!(status, 403);
    let pending = race.store().get_agent("pending").unwrap();
    assert!(pending.is_some_and(|agent| !agent.approved));
}

#[test]
fn given_an_approval_waiting_for_the_lock_when_the_agent_is_deleted_then_it_is_not_found() {
    // GIVEN a pending agent, and a global operator's approval of it waiting for the change lock
    let race = Revocation::new();
    race.store()
        .upsert_agent(&stored_agent("pending", "pending-key", false))
        .unwrap();

    // WHEN the agent is deleted before the approval gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/pending/approve".to_string(),
        "gop",
        json!({}),
        |race| race.store().delete_agent("pending").unwrap(),
    );

    // THEN the agent is looked up again under the lock: 404, not an approval of a deleted agent
    assert_eq!(status, 404);
    assert!(race.store().get_agent("pending").unwrap().is_none());
}

#[test]
fn given_an_operator_setting_a_description_when_it_is_disabled_while_it_waits_then_nothing_is_written() {
    // GIVEN an operator's description change for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();
    let tenant = race.tenant;
    let operator = race.operator;

    // WHEN an admin disables the operator before the change gets the lock (which ends its sessions)
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/description".to_string(),
        "op",
        json!({ "description": "changed" }),
        |race| {
            assert_eq!(
                race.store().disable_user_and_revoke_sessions(operator, tenant).unwrap(),
                1
            );
        },
    );

    // THEN the session is read again under the lock: 401, and the description is unchanged
    assert_eq!(status, 401);
    assert_eq!(race.busy().description, "");
}

// ── Agent commands and maintenance ───────────────────────────────────────────

#[test]
fn given_an_operator_starting_maintenance_when_its_access_is_revoked_while_it_waits_then_the_agent_stays_out_of_maintenance()
 {
    // GIVEN an operator's maintenance start for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/maintenance".to_string(),
        "op",
        json!({ "reason": "patching" }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, no maintenance and no command
    assert_eq!(status, 403);
    assert!(!race.busy().maintenance);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_pausing_an_agent_when_its_access_is_revoked_while_it_waits_then_the_agent_is_not_paused() {
    // GIVEN an operator's pause of an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the pause gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/pause".to_string(),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, no maintenance and no command
    assert_eq!(status, 403);
    assert!(!race.busy().maintenance);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_resuming_an_agent_when_its_access_is_revoked_while_it_waits_then_the_agent_stays_paused() {
    // GIVEN an agent in maintenance, and an operator's resume of it waiting for the change lock
    let race = Revocation::new();
    race.store().set_agent_maintenance("busy", true, "command", 0).unwrap();

    // WHEN the operator leaves its group before the resume gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/resume".to_string(),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, still in maintenance and no command
    assert_eq!(status, 403);
    assert!(race.busy().maintenance);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_sending_a_command_when_its_access_is_revoked_while_it_waits_then_nothing_is_queued() {
    // GIVEN an operator's command for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the command gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/restart_collectors".to_string(),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and no command is queued
    assert_eq!(status, 403);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_sending_a_raw_command_when_its_access_is_revoked_while_it_waits_then_nothing_is_queued() {
    // GIVEN an operator's raw command for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the command gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/command".to_string(),
        "op",
        json!({ "command_type": 4 }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and no command is queued
    assert_eq!(status, 403);
    assert!(race.fx.api.drain_commands().is_empty());
}

// ── Alerts ───────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_acknowledging_an_alert_when_its_access_is_revoked_while_it_waits_then_the_alert_stays_open() {
    // GIVEN an alert on an agent of an operator's tenant, and its acknowledgement waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the operator leaves its group before the acknowledgement gets the lock
    let status = race.send_then_revoke(
        "POST",
        format!("/api/alerts/{alert_id}/ack"),
        "op",
        json!({ "note": "seen" }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and the alert is not acknowledged
    assert_eq!(status, 403);
    assert_eq!(race.alert(alert_id).acknowledged_at, 0);
}

#[test]
fn given_an_operator_archiving_an_alert_when_its_access_is_revoked_while_it_waits_then_the_alert_is_kept() {
    // GIVEN an alert on an agent of an operator's tenant, and its archiving waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the operator leaves its group before the archiving gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/alerts/{alert_id}"),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and the alert is not archived
    assert_eq!(status, 403);
    assert_eq!(race.alert(alert_id).deleted_at, 0);
}

#[test]
fn given_an_operator_acknowledging_alerts_in_bulk_when_its_access_is_revoked_while_it_waits_then_none_is_acknowledged()
{
    // GIVEN an alert on an agent of an operator's tenant, and a bulk acknowledgement waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the operator leaves its group before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/alerts/bulk-ack".to_string(),
        "op",
        json!({ "alert_ids": [alert_id] }),
        Revocation::remove_operator_from_group,
    );

    // THEN the level is checked again under the lock: 403, and the alert is not acknowledged
    assert_eq!(status, 403);
    assert_eq!(race.alert(alert_id).acknowledged_at, 0);
}

#[test]
fn given_an_operator_archiving_alerts_in_bulk_when_its_access_is_revoked_while_it_waits_then_none_is_archived() {
    // GIVEN an alert on an agent of an operator's tenant, and a bulk archive waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the operator leaves its group before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/alerts/bulk-archive".to_string(),
        "op",
        json!({ "alert_ids": [alert_id] }),
        Revocation::remove_operator_from_group,
    );

    // THEN the level is checked again under the lock: 403, and the alert is not archived
    assert_eq!(status, 403);
    assert_eq!(race.alert(alert_id).deleted_at, 0);
}

// ── Runbooks ─────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_creating_an_agent_runbook_when_its_access_is_revoked_while_it_waits_then_none_is_created() {
    // GIVEN an operator's runbook for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/runbooks".to_string(),
        "op",
        json!({ "agent_id": "busy", "status": "red", "url": "https://runbooks.example/cpu" }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and no runbook exists
    assert_eq!(status, 403);
    assert!(race.store().list_runbooks(race.tenant).unwrap().is_empty());
}

#[test]
fn given_an_operator_deleting_an_agent_runbook_when_its_access_is_revoked_while_it_waits_then_the_runbook_is_kept() {
    // GIVEN a runbook for an agent of an operator's tenant, and its deletion waiting for the change lock
    let race = Revocation::new();
    let runbook_id = race
        .store()
        .create_runbook(&RunbookRecord {
            tenant_id: race.tenant,
            agent_id: "busy".to_string(),
            indicator: "*".to_string(),
            status: "red".to_string(),
            url: "https://runbooks.example/cpu".to_string(),
            created_by: "op".to_string(),
            created_at: now_ms(),
            ..RunbookRecord::default()
        })
        .unwrap();

    // WHEN the operator leaves its group before the deletion gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/runbooks/{runbook_id}"),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and the runbook is kept
    assert_eq!(status, 403);
    assert_eq!(race.store().list_runbooks(race.tenant).unwrap().len(), 1);
}

// ── Maintenance windows ──────────────────────────────────────────────────────

#[test]
fn given_an_operator_creating_a_maintenance_window_when_its_access_is_revoked_while_it_waits_then_none_is_created() {
    // GIVEN an operator's maintenance window for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();
    let start = now_ms() + 60_000;

    // WHEN the operator leaves its group before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/maintenance-windows".to_string(),
        "op",
        json!({ "agent_id": "busy", "start_ms": start, "end_ms": start + 60_000 }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and no window exists
    assert_eq!(status, 403);
    assert!(race.store().list_maintenance_windows(race.tenant).unwrap().is_empty());
}

#[test]
fn given_an_operator_deleting_a_maintenance_window_when_its_access_is_revoked_while_it_waits_then_the_window_is_kept() {
    // GIVEN a maintenance window for an agent of an operator's tenant, and its deletion waiting for the change lock
    let race = Revocation::new();
    let start = now_ms() + 60_000;
    let window_id = race
        .store()
        .create_maintenance_window(&MaintenanceWindowRecord {
            tenant_id: race.tenant,
            agent_id: "busy".to_string(),
            start_ms: start,
            end_ms: start + 60_000,
            created_by: "op".to_string(),
            created_at: now_ms(),
            ..MaintenanceWindowRecord::default()
        })
        .unwrap();

    // WHEN the operator leaves its group before the deletion gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/maintenance-windows/{window_id}"),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and the window is kept
    assert_eq!(status, 403);
    assert_eq!(race.store().list_maintenance_windows(race.tenant).unwrap().len(), 1);
}

// ── Silences ─────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_creating_a_silence_when_its_access_is_revoked_while_it_waits_then_none_is_created() {
    // GIVEN an operator's silence for an agent of its tenant, waiting for the change lock
    let race = Revocation::new();

    // WHEN the operator leaves its group before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/silences".to_string(),
        "op",
        json!({ "agent_id": "busy", "indicator": "cpu", "until_ms": now_ms() + 3_600_000 }),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and no silence exists
    assert_eq!(status, 403);
    assert!(race.store().list_silences(race.tenant).unwrap().is_empty());
}

#[test]
fn given_a_silence_that_ends_while_its_request_waits_for_the_lock_when_it_gets_the_lock_then_it_is_refused_as_past() {
    // GIVEN a silence that ends 1.5 s from now, its creation waiting for the change lock
    let race = Revocation::new();
    let until_ms = now_ms() + 1_500;

    // WHEN its end passes before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/silences".to_string(),
        "op",
        json!({ "agent_id": "busy", "indicator": "cpu", "until_ms": until_ms }),
        |_| {
            while now_ms() <= until_ms + 50 {
                std::thread::sleep(Duration::from_millis(20));
            }
        },
    );

    // THEN the end is checked again under the lock: 400, and no silence that
    // has already ended is stored
    assert_eq!(status, 400);
    assert!(race.store().list_silences(race.tenant).unwrap().is_empty());
}

#[test]
fn given_an_operator_deleting_a_silence_when_its_access_is_revoked_while_it_waits_then_the_silence_is_kept() {
    // GIVEN a silence for an agent of an operator's tenant, and its deletion waiting for the change lock
    let race = Revocation::new();
    let silence_id = race
        .store()
        .create_silence(&SilenceRecord {
            tenant_id: race.tenant,
            agent_id: "busy".to_string(),
            indicator: "cpu".to_string(),
            until_ms: now_ms() + 3_600_000,
            created_by: "op".to_string(),
            created_at: now_ms(),
            ..SilenceRecord::default()
        })
        .unwrap();

    // WHEN the operator leaves its group before the deletion gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/silences/{silence_id}"),
        "op",
        json!({}),
        Revocation::remove_operator_from_group,
    );

    // THEN access is checked again under the lock: 403, and the silence is kept
    assert_eq!(status, 403);
    assert_eq!(race.store().list_silences(race.tenant).unwrap().len(), 1);
}

// ── Settings and group members ──────────────────────────────────────────────────────

#[test]
fn given_a_global_admin_changing_settings_when_it_is_demoted_while_it_waits_then_no_setting_changes() {
    // GIVEN a global admin's settings change, waiting for the change lock
    let race = Revocation::new();
    let before = race
        .store()
        .get_tenant_setting(GLOBAL_TENANT_ID, "offline_after_seconds", "")
        .unwrap();
    let global_admin = race.global_admin;

    // WHEN the admin is demoted before the change gets the lock
    let status = race.send_then_revoke(
        "PUT",
        "/api/settings".to_string(),
        "gadmin",
        json!({ "offline_after_seconds": 777 }),
        |race| race.leave_group(GLOBAL_TENANT_ID, Level::Admin, global_admin),
    );

    // THEN the role is checked again under the lock: 403, and the setting is unchanged
    assert_eq!(status, 403);
    assert_eq!(
        race.store()
            .get_tenant_setting(GLOBAL_TENANT_ID, "offline_after_seconds", "")
            .unwrap(),
        before
    );
}

#[test]
fn given_a_global_admin_adding_a_group_member_when_it_is_demoted_while_it_waits_then_nobody_is_added() {
    // GIVEN a global admin's request to put a viewer in the operator group, waiting for the change lock
    let race = Revocation::new();
    let global_admin = race.global_admin;
    let viewer = race.fx.add_user("late@example.com", Level::Viewer);
    let operator_group = race.fx.group_id(GLOBAL_TENANT_ID, Level::Operator);

    // WHEN the admin is demoted before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        format!("/api/groups/{operator_group}/members"),
        "gadmin",
        json!({ "user_id": viewer }),
        |race| race.leave_group(GLOBAL_TENANT_ID, Level::Admin, global_admin),
    );

    // THEN the level is checked again under the lock: 403, and the viewer is in no other group
    assert_eq!(status, 403);
    assert_eq!(
        race.store().get_user_groups(viewer).unwrap(),
        vec![race.fx.group_id(GLOBAL_TENANT_ID, Level::Viewer)]
    );
}

// ── Tenants ─────────────────────────────────────────────────────────────────

#[test]
fn given_a_global_admin_renaming_a_tenant_when_it_is_demoted_while_it_waits_then_the_name_is_unchanged() {
    // GIVEN a global admin's rename of a tenant, waiting for the change lock
    let race = Revocation::new();
    let global_admin = race.global_admin;
    let tenant = race.tenant;

    // WHEN the admin is demoted before the rename gets the lock
    let status = race.send_then_revoke(
        "PUT",
        format!("/api/tenants/{tenant}"),
        "gadmin",
        json!({ "name": "Renamed late" }),
        |race| race.leave_group(GLOBAL_TENANT_ID, Level::Admin, global_admin),
    );

    // THEN the level is checked again under the lock: 403, and the tenant keeps its name
    assert_eq!(status, 403);
    assert_eq!(race.store().get_tenant(tenant).unwrap().unwrap().name, "t");
}

#[test]
fn given_the_operator_fixture_when_it_is_built_then_the_operator_reaches_the_agent() {
    // GIVEN the fixture
    let race = Revocation::new();

    // WHEN the operator lists the agents
    let reply = race.fx.request("GET", "/api/agents", "op", None);

    // THEN it sees the agent, so the refusals above come from the revocation alone
    assert_eq!(reply.status, 200);
    let listed = reply.body.as_array().expect("an agent list");
    assert!(listed.iter().any(|agent| agent["agent_id"] == "busy"));
    assert!(race.operator > 0);
}
