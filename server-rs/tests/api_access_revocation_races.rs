//! Every route that checks the caller's access and then writes takes the API's
//! change lock and checks that access again under it (PR #203 review). Each
//! test holds the lock, sends the request (which must wait for it), revokes
//! the caller's access, releases the lock and checks that the request was
//! refused and wrote nothing: a write on access revoked while it waited.

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::api::{ApiFixture, HttpClient, now_ms};
use support::api_agents::{online_agent, stored_agent};
use support::background_call::BackgroundCall;
use thewatcher_server::store::{AlertRecord, MaintenanceWindowRecord, RunbookRecord, SilenceRecord, Store, UserScope};

/// How long a request is given to show that it waits for the change lock.
const WINDOW: Duration = Duration::from_millis(300);

/// A fixture with a group operator `op` who reaches the connected agent
/// `busy` through group `g`, a global operator `gop` and a global admin
/// `gadmin`.
struct Revocation {
    fx: ApiFixture,
    operator: i64,
    global_operator: i64,
    global_admin: i64,
}

impl Revocation {
    fn new() -> Self {
        let fx = ApiFixture::new();
        let group = fx.add_group("g");
        let operator = fx.add_user("op", "group_operator", &[group]);
        let global_operator = fx.add_user("gop", "global_operator", &[]);
        let global_admin = fx.add_user("gadmin", "global_admin", &[]);
        fx.store.upsert_agent(&online_agent("busy")).unwrap();
        fx.store.set_agent_groups("busy", &[group]).unwrap();
        Self {
            fx,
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

    /// The agent `busy` leaves the operator's group.
    fn remove_busy_from_group(&self) {
        self.store().set_agent_groups("busy", &[]).unwrap();
    }

    /// `user_id` becomes a group viewer with no groups.
    fn demote(&self, user_id: i64) {
        self.store()
            .update_user_access(user_id, Some("group_viewer"), Some(&[]), &UserScope::default())
            .unwrap();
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
    // GIVEN a group operator's description change for an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the change gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/description".to_string(),
        "op",
        json!({ "description": "changed" }),
        Revocation::remove_busy_from_group,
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
        |race| race.demote(global_operator),
    );

    // THEN the role is checked again under the lock: 403, and the agent is still pending
    assert_eq!(status, 403);
    let pending = race.store().get_agent("pending").unwrap();
    assert!(pending.is_some_and(|agent| !agent.approved));
}

#[test]
fn given_a_group_change_waiting_for_the_lock_when_the_agent_is_deleted_then_it_is_not_found() {
    // GIVEN a global operator's group change for an agent, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent is deleted before the change gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/groups".to_string(),
        "gop",
        json!({ "group_ids": [] }),
        |race| race.store().delete_agent("busy").unwrap(),
    );

    // THEN the agent is looked up again under the lock: 404, not a change to a deleted agent
    assert_eq!(status, 404);
    assert!(race.store().get_agent("busy").unwrap().is_none());
}

// ── Agent commands and maintenance ───────────────────────────────────────────

#[test]
fn given_an_operator_starting_maintenance_when_its_access_is_revoked_while_it_waits_then_the_agent_stays_out_of_maintenance()
 {
    // GIVEN a group operator's maintenance start for an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/maintenance".to_string(),
        "op",
        json!({ "reason": "patching" }),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, no maintenance and no command
    assert_eq!(status, 403);
    assert!(!race.busy().maintenance);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_pausing_an_agent_when_its_access_is_revoked_while_it_waits_then_the_agent_is_not_paused() {
    // GIVEN a group operator's pause of an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the pause gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/pause".to_string(),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, no maintenance and no command
    assert_eq!(status, 403);
    assert!(!race.busy().maintenance);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_resuming_an_agent_when_its_access_is_revoked_while_it_waits_then_the_agent_stays_paused() {
    // GIVEN an agent in maintenance, and a group operator's resume of it waiting for the change lock
    let race = Revocation::new();
    race.store().set_agent_maintenance("busy", true, "command", 0).unwrap();

    // WHEN the agent leaves the operator's group before the resume gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/resume".to_string(),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, still in maintenance and no command
    assert_eq!(status, 403);
    assert!(race.busy().maintenance);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_sending_a_command_when_its_access_is_revoked_while_it_waits_then_nothing_is_queued() {
    // GIVEN a group operator's command for an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the command gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/restart_collectors".to_string(),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and no command is queued
    assert_eq!(status, 403);
    assert!(race.fx.api.drain_commands().is_empty());
}

#[test]
fn given_an_operator_sending_a_raw_command_when_its_access_is_revoked_while_it_waits_then_nothing_is_queued() {
    // GIVEN a group operator's raw command for an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the command gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/agents/busy/command".to_string(),
        "op",
        json!({ "command_type": 4 }),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and no command is queued
    assert_eq!(status, 403);
    assert!(race.fx.api.drain_commands().is_empty());
}

// ── Alerts ───────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_acknowledging_an_alert_when_its_access_is_revoked_while_it_waits_then_the_alert_stays_open() {
    // GIVEN an alert on an agent of a group operator's group, and its acknowledgement waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the agent leaves the operator's group before the acknowledgement gets the lock
    let status = race.send_then_revoke(
        "POST",
        format!("/api/alerts/{alert_id}/ack"),
        "op",
        json!({ "note": "seen" }),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and the alert is not acknowledged
    assert_eq!(status, 403);
    assert_eq!(race.alert(alert_id).acknowledged_at, 0);
}

#[test]
fn given_an_operator_archiving_an_alert_when_its_access_is_revoked_while_it_waits_then_the_alert_is_kept() {
    // GIVEN an alert on an agent of a group operator's group, and its archiving waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the agent leaves the operator's group before the archiving gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/alerts/{alert_id}"),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and the alert is not archived
    assert_eq!(status, 403);
    assert_eq!(race.alert(alert_id).deleted_at, 0);
}

#[test]
fn given_an_operator_acknowledging_alerts_in_bulk_when_its_access_is_revoked_while_it_waits_then_none_is_acknowledged()
{
    // GIVEN an alert on an agent of a group operator's group, and a bulk acknowledgement waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the agent leaves the operator's group before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/alerts/bulk-ack".to_string(),
        "op",
        json!({ "alert_ids": [alert_id] }),
        Revocation::remove_busy_from_group,
    );

    // THEN the visible alerts are read again under the lock: the alert is not acknowledged
    assert_eq!(status, 200);
    assert_eq!(race.alert(alert_id).acknowledged_at, 0);
}

#[test]
fn given_an_operator_archiving_alerts_in_bulk_when_its_access_is_revoked_while_it_waits_then_none_is_archived() {
    // GIVEN an alert on an agent of a group operator's group, and a bulk archive waiting for the change lock
    let race = Revocation::new();
    let alert_id = race.alert_on_busy();

    // WHEN the agent leaves the operator's group before the request gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/alerts/bulk-archive".to_string(),
        "op",
        json!({ "alert_ids": [alert_id] }),
        Revocation::remove_busy_from_group,
    );

    // THEN the visible alerts are read again under the lock: the alert is not archived
    assert_eq!(status, 200);
    assert_eq!(race.alert(alert_id).deleted_at, 0);
}

// ── Runbooks ─────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_creating_an_agent_runbook_when_its_access_is_revoked_while_it_waits_then_none_is_created() {
    // GIVEN a group operator's runbook for an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/runbooks".to_string(),
        "op",
        json!({ "agent_id": "busy", "status": "red", "url": "https://runbooks.example/cpu" }),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and no runbook exists
    assert_eq!(status, 403);
    assert!(race.store().list_runbooks().unwrap().is_empty());
}

#[test]
fn given_an_operator_deleting_an_agent_runbook_when_its_access_is_revoked_while_it_waits_then_the_runbook_is_kept() {
    // GIVEN a runbook for an agent of a group operator's group, and its deletion waiting for the change lock
    let race = Revocation::new();
    let runbook_id = race
        .store()
        .create_runbook(&RunbookRecord {
            agent_id: "busy".to_string(),
            indicator: "*".to_string(),
            status: "red".to_string(),
            url: "https://runbooks.example/cpu".to_string(),
            created_by: "op".to_string(),
            created_at: now_ms(),
            ..RunbookRecord::default()
        })
        .unwrap();

    // WHEN the agent leaves the operator's group before the deletion gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/runbooks/{runbook_id}"),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and the runbook is kept
    assert_eq!(status, 403);
    assert_eq!(race.store().list_runbooks().unwrap().len(), 1);
}

// ── Maintenance windows ──────────────────────────────────────────────────────

#[test]
fn given_an_operator_creating_a_maintenance_window_when_its_access_is_revoked_while_it_waits_then_none_is_created() {
    // GIVEN a group operator's maintenance window for an agent of its group, waiting for the change lock
    let race = Revocation::new();
    let start = now_ms() + 60_000;

    // WHEN the agent leaves the operator's group before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/maintenance-windows".to_string(),
        "op",
        json!({ "agent_id": "busy", "start_ms": start, "end_ms": start + 60_000 }),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and no window exists
    assert_eq!(status, 403);
    assert!(race.store().list_maintenance_windows().unwrap().is_empty());
}

#[test]
fn given_an_operator_deleting_a_maintenance_window_when_its_access_is_revoked_while_it_waits_then_the_window_is_kept() {
    // GIVEN a maintenance window for an agent of a group operator's group, and its deletion waiting for the change lock
    let race = Revocation::new();
    let start = now_ms() + 60_000;
    let window_id = race
        .store()
        .create_maintenance_window(&MaintenanceWindowRecord {
            agent_id: "busy".to_string(),
            start_ms: start,
            end_ms: start + 60_000,
            created_by: "op".to_string(),
            created_at: now_ms(),
            ..MaintenanceWindowRecord::default()
        })
        .unwrap();

    // WHEN the agent leaves the operator's group before the deletion gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/maintenance-windows/{window_id}"),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and the window is kept
    assert_eq!(status, 403);
    assert_eq!(race.store().list_maintenance_windows().unwrap().len(), 1);
}

// ── Silences ─────────────────────────────────────────────────────────────────

#[test]
fn given_an_operator_creating_a_silence_when_its_access_is_revoked_while_it_waits_then_none_is_created() {
    // GIVEN a group operator's silence for an agent of its group, waiting for the change lock
    let race = Revocation::new();

    // WHEN the agent leaves the operator's group before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/silences".to_string(),
        "op",
        json!({ "agent_id": "busy", "indicator": "cpu", "until_ms": now_ms() + 3_600_000 }),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and no silence exists
    assert_eq!(status, 403);
    assert!(race.store().list_silences().unwrap().is_empty());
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
        "gop",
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
    assert!(race.store().list_silences().unwrap().is_empty());
}

#[test]
fn given_an_operator_deleting_a_silence_when_its_access_is_revoked_while_it_waits_then_the_silence_is_kept() {
    // GIVEN a silence for an agent of a group operator's group, and its deletion waiting for the change lock
    let race = Revocation::new();
    let silence_id = race
        .store()
        .create_silence(&SilenceRecord {
            agent_id: "busy".to_string(),
            indicator: "cpu".to_string(),
            until_ms: now_ms() + 3_600_000,
            created_by: "op".to_string(),
            created_at: now_ms(),
            ..SilenceRecord::default()
        })
        .unwrap();

    // WHEN the agent leaves the operator's group before the deletion gets the lock
    let status = race.send_then_revoke(
        "DELETE",
        format!("/api/silences/{silence_id}"),
        "op",
        json!({}),
        Revocation::remove_busy_from_group,
    );

    // THEN access is checked again under the lock: 403, and the silence is kept
    assert_eq!(status, 403);
    assert_eq!(race.store().list_silences().unwrap().len(), 1);
}

// ── Settings and groups ──────────────────────────────────────────────────────

#[test]
fn given_a_global_admin_changing_settings_when_it_is_demoted_while_it_waits_then_no_setting_changes() {
    // GIVEN a global admin's settings change, waiting for the change lock
    let race = Revocation::new();
    let before = race.store().get_setting("offline_after_seconds", "").unwrap();
    let global_admin = race.global_admin;

    // WHEN the admin is demoted before the change gets the lock
    let status = race.send_then_revoke(
        "PUT",
        "/api/settings".to_string(),
        "gadmin",
        json!({ "offline_after_seconds": 777 }),
        |race| race.demote(global_admin),
    );

    // THEN the role is checked again under the lock: 403, and the setting is unchanged
    assert_eq!(status, 403);
    assert_eq!(race.store().get_setting("offline_after_seconds", "").unwrap(), before);
}

#[test]
fn given_a_global_admin_creating_a_group_when_it_is_demoted_while_it_waits_then_no_group_is_created() {
    // GIVEN a global admin's group creation, waiting for the change lock
    let race = Revocation::new();
    let global_admin = race.global_admin;

    // WHEN the admin is demoted before the creation gets the lock
    let status = race.send_then_revoke(
        "POST",
        "/api/groups".to_string(),
        "gadmin",
        json!({ "name": "late" }),
        |race| race.demote(global_admin),
    );

    // THEN the role is checked again under the lock: 403, and no such group exists
    assert_eq!(status, 403);
    assert!(
        race.store()
            .list_groups()
            .unwrap()
            .iter()
            .all(|group| group.name != "late")
    );
}

#[test]
fn given_the_operator_fixture_when_it_is_built_then_the_operator_reaches_the_agent() {
    // GIVEN the fixture
    let race = Revocation::new();

    // WHEN the group operator lists the agents
    let reply = race.fx.request("GET", "/api/agents", "op", None);

    // THEN it sees the agent, so the refusals above come from the revocation alone
    assert_eq!(reply.status, 200);
    let listed = reply.body.as_array().expect("an agent list");
    assert!(listed.iter().any(|agent| agent["agent_id"] == "busy"));
    assert!(race.operator > 0);
}
