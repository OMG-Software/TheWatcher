//! Routes that read, check and then change agents or views, raced by a second
//! request that lands inside that window (PR #203 review). The change window
//! test hook pauses the first request between its check and its write and
//! sends the second from there; a route that holds the API's change lock
//! keeps the second out until the first has written.

mod support;

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, HttpClient, Level};
use support::api_agents::{collector_body, online_agent, revision_of, stored_agent};
use support::background_call::BackgroundCall;
use thewatcher_server::store::{Store, ViewRecord};

/// How long the paused request waits for the interfering one. A route that
/// holds the change lock keeps it waiting for all of this.
const WINDOW: Duration = Duration::from_millis(300);

/// The request sent from inside the window: method, path, user key, body.
struct Interference {
    route: &'static str,
    id: String,
    method: &'static str,
    path: String,
    as_user: &'static str,
    body: Value,
}

type Pending = Arc<Mutex<Option<Interference>>>;
type Started = Arc<Mutex<Option<BackgroundCall<u16>>>>;

struct RaceFixture {
    fx: ApiFixture,
    pending: Pending,
    started: Started,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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

impl RaceFixture {
    fn new() -> Self {
        let pending: Pending = Arc::new(Mutex::new(None));
        let started: Started = Arc::new(Mutex::new(None));
        let port = Arc::new(AtomicU16::new(0));
        let fx = {
            let (pending, started, port) = (Arc::clone(&pending), Arc::clone(&started), Arc::clone(&port));
            ApiFixture::configured(move |api| {
                api.set_change_window_test_hook(Some(Arc::new(move |route: &str, id: &str| {
                    let armed = {
                        let mut slot = lock(&pending);
                        if slot.as_ref().is_some_and(|next| next.route == route && next.id == id) {
                            slot.take()
                        } else {
                            None
                        }
                    };
                    let Some(next) = armed else {
                        return;
                    };
                    let port = port.load(Ordering::SeqCst);
                    let call =
                        BackgroundCall::new(move || send(port, next.method, &next.path, next.as_user, &next.body));
                    // A route holding the change lock keeps it out for the whole window.
                    let _ = call.wait_for(WINDOW);
                    *lock(&started) = Some(call);
                })));
            })
        };
        port.store(fx.api.port(), Ordering::SeqCst);
        fx.add_user("admin", Level::Admin);
        fx.add_user("admin2", Level::Admin);
        Self { fx, pending, started }
    }

    /// Sends `interference` from inside the window of `route` on `id`.
    fn arm(&self, interference: Interference) {
        *lock(&self.pending) = Some(interference);
    }

    /// The status of the interfering request, once it has finished.
    fn interference_status(&self) -> u16 {
        let call = lock(&self.started).take().expect("the change window was reached");
        call.get()
    }

    fn store(&self) -> &dyn Store {
        self.fx.store.as_ref()
    }

    fn interval_of(&self, agent_id: &str) -> i32 {
        self.store().get_agent(agent_id).unwrap().unwrap().collection_interval
    }

    /// `user_id` leaves the `level` group of the global tenant and, having no
    /// other group, becomes a viewer.
    fn leave_group(&self, level: Level, user_id: i64) {
        let group_id = self.fx.group_id(GLOBAL_TENANT_ID, level);
        assert_eq!(
            self.store()
                .remove_group_member(GLOBAL_TENANT_ID, group_id, user_id)
                .unwrap(),
            1
        );
    }
}

// ── Approval ─────────────────────────────────────────────────────────────────

#[test]
fn given_two_pending_agents_with_one_key_when_both_are_approved_at_once_then_only_the_first_is_approved() {
    // GIVEN two pending agents enrolled with the same CURVE key
    let race = RaceFixture::new();
    race.store()
        .upsert_agent(&stored_agent("first", "shared-key", false))
        .unwrap();
    race.store()
        .upsert_agent(&stored_agent("second", "shared-key", false))
        .unwrap();
    race.arm(Interference {
        route: "approve_agent",
        id: "first".to_string(),
        method: "POST",
        path: "/api/agents/second/approve".to_string(),
        as_user: "admin2",
        body: json!({}),
    });

    // WHEN the second is approved while the first's approval is between its key check and its write
    let first = race.fx.request("POST", "/api/agents/first/approve", "admin", None);
    let second = race.interference_status();

    // THEN the first is approved, the second is refused, and the key stays bound to the first
    assert_eq!(first.status, 200);
    assert_eq!(second, 409);
    let approved: Vec<String> = race
        .store()
        .list_approved_agents()
        .unwrap()
        .into_iter()
        .filter(|agent| agent.curve_public_key_z85 == "shared-key")
        .map(|agent| agent.agent_id)
        .collect();
    assert_eq!(approved, ["first"]);
    assert_eq!(race.fx.zap.user_id_for_key("shared-key").as_deref(), Some("first"));
}

#[test]
fn given_an_approved_agent_and_a_pending_one_with_its_key_when_the_first_is_deleted_as_the_second_is_approved_then_the_key_ends_bound_to_the_second()
 {
    // GIVEN an approved agent bound in ZAP and a pending agent enrolled with the same key
    let race = RaceFixture::new();
    race.store()
        .upsert_agent(&stored_agent("old", "reused-key", true))
        .unwrap();
    race.fx.zap.add_key("reused-key", "old");
    race.store()
        .upsert_agent(&stored_agent("new", "reused-key", false))
        .unwrap();
    race.arm(Interference {
        route: "delete_agent",
        id: "old".to_string(),
        method: "POST",
        path: "/api/agents/new/approve".to_string(),
        as_user: "admin2",
        body: json!({}),
    });

    // WHEN the pending agent is approved while the old one's deletion is under way
    let deleted = race.fx.request("DELETE", "/api/agents/old", "admin", None);
    let approved = race.interference_status();

    // THEN the deletion and the approval both succeed, and the key is bound to the new agent
    assert_eq!(deleted.status, 200);
    assert_eq!(approved, 200);
    assert_eq!(race.fx.zap.user_id_for_key("reused-key").as_deref(), Some("new"));
}

#[test]
fn given_an_approval_waiting_for_the_lock_when_the_agent_enrolls_again_with_a_new_key_then_the_new_key_is_bound() {
    // GIVEN a pending agent's approval, waiting for the change lock
    let race = RaceFixture::new();
    race.store()
        .upsert_agent(&stored_agent("agent", "first-key", false))
        .unwrap();
    let held = race.fx.api.api().change_lock();
    let approve = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/agent/approve".to_string(),
        "admin",
        json!({}),
    );

    // WHEN the record is deleted and the agent enrolls again with another key
    // before the approval gets the lock
    race.store().delete_agent("agent").unwrap();
    race.store()
        .upsert_agent(&stored_agent("agent", "second-key", false))
        .unwrap();
    drop(held);

    // THEN the approval binds the key the approved record holds, not the one
    // read before the lock
    assert_eq!(approve.get(), 200);
    let approved = race.store().get_agent("agent").unwrap().unwrap();
    assert!(approved.approved);
    assert_eq!(approved.curve_public_key_z85, "second-key");
    assert_eq!(race.fx.zap.user_id_for_key("second-key").as_deref(), Some("agent"));
    assert!(!race.fx.zap.has_key("first-key"));
}

// ── Configure save against the single-setting routes ─────────────────────────

/// An online agent, its Configure body (interval 30, current revision) and the fixture.
fn configure_race(extra: Value) -> (RaceFixture, Value) {
    let race = RaceFixture::new();
    race.store().upsert_agent(&online_agent("busy")).unwrap();
    let listed = race.fx.request("GET", "/api/agents", "admin", None);
    let mut more = json!({ "config_revision": revision_of(&listed, "busy") });
    if let (Some(map), Value::Object(extra)) = (more.as_object_mut(), extra) {
        map.extend(extra);
    }
    (race, collector_body(30, more))
}

#[test]
fn given_a_configure_save_in_progress_when_the_interval_is_set_inside_it_then_the_later_interval_wins() {
    // GIVEN a Configure save of interval 30, paused between its revision check and its write
    let (race, body) = configure_race(json!({}));
    race.arm(Interference {
        route: "configure_agent",
        id: "busy".to_string(),
        method: "POST",
        path: "/api/agents/busy/set_interval".to_string(),
        as_user: "admin2",
        body: json!({ "interval_seconds": 60 }),
    });

    // WHEN the interval is set to 60 inside that window
    let saved = race
        .fx
        .request("POST", "/api/agents/busy/collector_config", "admin", Some(&body));
    let set = race.interference_status();

    // THEN both succeed, in order: the interval set after the save is the one kept
    assert_eq!(saved.status, 200);
    assert_eq!(set, 200);
    assert_eq!(race.interval_of("busy"), 60);
}

#[test]
fn given_a_configure_save_in_progress_when_the_process_limit_is_set_inside_it_then_the_later_limit_wins() {
    // GIVEN a Configure save of process limit 10, paused between its revision check and its write
    let (race, body) = configure_race(json!({}));
    race.arm(Interference {
        route: "configure_agent",
        id: "busy".to_string(),
        method: "POST",
        path: "/api/agents/busy/set_process_limit".to_string(),
        as_user: "admin2",
        body: json!({ "limit": 25 }),
    });

    // WHEN the process limit is set to 25 inside that window
    let saved = race
        .fx
        .request("POST", "/api/agents/busy/collector_config", "admin", Some(&body));
    let set = race.interference_status();

    // THEN both succeed, in order: the limit set after the save is the one kept
    assert_eq!(saved.status, 200);
    assert_eq!(set, 200);
    assert_eq!(race.store().get_agent("busy").unwrap().unwrap().process_limit, 25);
}

// ── Views ────────────────────────────────────────────────────────────────────

#[test]
fn given_a_view_rename_in_progress_when_its_agents_are_changed_inside_it_then_both_changes_are_kept() {
    // GIVEN a public view of one agent, and a rename of it paused between its check and its write
    let race = RaceFixture::new();
    race.fx.add_agent("a1", true);
    race.fx.add_agent("a2", true);
    let owner = race.store().get_user_by_login("admin").unwrap().unwrap().user_id;
    let view_id = race
        .store()
        .create_view(&ViewRecord {
            tenant_id: GLOBAL_TENANT_ID,
            name: "before".to_string(),
            owner_user_id: owner,
            is_public: true,
            agent_ids: vec!["a1".to_string()],
            ..ViewRecord::default()
        })
        .unwrap();
    race.arm(Interference {
        route: "update_view",
        id: view_id.to_string(),
        method: "PUT",
        path: format!("/api/views/{view_id}"),
        as_user: "admin2",
        body: json!({ "agent_ids": ["a1", "a2"] }),
    });

    // WHEN another admin changes the view's agents inside that window
    let renamed = race.fx.request(
        "PUT",
        &format!("/api/views/{view_id}"),
        "admin",
        Some(&json!({ "name": "after" })),
    );
    let changed = race.interference_status();

    // THEN both succeed and neither change is lost
    assert_eq!(renamed.status, 200);
    assert_eq!(changed, 200);
    let view = race.store().get_view(view_id).unwrap().unwrap();
    assert_eq!(view.name, "after");
    assert_eq!(view.agent_ids, ["a1", "a2"]);
}

// ── Access changes against view writes ──────────────────────────────────────

#[test]
fn given_an_operator_creating_a_view_when_its_level_is_revoked_before_the_write_then_the_view_is_refused() {
    // GIVEN an operator, and a view creation for agent a1 that has to wait for the change lock
    let race = RaceFixture::new();
    let operator = race.fx.add_user("op", Level::Operator);
    race.fx.add_agent("a1", true);
    let held = race.fx.api.api().change_lock();
    let port = race.fx.api.port();
    let body = json!({ "name": "mine", "agent_ids": ["a1"] });
    let create = BackgroundCall::new(move || send(port, "POST", "/api/views", "op", &body));
    assert!(!create.wait_for(WINDOW), "the creation waits for the change lock");

    // WHEN the operator leaves the operator group before the creation gets the lock
    race.leave_group(Level::Operator, operator);
    drop(held);

    // THEN the creation checks the level under the lock and is refused
    assert_eq!(create.get(), 403);
    assert!(race.store().list_views(GLOBAL_TENANT_ID, operator).unwrap().is_empty());
}

#[test]
fn given_an_operator_creating_a_view_when_its_agent_is_deleted_before_the_write_then_the_view_is_refused() {
    // GIVEN an operator, and a view creation for agent a1 that has to wait for the change lock
    let race = RaceFixture::new();
    let operator = race.fx.add_user("op", Level::Operator);
    race.fx.add_agent("a1", true);
    let held = race.fx.api.api().change_lock();
    let port = race.fx.api.port();
    let body = json!({ "name": "mine", "agent_ids": ["a1"] });
    let create = BackgroundCall::new(move || send(port, "POST", "/api/views", "op", &body));
    assert!(!create.wait_for(WINDOW), "the creation waits for the change lock");

    // WHEN the agent is deleted before the creation gets the lock
    race.store().delete_agent("a1").unwrap();
    drop(held);

    // THEN the creation looks the agent up under the lock: 404, and no view is stored
    assert_eq!(create.get(), 404);
    assert!(race.store().list_views(GLOBAL_TENANT_ID, operator).unwrap().is_empty());
}

#[test]
fn given_a_view_write_holding_the_change_lock_when_a_users_groups_are_changed_then_the_change_waits_for_it() {
    // GIVEN an operator, and a view write in progress holding the change lock
    let race = RaceFixture::new();
    let operator = race.fx.add_user("op", Level::Operator);
    let operator_group = race.fx.group_id(GLOBAL_TENANT_ID, Level::Operator);
    let viewer_group = race.fx.group_id(GLOBAL_TENANT_ID, Level::Viewer);
    let held = race.fx.api.api().change_lock();

    // WHEN an admin removes the operator from the operator group
    let port = race.fx.api.port();
    let path = format!("/api/groups/{operator_group}/members/{operator}");
    let change = BackgroundCall::new(move || send(port, "DELETE", &path, "admin", &json!({})));

    // THEN the change waits until the view write is done, so it cannot land
    // between that write's access check and its insert
    assert!(!change.wait_for(WINDOW), "the group change waits for the change lock");
    drop(held);
    assert_eq!(change.get(), 200);
    assert_eq!(race.store().get_user_groups(operator).unwrap(), [viewer_group]);
}

// ── Authorization checked again under the change lock ───────────────────────

/// Sends `method path` as `as_user` in the background while the caller holds
/// the change lock, and checks that the request waits for that lock.
fn send_behind_the_lock(
    race: &RaceFixture,
    method: &'static str,
    path: String,
    as_user: &'static str,
    body: Value,
) -> BackgroundCall<u16> {
    let port = race.fx.api.port();
    let call = BackgroundCall::new(move || send(port, method, &path, as_user, &body));
    // The test's name says which request this is; the path is left out of the
    // message, as some paths hold a user id.
    assert!(!call.wait_for(WINDOW), "the {method} request waits for the change lock");
    call
}

/// An operator `op` of the global tenant, and the connected agent `busy` of
/// that tenant. Returns the operator's user id.
fn operator_of_busy(race: &RaceFixture) -> i64 {
    let operator = race.fx.add_user("op", Level::Operator);
    race.store().upsert_agent(&online_agent("busy")).unwrap();
    operator
}

#[test]
fn given_an_operator_setting_an_interval_when_its_access_is_revoked_while_it_waits_for_the_lock_then_the_interval_is_refused()
 {
    // GIVEN an operator's interval change for an agent of its tenant,
    // waiting for the change lock
    let race = RaceFixture::new();
    let operator = operator_of_busy(&race);
    let before = race.interval_of("busy");
    let held = race.fx.api.api().change_lock();
    let set = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/busy/set_interval".to_string(),
        "op",
        json!({ "interval_seconds": before + 30 }),
    );

    // WHEN the operator leaves the operator group before the change gets the lock
    race.leave_group(Level::Operator, operator);
    drop(held);

    // THEN access is checked again under the lock: 403, and the interval is unchanged
    assert_eq!(set.get(), 403);
    assert_eq!(race.interval_of("busy"), before);
}

#[test]
fn given_an_operators_configure_save_when_its_access_is_revoked_while_it_waits_for_the_lock_then_the_save_is_refused() {
    // GIVEN an operator's Configure save for an agent of its tenant,
    // waiting for the change lock
    let race = RaceFixture::new();
    let operator = operator_of_busy(&race);
    let before = race.interval_of("busy");
    let listed = race.fx.request("GET", "/api/agents", "op", None);
    let body = collector_body(
        i64::from(before) + 30,
        json!({ "config_revision": revision_of(&listed, "busy") }),
    );
    let held = race.fx.api.api().change_lock();
    let save = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/busy/collector_config".to_string(),
        "op",
        body,
    );

    // WHEN the operator leaves the operator group before the save gets the lock
    // (the agent's own record, and so its config revision, is unchanged)
    race.leave_group(Level::Operator, operator);
    drop(held);

    // THEN access is checked again under the lock: 403, and nothing is saved
    assert_eq!(save.get(), 403);
    assert_eq!(race.interval_of("busy"), before);
}

/// A thresholds body with every indicator's warning level at `warning`.
fn thresholds_body(warning: f64) -> Value {
    let band = json!({ "warning_pct_of_avg": warning, "degraded_pct_of_avg": warning + 20.0, "critical_pct_of_avg": warning + 40.0 });
    json!({ "thresholds": { "cpu": band, "memory": band, "disk": band, "network": band } })
}

fn cpu_warning_of(race: &RaceFixture, agent_id: &str) -> f64 {
    race.store()
        .get_agent(agent_id)
        .unwrap()
        .unwrap()
        .cpu_warning_pct_of_avg
}

#[test]
fn given_an_operator_setting_thresholds_when_its_access_is_revoked_while_it_waits_for_the_lock_then_nothing_is_written()
{
    // GIVEN an operator's thresholds change for an agent of its tenant,
    // waiting for the change lock
    let race = RaceFixture::new();
    let operator = operator_of_busy(&race);
    let before = cpu_warning_of(&race, "busy");
    let held = race.fx.api.api().change_lock();
    let set = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/busy/thresholds".to_string(),
        "op",
        thresholds_body(before + 15.0),
    );

    // WHEN the operator leaves the operator group before the change gets the lock
    race.leave_group(Level::Operator, operator);
    drop(held);

    // THEN access is checked again under the lock: 403, and the thresholds are unchanged
    assert_eq!(set.get(), 403);
    assert!((cpu_warning_of(&race, "busy") - before).abs() < f64::EPSILON);
}

#[test]
fn given_two_thresholds_changes_waiting_for_the_lock_when_it_is_released_then_one_whole_change_is_stored() {
    // GIVEN two operators' thresholds changes for one agent, both waiting for the change lock
    let race = RaceFixture::new();
    operator_of_busy(&race);
    let held = race.fx.api.api().change_lock();
    let first = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/busy/thresholds".to_string(),
        "op",
        thresholds_body(111.0),
    );
    let second = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/busy/thresholds".to_string(),
        "admin",
        thresholds_body(222.0),
    );

    // WHEN the lock is released
    drop(held);

    // THEN both are applied in turn, and the stored thresholds are all from one of them
    assert_eq!(first.get(), 200);
    assert_eq!(second.get(), 200);
    let stored = race.store().get_agent("busy").unwrap().unwrap();
    let warning = stored.cpu_warning_pct_of_avg;
    assert!(warning == 111.0 || warning == 222.0, "cpu warning {warning}");
    for other in [
        stored.memory_warning_pct_of_avg,
        stored.disk_warning_pct_of_avg,
        stored.network_warning_pct_of_avg,
    ] {
        assert!(
            (other - warning).abs() < f64::EPSILON,
            "a mix of both changes was stored"
        );
    }
}

#[test]
fn given_an_admin_adding_a_group_member_when_its_own_admin_level_is_revoked_while_it_waits_then_the_change_is_refused()
{
    // GIVEN an admin's request to put a viewer in the operator group, waiting for the change lock
    let race = RaceFixture::new();
    let tenant_admin = race.fx.add_user("tenant-admin", Level::Admin);
    let member = race.fx.add_user("member", Level::Viewer);
    let operator_group = race.fx.group_id(GLOBAL_TENANT_ID, Level::Operator);
    let held = race.fx.api.api().change_lock();
    let change = send_behind_the_lock(
        &race,
        "POST",
        format!("/api/groups/{operator_group}/members"),
        "tenant-admin",
        json!({ "user_id": member }),
    );

    // WHEN the admin leaves the admin group before the change gets the lock
    race.leave_group(Level::Admin, tenant_admin);
    drop(held);

    // THEN its level is checked again under the lock: 403, and the member keeps its one group
    assert_eq!(change.get(), 403);
    assert_eq!(
        race.store().get_user_groups(member).unwrap(),
        [race.fx.group_id(GLOBAL_TENANT_ID, Level::Viewer)]
    );
}

#[test]
fn given_an_admin_removing_a_group_member_when_its_own_admin_level_is_revoked_while_it_waits_then_the_member_stays() {
    // GIVEN an admin's request to take an operator out of the operator group, waiting for the change lock
    let race = RaceFixture::new();
    let tenant_admin = race.fx.add_user("tenant-admin", Level::Admin);
    let member = race.fx.add_user("member", Level::Operator);
    let operator_group = race.fx.group_id(GLOBAL_TENANT_ID, Level::Operator);
    let held = race.fx.api.api().change_lock();
    let change = send_behind_the_lock(
        &race,
        "DELETE",
        format!("/api/groups/{operator_group}/members/{member}"),
        "tenant-admin",
        json!({}),
    );

    // WHEN the admin leaves the admin group before the change gets the lock
    race.leave_group(Level::Admin, tenant_admin);
    drop(held);

    // THEN its level is checked again under the lock: 403, and the member is still an operator
    assert_eq!(change.get(), 403);
    assert_eq!(race.store().get_user_groups(member).unwrap(), [operator_group]);
}

#[test]
fn given_an_admin_deleting_a_user_when_its_own_admin_level_is_revoked_while_it_waits_then_the_user_is_kept() {
    // GIVEN an admin's deletion of a viewer, waiting for the change lock
    let race = RaceFixture::new();
    let tenant_admin = race.fx.add_user("tenant-admin", Level::Admin);
    let member = race.fx.add_user("member", Level::Viewer);
    let held = race.fx.api.api().change_lock();
    let delete = send_behind_the_lock(
        &race,
        "DELETE",
        format!("/api/users/{member}"),
        "tenant-admin",
        json!({}),
    );

    // WHEN the admin leaves the admin group before the deletion gets the lock
    race.leave_group(Level::Admin, tenant_admin);
    drop(held);

    // THEN its level is checked again under the lock: 403, and the member still exists
    assert_eq!(delete.get(), 403);
    assert!(race.store().get_user_by_login("member").unwrap().is_some());
}

#[test]
fn given_an_admin_disabling_a_user_when_its_own_admin_level_is_revoked_while_it_waits_then_the_user_stays_enabled() {
    // GIVEN an admin's disabling of a viewer, waiting for the change lock
    let race = RaceFixture::new();
    let tenant_admin = race.fx.add_user("tenant-admin", Level::Admin);
    let member = race.fx.add_user("member", Level::Viewer);
    let held = race.fx.api.api().change_lock();
    let disable = send_behind_the_lock(
        &race,
        "PUT",
        format!("/api/users/{member}/disable"),
        "tenant-admin",
        json!({}),
    );

    // WHEN the admin leaves the admin group before the request gets the lock
    race.leave_group(Level::Admin, tenant_admin);
    drop(held);

    // THEN its level is checked again under the lock: 403, and the member is still enabled
    assert_eq!(disable.get(), 403);
    assert!(!race.store().get_user(member).unwrap().unwrap().disabled);
}

#[test]
fn given_an_operator_creating_a_view_when_it_is_disabled_while_it_waits_then_the_view_is_refused() {
    // GIVEN an operator's view creation, waiting for the change lock
    let race = RaceFixture::new();
    let operator = race.fx.add_user("op", Level::Operator);
    let held = race.fx.api.api().change_lock();
    let create = send_behind_the_lock(&race, "POST", "/api/views".to_string(), "op", json!({ "name": "mine" }));

    // WHEN an admin disables the operator before the creation gets the lock (which ends its sessions)
    assert_eq!(
        race.store()
            .disable_user_and_revoke_sessions(operator, GLOBAL_TENANT_ID)
            .unwrap(),
        1
    );
    drop(held);

    // THEN its session is read again under the lock: 401, and no view is created
    assert_eq!(create.get(), 401);
    assert!(race.store().list_views(GLOBAL_TENANT_ID, operator).unwrap().is_empty());
}

#[test]
fn given_an_admin_creating_a_user_when_its_own_admin_level_is_revoked_while_it_waits_then_no_user_is_created() {
    // GIVEN an admin's creation of a user, waiting for the change lock
    let race = RaceFixture::new();
    let tenant_admin = race.fx.add_user("tenant-admin", Level::Admin);
    let held = race.fx.api.api().change_lock();
    let create = send_behind_the_lock(
        &race,
        "POST",
        "/api/users".to_string(),
        "tenant-admin",
        json!({ "login": "newcomer@example.com", "password": "newcomer-password", "group": "viewer" }),
    );

    // WHEN the admin leaves the admin group before the creation gets the lock
    race.leave_group(Level::Admin, tenant_admin);
    drop(held);

    // THEN its level is checked again under the lock: 403, and no user is created
    assert_eq!(create.get(), 403);
    assert!(
        race.store()
            .get_user_by_login("newcomer@example.com")
            .unwrap()
            .is_none()
    );
}

#[test]
fn given_an_interval_change_waiting_for_the_lock_when_the_agent_goes_offline_then_it_is_refused_and_nothing_changes() {
    // GIVEN an operator's interval change for a reachable agent, admitted and
    // waiting for the change lock
    let race = RaceFixture::new();
    operator_of_busy(&race);
    let before = race.interval_of("busy");
    let held = race.fx.api.api().change_lock();
    let set = send_behind_the_lock(
        &race,
        "POST",
        "/api/agents/busy/set_interval".to_string(),
        "op",
        json!({ "interval_seconds": before + 30 }),
    );

    // WHEN the agent's route goes before the change gets the lock
    race.fx.agents_reachable.store(false, Ordering::SeqCst);
    drop(held);

    // THEN it is admitted again under the lock: 409, nothing stored, nothing queued
    assert_eq!(set.get(), 409);
    assert_eq!(race.interval_of("busy"), before);
    assert!(race.fx.api.drain_commands().is_empty());
}
