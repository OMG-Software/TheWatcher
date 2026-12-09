//! Maintenance windows (`/api/maintenance-windows`) and their group scoping
//! (issue #66; port of the maintenance scenarios of
//! `server_tests/api_access_test.cpp`, plus the create/delete rules the
//! window routes enforce).

mod support;

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use support::api_agents::{post, post_raw, sign_in_default_admin};
use support::engine::insert_approved_agent;
use support::faulty_sqlite::FaultySqlite;
use thewatcher_server::store::{AlertRecord, MaintenanceWindowRecord};

/// Two groups, a user per interesting role, an agent per group, an all-agents
/// window and one for agent-a.
struct WindowWorld {
    fx: ApiFixture,
    all_id: i64,
    own_id: i64,
}

fn window_world() -> WindowWorld {
    let fx = ApiFixture::new();
    let group_a = fx.add_group("Group A");
    let group_b = fx.add_group("Group B");
    fx.add_user("admin", "global_admin", &[]);
    fx.add_user("a_op", "group_operator", &[group_a]);
    fx.add_user("a_viewer", "group_viewer", &[group_a]);
    fx.add_agent("agent-a", true, &[group_a]);
    fx.add_agent("agent-b", true, &[group_b]);
    let all_window = MaintenanceWindowRecord {
        agent_id: "*".to_string(),
        start_ms: now_ms(),
        end_ms: now_ms() + 3_600_000,
        ..MaintenanceWindowRecord::default()
    };
    let all_id = fx.store.create_maintenance_window(&all_window).unwrap();
    let own_window = MaintenanceWindowRecord {
        agent_id: "agent-a".to_string(),
        ..all_window
    };
    let own_id = fx.store.create_maintenance_window(&own_window).unwrap();
    WindowWorld { fx, all_id, own_id }
}

fn window_body(agent_id: &str) -> serde_json::Value {
    json!({ "agent_id": agent_id, "start_ms": now_ms(), "end_ms": now_ms() + 3_600_000, "reason": "patching" })
}

#[test]
fn given_an_all_agents_window_and_one_for_agent_a_when_a_group_viewer_lists_windows_then_they_see_both() {
    // GIVEN an all-agents maintenance window and one for agent-a
    let w = window_world();

    // WHEN a group viewer lists maintenance windows
    let res = w.fx.request("GET", "/api/maintenance-windows", "a_viewer", None);

    // THEN they see the all-agents window and the one for their agent
    assert_eq!(res.status, 200);
    assert_eq!(res.body.as_array().unwrap().len(), 2);
}

#[test]
fn given_a_window_for_another_groups_agent_when_a_group_viewer_lists_windows_then_it_is_hidden() {
    // GIVEN a window for an agent of group B
    let w = window_world();
    let other = MaintenanceWindowRecord {
        agent_id: "agent-b".to_string(),
        start_ms: now_ms(),
        end_ms: now_ms() + 1000,
        ..MaintenanceWindowRecord::default()
    };
    w.fx.store.create_maintenance_window(&other).unwrap();

    // WHEN a group A viewer and a global admin list the windows
    let viewer = w.fx.request("GET", "/api/maintenance-windows", "a_viewer", None);
    let admin = w.fx.request("GET", "/api/maintenance-windows", "admin", None);

    // THEN the viewer does not see it and the admin does
    assert_eq!(viewer.body.as_array().unwrap().len(), 2);
    assert_eq!(admin.body.as_array().unwrap().len(), 3);
}

#[test]
fn given_an_all_agents_window_when_a_group_operator_tries_to_delete_it_then_it_is_read_only_to_them() {
    // GIVEN an all-agents maintenance window
    let w = window_world();

    // WHEN a group operator tries to delete the all-agents window
    let res = w.fx.request(
        "DELETE",
        &format!("/api/maintenance-windows/{}", w.all_id),
        "a_op",
        None,
    );

    // THEN it is read-only to them
    assert_eq!(res.status, 403);
    assert_eq!(w.fx.store.list_maintenance_windows().unwrap().len(), 2);
}

#[test]
fn given_a_window_of_their_own_agent_when_a_group_operator_deletes_it_then_it_is_removed() {
    // GIVEN a window for agent-a
    let w = window_world();

    // WHEN a group A operator deletes it
    let res = w.fx.request(
        "DELETE",
        &format!("/api/maintenance-windows/{}", w.own_id),
        "a_op",
        None,
    );

    // THEN it is removed
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    assert_eq!(w.fx.store.list_maintenance_windows().unwrap().len(), 1);
}

#[test]
fn given_no_such_window_when_it_is_deleted_then_it_is_a_404() {
    // GIVEN no window with id 12345
    let w = window_world();

    // WHEN an admin deletes it
    let res = w.fx.request("DELETE", "/api/maintenance-windows/12345", "admin", None);

    // THEN it is a 404 with the window message
    assert_eq!(res.status, 404);
    assert_eq!(res.body, json!({ "error": "maintenance window not found" }));
}

#[test]
fn given_a_group_operator_when_they_create_a_window_for_their_agent_then_it_is_stored_with_their_name() {
    // GIVEN a group A operator
    let w = window_world();

    // WHEN they create a window for agent-a
    let res = w.fx.request(
        "POST",
        "/api/maintenance-windows",
        "a_op",
        Some(&window_body("agent-a")),
    );

    // THEN it is stored with their name as creator
    assert_eq!(res.status, 200);
    let id = res.body["window_id"].as_i64().unwrap();
    let stored = w.fx.store.list_maintenance_windows().unwrap();
    let created = stored.iter().find(|window| window.window_id == id).unwrap();
    assert_eq!(created.created_by, "a_op");
    assert_eq!(created.reason, "patching");
}

#[test]
fn given_a_group_operator_when_they_create_an_all_agents_window_or_one_for_another_group_then_both_are_403() {
    // GIVEN a group A operator
    let w = window_world();

    // WHEN they create a window for every agent, and one for a group B agent
    let all =
        w.fx.request("POST", "/api/maintenance-windows", "a_op", Some(&window_body("*")));
    let other = w.fx.request(
        "POST",
        "/api/maintenance-windows",
        "a_op",
        Some(&window_body("agent-b")),
    );

    // THEN both are refused
    assert_eq!(all.status, 403);
    assert_eq!(other.status, 403);
    assert_eq!(
        all.body,
        json!({ "error": "maintenance window is outside the user's groups" })
    );
}

#[test]
fn given_a_global_admin_when_a_window_has_no_agent_id_then_it_covers_every_agent() {
    // GIVEN a global admin
    let w = window_world();

    // WHEN they create a window without agent_id
    let body = json!({ "start_ms": now_ms(), "end_ms": now_ms() + 1000 });
    let res = w.fx.request("POST", "/api/maintenance-windows", "admin", Some(&body));

    // THEN it is stored for "*"
    assert_eq!(res.status, 200);
    let id = res.body["window_id"].as_i64().unwrap();
    let stored = w.fx.store.list_maintenance_windows().unwrap();
    assert_eq!(
        stored.iter().find(|window| window.window_id == id).unwrap().agent_id,
        "*"
    );
}

#[test]
fn given_a_window_when_its_end_is_not_after_its_start_then_it_is_a_400() {
    // GIVEN a global admin
    let w = window_world();

    // WHEN a window ends when it starts
    let body = json!({ "start_ms": 5000, "end_ms": 5000 });
    let res = w.fx.request("POST", "/api/maintenance-windows", "admin", Some(&body));

    // THEN it is a 400 naming the rule
    assert_eq!(res.status, 400);
    assert_eq!(res.body, json!({ "error": "end_ms must be after start_ms" }));
}

#[test]
fn given_a_window_body_when_it_is_posted_as_text_plain_then_it_is_a_415() {
    // GIVEN an admin signed in with the default account
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN a window body is posted as text/plain
    let res = post_raw(&fx, "/api/maintenance-windows", "text/plain", "{}");

    // THEN it is a 415
    assert_eq!(res.status, 415);
    assert_eq!(res.json(), json!({ "error": "Content-Type must be application/json" }));
}

#[test]
fn given_clearing_alerts_fails_when_an_operator_starts_maintenance_then_it_is_500_and_the_agent_is_not_in_maintenance()
{
    // GIVEN an agent with an active alert, on a database that refuses to change alerts
    let faulty = FaultySqlite::new();
    insert_approved_agent(faulty.store.as_ref(), "a1");
    faulty
        .store
        .insert_alert(&AlertRecord {
            agent_id: "a1".to_string(),
            indicator: "cpu".to_string(),
            old_status: "green".to_string(),
            new_status: "red".to_string(),
            created_at: now_ms(),
            ..AlertRecord::default()
        })
        .expect("insert an alert");
    let mut fx = ApiFixture::with_store(std::sync::Arc::clone(&faulty.store), |_| {});
    sign_in_default_admin(&mut fx);
    faulty.fail("UPDATE", "alerts");

    // WHEN an operator starts maintenance
    let reply = post(&fx, "/api/agents/a1/maintenance", &json!({ "reason": "patching" }));

    // THEN the request fails and the agent is not left in maintenance with its alert open
    assert_eq!(reply.status, 500);
    let agent = faulty.store.get_agent("a1").expect("agent").expect("the agent");
    assert!(!agent.maintenance);
}
