//! Maintenance windows (`/api/maintenance-windows`) and their tenant scoping
//! (issue #66; port of the maintenance scenarios of
//! `server_tests/api_access_test.cpp`, plus the create/delete rules the
//! window routes enforce).

mod support;

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use support::api_agents::{post, post_raw, sign_in_default_admin};
use support::api_config::AccessWorld;
use support::engine::insert_approved_agent;
use support::faulty_sqlite::FaultySqlite;
use thewatcher_server::store::{AlertRecord, MaintenanceWindowRecord};

/// The access world, an all-agents window and one for agent-a, both of tenant A.
struct WindowWorld {
    w: AccessWorld,
    all_id: i64,
    own_id: i64,
}

fn window_world() -> WindowWorld {
    let w = AccessWorld::new();
    let all_window = MaintenanceWindowRecord {
        tenant_id: w.tenant_a,
        agent_id: "*".to_string(),
        start_ms: now_ms(),
        end_ms: now_ms() + 3_600_000,
        ..MaintenanceWindowRecord::default()
    };
    let all_id = w.store().create_maintenance_window(&all_window).unwrap();
    let own_window = MaintenanceWindowRecord {
        agent_id: "agent-a".to_string(),
        ..all_window
    };
    let own_id = w.store().create_maintenance_window(&own_window).unwrap();
    WindowWorld { w, all_id, own_id }
}

fn window_body(agent_id: &str) -> serde_json::Value {
    json!({ "agent_id": agent_id, "start_ms": now_ms(), "end_ms": now_ms() + 3_600_000, "reason": "patching" })
}

#[test]
fn given_an_all_agents_window_and_one_for_agent_a_when_a_viewer_lists_windows_then_they_see_both() {
    // GIVEN an all-agents maintenance window and one for agent-a, both of tenant A
    let w = window_world();

    // WHEN a tenant A viewer lists maintenance windows
    let res = w.w.fx.request("GET", "/api/maintenance-windows", "a_viewer", None);

    // THEN they see the all-agents window and the one for their agent
    assert_eq!(res.status, 200);
    assert_eq!(res.body.as_array().unwrap().len(), 2);
}

#[test]
fn given_a_window_of_another_tenant_when_viewers_list_windows_then_it_is_hidden_from_everyone_else() {
    // GIVEN a window for an agent of tenant B
    let w = window_world();
    let other = MaintenanceWindowRecord {
        tenant_id: w.w.tenant_b,
        agent_id: "agent-b".to_string(),
        start_ms: now_ms(),
        end_ms: now_ms() + 1000,
        ..MaintenanceWindowRecord::default()
    };
    w.w.store().create_maintenance_window(&other).unwrap();

    // WHEN a tenant A viewer, a tenant B operator and the global admin list the windows
    let viewer = w.w.fx.request("GET", "/api/maintenance-windows", "a_viewer", None);
    let tenant_b = w.w.fx.request("GET", "/api/maintenance-windows", "b_op", None);
    let admin = w.w.fx.request("GET", "/api/maintenance-windows", "admin", None);

    // THEN each sees its own tenant's windows only; the global tenant has none
    assert_eq!(viewer.body.as_array().unwrap().len(), 2);
    assert_eq!(tenant_b.body.as_array().unwrap().len(), 1);
    assert_eq!(tenant_b.body[0]["agent_id"], "agent-b");
    assert!(admin.body.as_array().unwrap().is_empty());
}

#[test]
fn given_an_all_agents_window_when_an_operator_of_its_tenant_deletes_it_then_it_is_removed() {
    // GIVEN an all-agents maintenance window of tenant A
    let w = window_world();

    // WHEN a tenant A operator deletes it ('*' means the tenant's agents, and operators manage them)
    let res = w.w.fx.request(
        "DELETE",
        &format!("/api/maintenance-windows/{}", w.all_id),
        "a_op",
        None,
    );

    // THEN it is removed
    assert_eq!(res.status, 200);
    assert_eq!(w.w.store().list_maintenance_windows(w.w.tenant_a).unwrap().len(), 1);
}

#[test]
fn given_windows_of_tenant_a_when_another_tenants_operator_or_a_viewer_deletes_them_then_it_is_403_and_they_stay() {
    // GIVEN an all-agents window and one for agent-a, of tenant A
    let w = window_world();

    // WHEN a tenant B operator, the global admin and a tenant A viewer try to delete them
    for (user, id) in [
        ("b_op", w.all_id),
        ("b_op", w.own_id),
        ("admin", w.own_id),
        ("a_viewer", w.own_id),
    ] {
        let res =
            w.w.fx
                .request("DELETE", &format!("/api/maintenance-windows/{id}"), user, None);

        // THEN each is refused
        assert_eq!(res.status, 403, "{user} {id}");
    }
    assert_eq!(w.w.store().list_maintenance_windows(w.w.tenant_a).unwrap().len(), 2);
}

#[test]
fn given_a_window_of_their_own_agent_when_a_tenant_operator_deletes_it_then_it_is_removed() {
    // GIVEN a window for agent-a
    let w = window_world();

    // WHEN a tenant A operator deletes it
    let res = w.w.fx.request(
        "DELETE",
        &format!("/api/maintenance-windows/{}", w.own_id),
        "a_op",
        None,
    );

    // THEN it is removed
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    assert_eq!(w.w.store().list_maintenance_windows(w.w.tenant_a).unwrap().len(), 1);
}

#[test]
fn given_no_such_window_when_it_is_deleted_then_it_is_a_404() {
    // GIVEN no window with id 12345
    let w = window_world();

    // WHEN an admin deletes it
    let res =
        w.w.fx
            .request("DELETE", "/api/maintenance-windows/12345", "a_admin", None);

    // THEN it is a 404 with the window message
    assert_eq!(res.status, 404);
    assert_eq!(res.body, json!({ "error": "maintenance window not found" }));
}

#[test]
fn given_a_tenant_operator_when_they_create_a_window_for_their_agent_then_it_is_stored_with_their_name_and_tenant() {
    // GIVEN a tenant A operator
    let w = window_world();

    // WHEN they create a window for agent-a
    let res = w.w.fx.request(
        "POST",
        "/api/maintenance-windows",
        "a_op",
        Some(&window_body("agent-a")),
    );

    // THEN it is stored with their name as creator, in their tenant
    assert_eq!(res.status, 200);
    let id = res.body["window_id"].as_i64().unwrap();
    let stored = w.w.store().list_maintenance_windows(w.w.tenant_a).unwrap();
    let created = stored.iter().find(|window| window.window_id == id).unwrap();
    assert_eq!(created.created_by, "a_op");
    assert_eq!(created.reason, "patching");
    assert_eq!(created.tenant_id, w.w.tenant_a);
}

#[test]
fn given_a_tenant_operator_when_they_create_an_all_agents_window_then_it_covers_their_tenant_only() {
    // GIVEN a tenant A operator
    let w = window_world();

    // WHEN they create a window for every agent
    let res =
        w.w.fx
            .request("POST", "/api/maintenance-windows", "a_op", Some(&window_body("*")));

    // THEN it is accepted and belongs to tenant A, so it does not show for tenant B
    assert_eq!(res.status, 200);
    let id = res.body["window_id"].as_i64().unwrap();
    let created = w.w.store().get_maintenance_window(id).unwrap().unwrap();
    assert_eq!((created.agent_id.as_str(), created.tenant_id), ("*", w.w.tenant_a));
    let tenant_b = w.w.fx.request("GET", "/api/maintenance-windows", "b_op", None);
    assert!(tenant_b.body.as_array().unwrap().is_empty());
}

#[test]
fn given_a_tenant_operator_when_they_create_a_window_for_another_tenants_agent_then_it_is_403_and_for_an_unknown_one_404()
 {
    // GIVEN a tenant A operator
    let w = window_world();

    // WHEN they create a window for a tenant B agent, and for an agent that does not exist
    let other = w.w.fx.request(
        "POST",
        "/api/maintenance-windows",
        "a_op",
        Some(&window_body("agent-b")),
    );
    let unknown =
        w.w.fx
            .request("POST", "/api/maintenance-windows", "a_op", Some(&window_body("ghost")));

    // THEN the other tenant's agent is refused and the unknown one is not found
    assert_eq!(other.status, 403);
    assert_eq!(
        other.body,
        json!({ "error": "maintenance window is outside your tenant" })
    );
    assert_eq!(unknown.status, 404);
    assert_eq!(w.w.store().list_maintenance_windows(w.w.tenant_b).unwrap().len(), 0);
}

#[test]
fn given_the_global_admin_when_they_create_a_window_for_a_tenant_agent_then_it_is_403() {
    // GIVEN the access world
    let w = window_world();

    // WHEN the global admin creates a window for a tenant A agent
    let res = w.w.fx.request(
        "POST",
        "/api/maintenance-windows",
        "admin",
        Some(&window_body("agent-a")),
    );

    // THEN it is refused: a global user acts inside the global tenant until it selects another
    assert_eq!(res.status, 403);
}

#[test]
fn given_an_admin_when_a_window_has_no_agent_id_then_it_covers_every_agent_of_their_tenant() {
    // GIVEN a tenant A admin
    let w = window_world();

    // WHEN they create a window without agent_id
    let body = json!({ "start_ms": now_ms(), "end_ms": now_ms() + 1000 });
    let res =
        w.w.fx
            .request("POST", "/api/maintenance-windows", "a_admin", Some(&body));

    // THEN it is stored for "*" in their tenant
    assert_eq!(res.status, 200);
    let id = res.body["window_id"].as_i64().unwrap();
    let stored = w.w.store().list_maintenance_windows(w.w.tenant_a).unwrap();
    let created = stored.iter().find(|window| window.window_id == id).unwrap();
    assert_eq!(created.agent_id, "*");
}

#[test]
fn given_a_window_when_its_end_is_not_after_its_start_then_it_is_a_400() {
    // GIVEN an admin
    let w = window_world();

    // WHEN a window ends when it starts
    let body = json!({ "start_ms": 5000, "end_ms": 5000 });
    let res =
        w.w.fx
            .request("POST", "/api/maintenance-windows", "a_admin", Some(&body));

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
