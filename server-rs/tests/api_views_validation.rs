//! `/api/views` input validation (port of the view scenarios of
//! `server_tests/api_validation_test.cpp`).

mod support;

use serde_json::json;
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level};
use support::api_config::approved_agent;
use thewatcher_server::store::ViewRecord;

fn admin_with_agent() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

fn stored_view(fx: &ApiFixture, name: &str, agent_ids: Vec<String>) -> i64 {
    fx.store
        .create_view(&ViewRecord {
            tenant_id: GLOBAL_TENANT_ID,
            name: name.to_string(),
            owner_user_id: fx.store.get_user_by_login("admin").unwrap().unwrap().user_id,
            created_at: 1,
            agent_ids,
            ..ViewRecord::default()
        })
        .unwrap()
}

// ── Limits (#69) ─────────────────────────────────────────────────────────────

#[test]
fn given_an_admin_when_a_view_name_or_agent_list_is_too_big_then_it_is_400_and_a_name_at_the_limit_is_201() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN views bound their name and agent list
    let long_name = fx.request("POST", "/api/views", "admin", Some(&json!({ "name": "v".repeat(65) })));
    let many = fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "v", "agent_ids": vec!["a1"; 1001] })),
    );
    let at_limit = fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "v".repeat(64), "agent_ids": ["a1"] })),
    );
    let empty = fx.request("POST", "/api/views", "admin", Some(&json!({ "name": "" })));

    // THEN the oversize ones are 400 and the one at the limit is 201
    assert_eq!(long_name.status, 400);
    assert_eq!(many.status, 400);
    assert_eq!(at_limit.status, 201);
    assert_eq!(empty.status, 400);
    assert_eq!(empty.body["error"], "name is required");
}

#[test]
fn given_an_admin_when_a_view_body_lacks_a_name_or_is_not_json_then_it_is_400_or_415() {
    // GIVEN an admin session
    let fx = admin_with_agent();

    // WHEN the name is missing, or the body is text/plain
    let missing = fx.request("POST", "/api/views", "admin", Some(&json!({})));
    let plain = support::api_config::send_raw(&fx, "POST", "/api/views", "admin", "text/plain", "{}");

    // THEN they are 400 and 415
    assert_eq!(missing.status, 400);
    assert_eq!(plain, 415);
}

// ── Review follow-ups ────────────────────────────────────────────────────────

struct ViewWorld {
    fx: ApiFixture,
    view_id: i64,
    path: String,
}

fn view_with_an_agent() -> ViewWorld {
    // GIVEN an admin and one real agent
    let fx = admin_with_agent();
    let created = fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "ok", "agent_ids": ["a1"] })),
    );
    assert_eq!(created.status, 201);
    let view_id = created.body["view_id"].as_i64().unwrap();
    ViewWorld {
        path: format!("/api/views/{view_id}"),
        fx,
        view_id,
    }
}

#[test]
fn given_a_view_when_one_is_created_with_an_unknown_agent_then_it_is_404_and_a_group_id_is_ignored() {
    let v = view_with_an_agent();

    // WHEN creating a view with an unknown agent, and one with a group_id that names no group
    let agent = v.fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "v", "agent_ids": ["ghost"] })),
    );
    let group = v.fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "v", "group_id": 98765 })),
    );

    // THEN the unknown agent is 404 and the group_id is ignored (views have no group)
    assert_eq!(agent.status, 404);
    assert_eq!(agent.body["error"], "agent ghost not found");
    assert_eq!(group.status, 201);
}

#[test]
fn given_a_view_when_it_is_updated_to_an_unknown_agent_then_it_is_404_and_unchanged() {
    let v = view_with_an_agent();

    // WHEN updating a view to an unknown agent
    let agent =
        v.fx.request("PUT", &v.path, "admin", Some(&json!({ "agent_ids": ["ghost"] })));

    // THEN it is 404 and the view is unchanged
    assert_eq!(agent.status, 404);
    assert_eq!(
        v.fx.store.get_view(v.view_id).unwrap().unwrap().agent_ids,
        vec!["a1".to_string()]
    );
}

#[test]
fn given_a_view_when_agent_ids_is_not_an_array_then_create_and_update_are_400() {
    let v = view_with_an_agent();

    // WHEN agent_ids is a string
    let create = v.fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "v", "agent_ids": "a1" })),
    );
    let update =
        v.fx.request("PUT", &v.path, "admin", Some(&json!({ "agent_ids": "a1" })));

    // THEN both are 400
    assert_eq!(create.status, 400);
    assert_eq!(update.status, 400);
    assert_eq!(update.body["error"], "agent_ids must be an array of agent ids");
}

#[test]
fn given_a_view_with_a_stale_agent_id_when_it_is_renamed_then_it_still_works() {
    let v = view_with_an_agent();

    // WHEN renaming a view that holds an old stale agent id
    let stale_id = stored_view(&v.fx, "stale", vec!["long-gone".into()]);
    let res = v.fx.request(
        "PUT",
        &format!("/api/views/{stale_id}"),
        "admin",
        Some(&json!({ "name": "renamed" })),
    );

    // THEN it works
    assert_eq!(res.status, 200);
}

// ── An update checks only what it adds and validates only what it supplies ──

struct StaleWorld {
    fx: ApiFixture,
    stale_id: i64,
    legacy_id: i64,
    legacy_agents: Vec<String>,
}

fn stale_world() -> StaleWorld {
    // GIVEN an admin and a view that holds a deleted agent and a very long legacy agent list
    let fx = admin_with_agent();
    let stale_id = stored_view(&fx, "stale", vec!["long-gone".into(), "a1".into()]);
    let legacy_agents: Vec<String> = (0..1001).map(|i| format!("legacy-{i}")).collect();
    let legacy_id = stored_view(&fx, "legacy", legacy_agents.clone());
    StaleWorld {
        fx,
        stale_id,
        legacy_id,
        legacy_agents,
    }
}

#[test]
fn given_a_stale_view_when_the_stored_list_is_sent_again_then_it_is_accepted() {
    let s = stale_world();

    // WHEN re-sending the stored list
    let res = s.fx.request(
        "PUT",
        &format!("/api/views/{}", s.stale_id),
        "admin",
        Some(&json!({ "agent_ids": ["long-gone", "a1"] })),
    );

    // THEN it is accepted
    assert_eq!(res.status, 200);
}

#[test]
fn given_a_stale_view_when_an_unknown_agent_is_added_then_it_is_404_and_a_real_one_is_accepted() {
    let s = stale_world();
    let path = format!("/api/views/{}", s.stale_id);

    // WHEN adding an unknown agent, then a real one
    let ghost = s.fx.request(
        "PUT",
        &path,
        "admin",
        Some(&json!({ "agent_ids": ["long-gone", "a1", "ghost"] })),
    );
    s.fx.store.upsert_agent(&approved_agent("a2")).unwrap();
    let real = s.fx.request(
        "PUT",
        &path,
        "admin",
        Some(&json!({ "agent_ids": ["long-gone", "a1", "a2"] })),
    );

    // THEN the unknown one is 404 and the real one is accepted
    assert_eq!(ghost.status, 404);
    assert_eq!(real.status, 200);
}

#[test]
fn given_a_legacy_view_with_a_long_list_when_renamed_then_it_works_and_replacing_the_list_with_the_long_one_is_400() {
    let s = stale_world();
    let path = format!("/api/views/{}", s.legacy_id);

    // WHEN renaming the legacy view, and replacing its list with the over-long one
    let rename = s.fx.request("PUT", &path, "admin", Some(&json!({ "name": "renamed" })));
    let replace =
        s.fx.request("PUT", &path, "admin", Some(&json!({ "agent_ids": s.legacy_agents })));

    // THEN renaming works, replacing the list does not
    assert_eq!(rename.status, 200);
    assert_eq!(replace.status, 400);
}

#[test]
fn given_a_stale_view_when_a_bad_name_is_supplied_then_it_is_400() {
    let s = stale_world();

    // WHEN a bad name is supplied
    let res = s.fx.request(
        "PUT",
        &format!("/api/views/{}", s.stale_id),
        "admin",
        Some(&json!({ "name": "n".repeat(65) })),
    );

    // THEN it is still 400
    assert_eq!(res.status, 400);
}

// ── Ids ──────────────────────────────────────────────────────────────────────
