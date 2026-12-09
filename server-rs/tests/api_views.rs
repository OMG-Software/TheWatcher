//! `/api/views` access and visibility rules (port of the view scenarios of
//! `server_tests/api_access_test.cpp`, issues #60, #61, #62 and #163).

mod support;

use serde_json::json;
use support::api_config::{AccessWorld, view_names};

// ── #60 views with no group ──────────────────────────────────────────────────

fn world_with_views() -> AccessWorld {
    // GIVEN a public ungrouped view, a private ungrouped view, a view in each group and an own legacy view
    let w = AccessWorld::new();
    w.add_view("public-no-group", "admin", 0, true, &[]);
    w.add_view("private-no-group", "admin", 0, false, &[]);
    w.add_view("group-a-view", "admin", w.group_a, false, &[]);
    w.add_view("group-b-view", "admin", w.group_b, false, &[]);
    w.add_view("a-op-own-no-group", "a_op", 0, false, &[]);
    w
}

#[test]
fn given_views_when_a_group_viewer_lists_them_then_they_get_the_public_view_and_their_groups_view_only() {
    let w = world_with_views();

    // WHEN a group A viewer lists the views
    let res = w.fx.request("GET", "/api/views", "a_viewer", None);

    // THEN they get the public view and their group's view, and nothing else
    assert_eq!(res.status, 200);
    assert_eq!(view_names(&res.body), vec!["group-a-view", "public-no-group"]);
}

#[test]
fn given_views_when_a_group_operator_lists_them_then_their_own_ungrouped_view_is_listed_as_well() {
    let w = world_with_views();

    // WHEN a group A operator lists the views
    let res = w.fx.request("GET", "/api/views", "a_op", None);

    // THEN their own ungrouped view is listed as well
    assert_eq!(
        view_names(&res.body),
        vec!["a-op-own-no-group", "group-a-view", "public-no-group"]
    );
}

#[test]
fn given_views_when_a_group_viewer_opens_each_by_id_then_the_public_one_opens_and_the_others_are_refused() {
    let w = world_with_views();

    // WHEN a group A viewer opens each view by id
    let public = w.fx.request("GET", "/api/views/1", "a_viewer", None);
    let private = w.fx.request("GET", "/api/views/2", "a_viewer", None);
    let other = w.fx.request("GET", "/api/views/4", "a_viewer", None);

    // THEN the public view opens and the others are refused
    assert_eq!(public.status, 200);
    assert_eq!(private.status, 403);
    assert_eq!(private.body, json!({ "error": "forbidden" }));
    assert_eq!(other.status, 403);
}

#[test]
fn given_views_when_a_global_viewer_lists_them_then_every_view_is_listed() {
    let w = world_with_views();

    // WHEN a global viewer lists the views
    let res = w.fx.request("GET", "/api/views", "global_viewer", None);

    // THEN every view is listed
    assert_eq!(res.body.as_array().unwrap().len(), 5);
}

// ── #61 group admins and operators manage their group's views ────────────────

fn team_view() -> (AccessWorld, i64, String) {
    // GIVEN a view in group A created by a global admin
    let w = AccessWorld::new();
    let view = w.add_view("team-view", "admin", w.group_a, false, &[]);
    let path = format!("/api/views/{view}");
    (w, view, path)
}

fn view_name(w: &AccessWorld, view: i64) -> String {
    w.store().get_view(view).unwrap().unwrap().name
}

#[test]
fn given_a_group_view_when_a_group_operator_renames_it_then_the_rename_is_applied() {
    let (w, view, path) = team_view();

    // WHEN a group A operator renames it
    let res = w.fx.request("PUT", &path, "a_op", Some(&json!({ "name": "renamed" })));

    // THEN the rename is applied
    assert_eq!(res.status, 200);
    assert_eq!(res.body["name"], "renamed");
    assert_eq!(view_name(&w, view), "renamed");
}

#[test]
fn given_a_group_view_when_a_group_admin_deletes_it_then_the_view_is_gone() {
    let (w, view, path) = team_view();

    // WHEN a group A admin deletes it
    let res = w.fx.request("DELETE", &path, "a_admin", None);

    // THEN the view is gone
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    assert!(w.store().get_view(view).unwrap().is_none());
}

#[test]
fn given_a_group_view_when_a_group_viewer_tries_to_rename_or_delete_it_then_both_are_403_and_it_is_unchanged() {
    let (w, view, path) = team_view();

    // WHEN a group A viewer tries to rename or delete it
    let put = w.fx.request("PUT", &path, "a_viewer", Some(&json!({ "name": "x" })));
    let del = w.fx.request("DELETE", &path, "a_viewer", None);

    // THEN both are refused and the view is unchanged
    assert_eq!(put.status, 403);
    assert_eq!(del.status, 403);
    assert_eq!(view_name(&w, view), "team-view");
}

#[test]
fn given_a_group_view_when_an_operator_of_another_group_tries_to_rename_or_delete_it_then_both_are_403() {
    let (w, view, path) = team_view();

    // WHEN an operator of another group tries to rename or delete it
    let put = w.fx.request("PUT", &path, "b_op", Some(&json!({ "name": "x" })));
    let del = w.fx.request("DELETE", &path, "b_op", None);

    // THEN both are refused and the view is unchanged
    assert_eq!(put.status, 403);
    assert_eq!(del.status, 403);
    assert_eq!(view_name(&w, view), "team-view");
}

#[test]
fn given_a_group_view_when_a_group_operator_moves_it_into_a_foreign_group_then_it_is_400_and_the_group_is_unchanged() {
    let (w, view, path) = team_view();

    // WHEN a group A operator moves it into a group they do not belong to
    let res =
        w.fx.request("PUT", &path, "a_op", Some(&json!({ "group_id": w.group_b })));

    // THEN the move is rejected and the group is unchanged
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "view group is outside the user's groups");
    assert_eq!(w.store().get_view(view).unwrap().unwrap().group_id, w.group_a);
}

#[test]
fn given_a_public_ungrouped_view_when_a_group_admin_tries_to_delete_it_then_it_is_403() {
    // GIVEN a public ungrouped view owned by a global admin
    let w = AccessWorld::new();
    let view = w.add_view("everyone", "admin", 0, true, &[]);

    // WHEN a group A admin tries to delete it
    let res = w.fx.request("DELETE", &format!("/api/views/{view}"), "a_admin", None);

    // THEN it is refused: public ungrouped views belong to their owner and global operators
    assert_eq!(res.status, 403);
    assert!(w.store().get_view(view).unwrap().is_some());
}

#[test]
fn given_an_own_private_ungrouped_view_when_a_group_operator_renames_it_then_the_rename_succeeds() {
    // GIVEN a group operator who owns a private ungrouped view
    let w = AccessWorld::new();
    let view = w.add_view("mine", "a_op", 0, false, &[]);

    // WHEN they rename it without touching its group
    let res = w.fx.request(
        "PUT",
        &format!("/api/views/{view}"),
        "a_op",
        Some(&json!({ "name": "still-mine" })),
    );

    // THEN the rename succeeds
    assert_eq!(res.status, 200);
    assert_eq!(view_name(&w, view), "still-mine");
}

// ── #62 a view group must exist ──────────────────────────────────────────────

#[test]
fn given_a_global_admin_when_they_create_a_view_in_a_group_that_does_not_exist_then_it_is_404() {
    // GIVEN a global admin
    let w = AccessWorld::new();

    // WHEN they create a view in a group that does not exist
    let res = w.fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "ghost", "group_id": 999 })),
    );

    // THEN it is rejected
    assert_eq!(res.status, 404);
    assert_eq!(res.body["error"], "group 999 not found");
    assert!(w.store().list_views(0).unwrap().is_empty());
}

// ── #163 views never reveal agents the caller cannot see ─────────────────────

fn mixed_view() -> (AccessWorld, i64, String) {
    // GIVEN a group A view that references an agent of group A and an agent of group B
    let w = AccessWorld::new();
    let view = w.add_view("mixed", "admin", w.group_a, false, &["agent-a", "agent-b"]);
    let path = format!("/api/views/{view}");
    (w, view, path)
}

#[test]
fn given_a_mixed_view_when_a_group_viewer_reads_the_list_and_the_view_then_the_foreign_agent_is_not_disclosed() {
    let (w, _, path) = mixed_view();

    // WHEN a group A viewer reads the list and the single view
    let list = w.fx.request("GET", "/api/views", "a_viewer", None);
    let one = w.fx.request("GET", &path, "a_viewer", None);

    // THEN agent-b is not disclosed
    assert_eq!(list.body[0]["agent_ids"], json!(["agent-a"]));
    assert_eq!(one.body["agent_ids"], json!(["agent-a"]));
}

#[test]
fn given_a_mixed_view_when_a_global_admin_reads_it_then_both_agents_are_listed() {
    let (w, _, path) = mixed_view();

    // WHEN a global admin reads the view
    let one = w.fx.request("GET", &path, "admin", None);

    // THEN both agents are listed
    assert_eq!(one.body["agent_ids"], json!(["agent-a", "agent-b"]));
}

#[test]
fn given_a_mixed_view_when_a_group_operator_renames_it_then_the_response_hides_the_foreign_agent_but_the_store_keeps_it()
 {
    let (w, view, path) = mixed_view();

    // WHEN a group A operator renames the view
    let res = w.fx.request(
        "PUT",
        &path,
        "a_op",
        Some(&json!({ "name": "renamed", "agent_ids": ["agent-a"] })),
    );

    // THEN the response hides agent-b but the stored view keeps it
    assert_eq!(res.status, 200);
    assert_eq!(res.body["agent_ids"], json!(["agent-a"]));
    let stored = w.store().get_view(view).unwrap().unwrap().agent_ids;
    assert_eq!(stored.len(), 2);
    assert!(stored.contains(&"agent-b".to_string()));
}

#[test]
fn given_a_mixed_view_when_a_group_operator_adds_an_agent_of_another_group_then_the_edit_is_rejected() {
    let (w, _, path) = mixed_view();

    // WHEN a group A operator adds an agent of another group
    let res = w.fx.request(
        "PUT",
        &path,
        "a_op",
        Some(&json!({ "agent_ids": ["agent-a", "agent-b"] })),
    );

    // THEN the edit is rejected
    assert_eq!(res.status, 400);
}

#[test]
fn given_a_group_operator_when_they_create_a_view_with_a_foreign_agent_or_group_then_it_is_400() {
    // GIVEN a group A operator
    let w = AccessWorld::new();

    // WHEN they create views referencing another group's agent, no group, or another group
    let foreign_agent = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "v", "group_id": w.group_a, "agent_ids": ["agent-b"] })),
    );
    let no_group =
        w.fx.request("POST", "/api/views", "a_op", Some(&json!({ "name": "v" })));
    let foreign_group = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "v", "group_id": w.group_b })),
    );
    let negative = w.fx.request(
        "POST",
        "/api/views",
        "g_op",
        Some(&json!({ "name": "v", "group_id": -1 })),
    );

    // THEN each is a 400 with its message and nothing is stored
    assert_eq!(
        foreign_agent.body["error"],
        "view references an agent outside your access"
    );
    assert_eq!(no_group.body["error"], "view group is outside the user's groups");
    assert_eq!(foreign_group.body["error"], "view group is outside the user's groups");
    assert_eq!(negative.body["error"], "group_id must not be negative");
    assert!(w.store().list_views(0).unwrap().is_empty());
}

#[test]
fn given_a_group_operator_when_they_create_a_view_in_their_group_then_it_is_201_with_their_name_as_owner() {
    // GIVEN a group A operator
    let w = AccessWorld::new();

    // WHEN they create a view in their group
    let res = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "mine", "group_id": w.group_a, "agent_ids": ["agent-a"], "is_public": true })),
    );

    // THEN it is 201 and carries the owner
    assert_eq!(res.status, 201);
    assert_eq!(res.body["owner_username"], "a_op");
    assert_eq!(res.body["group_id"], w.group_a);
    assert_eq!(res.body["is_public"], true);
    assert_eq!(res.body["agent_ids"], json!(["agent-a"]));
    let id = res.body["view_id"].as_i64().unwrap();
    assert_eq!(w.store().get_view(id).unwrap().unwrap().name, "mine");
}

#[test]
fn given_a_viewer_when_they_create_update_or_delete_a_view_then_it_is_403() {
    // GIVEN the access world and a view
    let w = AccessWorld::new();
    let view = w.add_view("v", "admin", 0, true, &[]);

    // WHEN a viewer writes
    // THEN each is 403
    assert_eq!(
        w.fx.request("POST", "/api/views", "a_viewer", Some(&json!({ "name": "x" })))
            .status,
        403
    );
    assert_eq!(
        w.fx.request("PUT", &format!("/api/views/{view}"), "global_viewer", Some(&json!({})))
            .status,
        403
    );
    assert_eq!(
        w.fx.request("DELETE", &format!("/api/views/{view}"), "global_viewer", None)
            .status,
        403
    );
}
