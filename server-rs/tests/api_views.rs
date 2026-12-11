//! `/api/views` access and visibility rules (port of the view scenarios of
//! `server_tests/api_access_test.cpp`, issues #60, #61, #62 and #163, in the
//! tenant model of ADR-0018 and ADR-0019): a view belongs to a tenant and to
//! its owner, is visible to its owner or, when public, to the whole tenant,
//! and names only the tenant's agents.

mod support;

use serde_json::json;
use support::api_config::{AccessWorld, view_names};

// ── #60 visibility: own or public, within the tenant ─────────────────────────

fn world_with_views() -> AccessWorld {
    // GIVEN, in tenant A, a public view and a private view of its admin and a private view of its operator,
    // and a public view of tenant B and of the global tenant
    let w = AccessWorld::new();
    w.add_view("public-a", "a_admin", true, &[]);
    w.add_view("private-a-admin", "a_admin", false, &[]);
    w.add_view("private-a-op", "a_op", false, &[]);
    w.add_view("public-b", "b_op", true, &[]);
    w.add_view("public-global", "admin", true, &[]);
    w
}

#[test]
fn given_views_when_a_viewer_lists_them_then_they_get_the_tenants_public_view_only() {
    let w = world_with_views();

    // WHEN a tenant A viewer lists the views
    let res = w.fx.request("GET", "/api/views", "a_viewer", None);

    // THEN they get the public view of their tenant, and nothing else
    assert_eq!(res.status, 200);
    assert_eq!(view_names(&res.body), vec!["public-a"]);
}

#[test]
fn given_views_when_an_operator_or_an_admin_lists_them_then_their_own_private_views_are_listed_as_well() {
    let w = world_with_views();

    // WHEN a tenant A operator and a tenant A admin list the views
    let operator = w.fx.request("GET", "/api/views", "a_op", None);
    let admin = w.fx.request("GET", "/api/views", "a_admin", None);

    // THEN each gets the public view and its own private one, never another user's private view
    assert_eq!(view_names(&operator.body), vec!["private-a-op", "public-a"]);
    assert_eq!(view_names(&admin.body), vec!["private-a-admin", "public-a"]);
}

#[test]
fn given_views_in_several_tenants_when_users_of_each_list_them_then_no_tenant_sees_another_tenants_views() {
    let w = world_with_views();

    // WHEN a tenant B operator, the global viewer and the global admin list the views
    let tenant_b = w.fx.request("GET", "/api/views", "b_op", None);
    let global_viewer = w.fx.request("GET", "/api/views", "global_viewer", None);
    let global_admin = w.fx.request("GET", "/api/views", "admin", None);

    // THEN each sees only the views of its own tenant
    assert_eq!(view_names(&tenant_b.body), vec!["public-b"]);
    assert_eq!(view_names(&global_viewer.body), vec!["public-global"]);
    assert_eq!(view_names(&global_admin.body), vec!["public-global"]);
}

#[test]
fn given_views_when_a_viewer_opens_each_by_id_then_the_public_one_opens_and_the_others_are_refused() {
    let w = world_with_views();
    // The views were added in order: public-a, private-a-admin, private-a-op, public-b, public-global.

    // WHEN a tenant A viewer opens each view by id
    let public = w.fx.request("GET", "/api/views/1", "a_viewer", None);
    let private = w.fx.request("GET", "/api/views/2", "a_viewer", None);
    let other_tenant = w.fx.request("GET", "/api/views/4", "a_viewer", None);
    let unknown = w.fx.request("GET", "/api/views/99", "a_viewer", None);

    // THEN the public view opens, a private one and another tenant's are 403, an unknown id is 404
    assert_eq!(public.status, 200);
    assert_eq!(private.status, 403);
    assert_eq!(private.body, json!({ "error": "forbidden" }));
    assert_eq!(other_tenant.status, 403);
    assert_eq!(unknown.status, 404);
}

#[test]
fn given_a_public_view_of_another_tenant_when_the_global_admin_opens_it_then_it_is_403() {
    let w = world_with_views();

    // WHEN the global admin (phase 1: acting in the global tenant only) opens a tenant A public view
    let res = w.fx.request("GET", "/api/views/1", "admin", None);

    // THEN it is refused
    assert_eq!(res.status, 403);
}

// ── #61 owners, operators and admins manage views ────────────────────────────

fn team_view() -> (AccessWorld, i64, String) {
    // GIVEN a public view of tenant A created by its admin
    let w = AccessWorld::new();
    let view = w.add_view("team-view", "a_admin", true, &[]);
    let path = format!("/api/views/{view}");
    (w, view, path)
}

fn view_name(w: &AccessWorld, view: i64) -> String {
    w.store().get_view(view).unwrap().unwrap().name
}

#[test]
fn given_a_public_view_when_an_operator_of_its_tenant_renames_it_then_the_rename_is_applied() {
    let (w, view, path) = team_view();

    // WHEN a tenant A operator renames it
    let res = w.fx.request("PUT", &path, "a_op", Some(&json!({ "name": "renamed" })));

    // THEN the rename is applied
    assert_eq!(res.status, 200);
    assert_eq!(res.body["name"], "renamed");
    assert_eq!(view_name(&w, view), "renamed");
}

#[test]
fn given_a_public_view_when_an_admin_of_its_tenant_deletes_it_then_the_view_is_gone() {
    let (w, view, path) = team_view();

    // WHEN a tenant A operator who is not its owner deletes it
    let res = w.fx.request("DELETE", &path, "a_op", None);

    // THEN the view is gone
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    assert!(w.store().get_view(view).unwrap().is_none());
}

#[test]
fn given_a_public_view_when_a_viewer_tries_to_rename_or_delete_it_then_both_are_403_and_it_is_unchanged() {
    let (w, view, path) = team_view();

    // WHEN a tenant A viewer tries to rename or delete it
    let put = w.fx.request("PUT", &path, "a_viewer", Some(&json!({ "name": "x" })));
    let del = w.fx.request("DELETE", &path, "a_viewer", None);

    // THEN both are refused and the view is unchanged
    assert_eq!(put.status, 403);
    assert_eq!(del.status, 403);
    assert_eq!(view_name(&w, view), "team-view");
}

#[test]
fn given_a_public_view_when_an_operator_of_another_tenant_or_the_global_admin_tries_to_rename_or_delete_it_then_both_are_403()
 {
    let (w, view, path) = team_view();

    // WHEN an operator of tenant B and the global admin try to rename or delete it
    for user in ["b_op", "admin"] {
        let put = w.fx.request("PUT", &path, user, Some(&json!({ "name": "x" })));
        let del = w.fx.request("DELETE", &path, user, None);

        // THEN both are refused and the view is unchanged
        assert_eq!(put.status, 403, "{user}");
        assert_eq!(del.status, 403, "{user}");
    }
    assert_eq!(view_name(&w, view), "team-view");
}

#[test]
fn given_a_private_view_when_an_operator_who_does_not_own_it_tries_to_rename_or_delete_it_then_both_are_403() {
    // GIVEN a private view of the tenant A admin
    let w = AccessWorld::new();
    let view = w.add_view("secret", "a_admin", false, &[]);
    let path = format!("/api/views/{view}");

    // WHEN a tenant A operator tries to rename or delete it
    let put = w.fx.request("PUT", &path, "a_op", Some(&json!({ "name": "x" })));
    let del = w.fx.request("DELETE", &path, "a_op", None);

    // THEN both are refused: only a public view is the operators' to manage
    assert_eq!(put.status, 403);
    assert_eq!(del.status, 403);
    assert_eq!(view_name(&w, view), "secret");
}

#[test]
fn given_an_own_private_view_when_its_operator_renames_it_then_the_rename_succeeds() {
    // GIVEN an operator who owns a private view
    let w = AccessWorld::new();
    let view = w.add_view("mine", "a_op", false, &[]);

    // WHEN they rename it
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

#[test]
fn given_an_own_view_when_its_operator_makes_it_public_then_the_tenant_sees_it_and_can_manage_it() {
    // GIVEN an operator who owns a private view
    let w = AccessWorld::new();
    let view = w.add_view("mine", "a_op", false, &[]);
    let path = format!("/api/views/{view}");
    assert_eq!(w.fx.request("GET", &path, "a_viewer", None).status, 403);

    // WHEN they make it public
    let res = w.fx.request("PUT", &path, "a_op", Some(&json!({ "is_public": true })));

    // THEN a viewer of the tenant can read it, and the tenant's admin can rename it
    assert_eq!(res.status, 200);
    assert_eq!(w.fx.request("GET", &path, "a_viewer", None).status, 200);
    let admin =
        w.fx.request("PUT", &path, "a_admin", Some(&json!({ "name": "shared" })));
    assert_eq!(admin.status, 200);
    assert_eq!(view_name(&w, view), "shared");
}

// ── an owner keeps their view at any level (ADR-0019) ────────────────────────
//
// A viewer cannot create a view, but one who was an operator when they made it
// still owns it. They may edit and delete it; publishing a private view shows
// it to the whole tenant, so that alone still needs an operator or admin.

fn viewer_owned(is_public: bool) -> (AccessWorld, i64, String) {
    // GIVEN a view owned by the tenant A viewer, as if made before they were moved to viewer
    let w = AccessWorld::new();
    let view = w.add_view("kept", "a_viewer", is_public, &[]);
    let path = format!("/api/views/{view}");
    (w, view, path)
}

#[test]
fn given_an_own_private_view_when_its_owner_is_a_viewer_and_renames_it_and_adds_an_agent_then_both_are_applied() {
    let (w, view, path) = viewer_owned(false);

    // WHEN they rename it and add their tenant's agent
    let res = w.fx.request(
        "PUT",
        &path,
        "a_viewer",
        Some(&json!({ "name": "renamed", "agent_ids": ["agent-a"] })),
    );

    // THEN both are applied and the view stays private
    assert_eq!(res.status, 200);
    let stored = w.store().get_view(view).unwrap().unwrap();
    assert_eq!(stored.name, "renamed");
    assert_eq!(stored.agent_ids, vec!["agent-a".to_string()]);
    assert!(!stored.is_public);
}

#[test]
fn given_an_own_private_view_when_its_owner_is_a_viewer_and_deletes_it_then_it_is_gone() {
    let (w, view, path) = viewer_owned(false);

    // WHEN they delete it
    let res = w.fx.request("DELETE", &path, "a_viewer", None);

    // THEN the view is gone
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    assert!(w.store().get_view(view).unwrap().is_none());
}

#[test]
fn given_an_own_private_view_when_its_owner_is_a_viewer_and_makes_it_public_then_it_is_403_and_nothing_is_changed() {
    let (w, view, path) = viewer_owned(false);

    // WHEN they rename it and make it public in one request
    let res = w.fx.request(
        "PUT",
        &path,
        "a_viewer",
        Some(&json!({ "name": "published", "is_public": true })),
    );

    // THEN it is refused, saying who may publish, and nothing of the request is stored
    assert_eq!(res.status, 403);
    assert_eq!(res.body["error"], "only an operator or admin can make a view public");
    let stored = w.store().get_view(view).unwrap().unwrap();
    assert_eq!(stored.name, "kept");
    assert!(!stored.is_public);
}

#[test]
fn given_an_own_public_view_when_its_owner_is_a_viewer_then_they_can_rename_it_make_it_private_and_delete_it() {
    let (w, view, path) = viewer_owned(true);

    // WHEN they rename it, sending its public flag unchanged
    let rename = w.fx.request(
        "PUT",
        &path,
        "a_viewer",
        Some(&json!({ "name": "renamed", "is_public": true })),
    );
    // AND then make it private
    let private =
        w.fx.request("PUT", &path, "a_viewer", Some(&json!({ "is_public": false })));

    // THEN both are applied: the flag was not changed to public, so no operator is needed
    assert_eq!(rename.status, 200);
    assert_eq!(private.status, 200);
    let stored = w.store().get_view(view).unwrap().unwrap();
    assert_eq!(stored.name, "renamed");
    assert!(!stored.is_public);

    // WHEN they delete it
    let del = w.fx.request("DELETE", &path, "a_viewer", None);

    // THEN it is gone
    assert_eq!(del.status, 200);
    assert!(w.store().get_view(view).unwrap().is_none());
}

#[test]
fn given_an_own_view_of_a_viewer_when_another_viewer_of_the_tenant_tries_to_rename_or_delete_it_then_both_are_403() {
    // GIVEN a public view owned by the tenant A viewer, and a second viewer of tenant A
    let (w, view, path) = viewer_owned(true);
    w.fx.add_user_in(w.tenant_a, "a_viewer_2", support::api::Level::Viewer);

    // WHEN the second viewer tries to rename or delete it
    let put = w.fx.request("PUT", &path, "a_viewer_2", Some(&json!({ "name": "x" })));
    let del = w.fx.request("DELETE", &path, "a_viewer_2", None);

    // THEN both are refused: only its owner, or an operator or admin for a public view, may
    assert_eq!(put.status, 403);
    assert_eq!(del.status, 403);
    assert_eq!(view_name(&w, view), "kept");
}

// ── #62 a view has no group ──────────────────────────────────────────────────

#[test]
fn given_a_create_with_a_group_id_when_an_operator_posts_it_then_the_field_is_ignored_and_the_view_has_no_group() {
    // GIVEN a tenant A operator
    let w = AccessWorld::new();

    // WHEN they create a view with a group_id, as an older dashboard sends it
    let res = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "ghost", "group_id": 999 })),
    );

    // THEN it is created and the answer has no group_id
    assert_eq!(res.status, 201);
    assert!(res.body.get("group_id").is_none());
    assert!(res.body.get("owner_username").is_none());
}

// ── #163 a view names only the tenant's agents ───────────────────────────────

fn view_with_agent() -> (AccessWorld, i64, String) {
    // GIVEN a public view of tenant A that references agent-a
    let w = AccessWorld::new();
    let view = w.add_view("with-agent", "a_admin", true, &["agent-a"]);
    let path = format!("/api/views/{view}");
    (w, view, path)
}

#[test]
fn given_a_view_with_an_agent_when_viewers_of_its_tenant_read_the_list_and_the_view_then_the_agent_is_listed() {
    let (w, _, path) = view_with_agent();

    // WHEN a tenant A viewer reads the list and the single view
    let list = w.fx.request("GET", "/api/views", "a_viewer", None);
    let one = w.fx.request("GET", &path, "a_viewer", None);

    // THEN agent-a is listed in both
    assert_eq!(list.body[0]["agent_ids"], json!(["agent-a"]));
    assert_eq!(one.body["agent_ids"], json!(["agent-a"]));
}

#[test]
fn given_a_view_with_an_agent_when_an_operator_adds_an_agent_of_another_tenant_then_the_edit_is_rejected_and_the_view_is_unchanged()
 {
    let (w, view, path) = view_with_agent();

    // WHEN a tenant A operator adds an agent of tenant B
    let res = w.fx.request(
        "PUT",
        &path,
        "a_op",
        Some(&json!({ "agent_ids": ["agent-a", "agent-b"] })),
    );

    // THEN the edit is rejected with a 400 and the view still names agent-a only
    assert_eq!(res.status, 400);
    assert_eq!(res.body["error"], "view references an agent outside your tenant");
    assert_eq!(w.store().get_view(view).unwrap().unwrap().agent_ids, vec!["agent-a"]);
}

#[test]
fn given_a_view_with_an_agent_when_an_operator_adds_an_unknown_agent_then_it_is_404() {
    let (w, view, path) = view_with_agent();

    // WHEN a tenant A operator adds an agent that does not exist
    let res = w.fx.request(
        "PUT",
        &path,
        "a_op",
        Some(&json!({ "agent_ids": ["agent-a", "ghost"] })),
    );

    // THEN it is a 404 and the view is unchanged
    assert_eq!(res.status, 404);
    assert_eq!(w.store().get_view(view).unwrap().unwrap().agent_ids, vec!["agent-a"]);
}

#[test]
fn given_a_view_with_an_agent_when_an_operator_keeps_it_and_renames_the_view_then_the_agent_stays() {
    let (w, view, path) = view_with_agent();

    // WHEN a tenant A operator renames the view and sends its agent list back unchanged
    let res = w.fx.request(
        "PUT",
        &path,
        "a_op",
        Some(&json!({ "name": "renamed", "agent_ids": ["agent-a"] })),
    );

    // THEN the rename is applied and the agent stays
    assert_eq!(res.status, 200);
    assert_eq!(res.body["agent_ids"], json!(["agent-a"]));
    assert_eq!(w.store().get_view(view).unwrap().unwrap().agent_ids, vec!["agent-a"]);
}

#[test]
fn given_an_operator_when_they_create_a_view_with_an_agent_of_another_tenant_or_an_unknown_one_then_400_and_404() {
    // GIVEN a tenant A operator
    let w = AccessWorld::new();

    // WHEN they create views referencing a tenant B agent, and an unknown agent
    let foreign_agent = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "v", "agent_ids": ["agent-b"] })),
    );
    let unknown_agent = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "v", "agent_ids": ["ghost"] })),
    );

    // THEN the first is a 400 and the second a 404, each with its message, and nothing is stored
    assert_eq!(foreign_agent.status, 400);
    assert_eq!(
        foreign_agent.body["error"],
        "view references an agent outside your tenant"
    );
    assert_eq!(unknown_agent.status, 404);
    assert_eq!(unknown_agent.body["error"], "agent ghost not found");
    assert!(w.store().list_views(w.tenant_a, 0).unwrap().is_empty());
}

#[test]
fn given_the_global_admin_when_they_create_a_view_with_a_tenant_agent_then_it_is_400() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN the global admin creates a view naming a tenant A agent
    let res = w.fx.request(
        "POST",
        "/api/views",
        "admin",
        Some(&json!({ "name": "v", "agent_ids": ["agent-a"] })),
    );

    // THEN it is refused: the global tenant has no such agent
    assert_eq!(res.status, 400);
}

#[test]
fn given_an_operator_when_they_create_a_view_with_their_agent_then_it_is_201_with_their_login_as_owner() {
    // GIVEN a tenant A operator
    let w = AccessWorld::new();
    let operator = w.store().get_user_by_login("a_op").unwrap().unwrap();

    // WHEN they create a public view of their tenant's agent
    let res = w.fx.request(
        "POST",
        "/api/views",
        "a_op",
        Some(&json!({ "name": "mine", "agent_ids": ["agent-a"], "is_public": true })),
    );

    // THEN it is 201 and carries the owner, with no group
    assert_eq!(res.status, 201);
    assert_eq!(res.body["owner_login"], "a_op");
    assert_eq!(res.body["owner_user_id"], operator.user_id);
    assert_eq!(res.body["is_public"], true);
    assert_eq!(res.body["agent_ids"], json!(["agent-a"]));
    let id = res.body["view_id"].as_i64().unwrap();
    let stored = w.store().get_view(id).unwrap().unwrap();
    assert_eq!(stored.name, "mine");
    assert_eq!(stored.tenant_id, w.tenant_a);
}

#[test]
fn given_a_viewer_when_they_create_a_view_or_update_or_delete_another_users_view_then_it_is_403() {
    // GIVEN the access world and a public view of the tenant A admin
    let w = AccessWorld::new();
    let view = w.add_view("v", "a_admin", true, &[]);

    // WHEN a viewer writes
    // THEN each is 403
    assert_eq!(
        w.fx.request("POST", "/api/views", "a_viewer", Some(&json!({ "name": "x" })))
            .status,
        403
    );
    assert_eq!(
        w.fx.request("PUT", &format!("/api/views/{view}"), "a_viewer", Some(&json!({})))
            .status,
        403
    );
    assert_eq!(
        w.fx.request("DELETE", &format!("/api/views/{view}"), "a_viewer", None)
            .status,
        403
    );
}
