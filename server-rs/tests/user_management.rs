//! User management inside tenants (issue #64; ADR-0018 to ADR-0020).
//!
//! - A user is created by an admin of a tenant, in one of the tenant's three
//!   groups, with an email address as login.
//! - A user's level is the highest of their groups and changes only through
//!   `POST /api/groups/:id/members` and `DELETE /api/groups/:id/members/:user_id`.
//! - The tenant's last enabled admin cannot leave admin, be disabled or be
//!   deleted, and the check lives in the store so concurrent requests cannot
//!   both pass it. The built-in admin never leaves admin.
//! - An admin acts on the users of their own tenant and nothing beyond.
//! - Level changes apply to live sessions on their next request: a session
//!   stores only the user id and the level is read on every request.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use serde_json::{Value, json};
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level};
use support::captured_log::CapturedLog;
use thewatcher_server::store::{BUILT_IN_ADMIN, LAST_ADMIN, ONLY_GROUP, OUT_OF_SCOPE, Store, StoreError, make_store};

// ── Helpers ──────────────────────────────────────────────────────────────────

fn user_id(fx: &ApiFixture, login: &str) -> i64 {
    fx.store
        .get_user_by_login(login)
        .unwrap()
        .unwrap_or_else(|| panic!("user {login} exists"))
        .user_id
}

fn level_of(fx: &ApiFixture, login: &str) -> Level {
    fx.store.get_user_by_login(login).unwrap().unwrap().level
}

fn groups_of(fx: &ApiFixture, login: &str) -> Vec<i64> {
    let mut groups = fx.store.get_user_groups(user_id(fx, login)).unwrap();
    groups.sort_unstable();
    groups
}

/// The level the session of `as_user` currently has, as `GET /api/session` tells.
fn session_level(fx: &ApiFixture, as_user: &str) -> Value {
    fx.request("GET", "/api/session", as_user, None).body["level"].clone()
}

fn add_member(fx: &ApiFixture, as_user: &str, group_id: i64, user_id: i64) -> u16 {
    fx.request(
        "POST",
        &format!("/api/groups/{group_id}/members"),
        as_user,
        Some(&json!({ "user_id": user_id })),
    )
    .status
}

fn remove_member(fx: &ApiFixture, as_user: &str, group_id: i64, user_id: i64) -> u16 {
    fx.request(
        "DELETE",
        &format!("/api/groups/{group_id}/members/{user_id}"),
        as_user,
        None,
    )
    .status
}

fn account_action(fx: &ApiFixture, as_user: &str, user_id: i64, action: &str) -> u16 {
    fx.request("PUT", &format!("/api/users/{user_id}/{action}"), as_user, None)
        .status
}

fn delete_user(fx: &ApiFixture, as_user: &str, user_id: i64) -> u16 {
    fx.request("DELETE", &format!("/api/users/{user_id}"), as_user, None)
        .status
}

fn post_user(fx: &ApiFixture, as_user: &str, login: &str, group: Option<&str>) -> u16 {
    let mut body = json!({ "login": login, "password": "a-good-password-1" });
    if let Some(group) = group {
        body["group"] = json!(group);
    }
    fx.request("POST", "/api/users", as_user, Some(&body)).status
}

/// Two tenants, each with an admin, an operator and a viewer. The logins are
/// the keys that address the users' ready-made sessions.
struct World {
    fx: ApiFixture,
    tenant_a: i64,
    tenant_b: i64,
}

fn world() -> World {
    // GIVEN two tenants, each with an admin, an operator and a viewer
    let fx = ApiFixture::new();
    let tenant_a = fx.add_tenant("Tenant A");
    let tenant_b = fx.add_tenant("Tenant B");
    for (tenant, suffix) in [(tenant_a, "a"), (tenant_b, "b")] {
        fx.add_user_in(tenant, &format!("admin@{suffix}.test"), Level::Admin);
        fx.add_user_in(tenant, &format!("ops@{suffix}.test"), Level::Operator);
        fx.add_user_in(tenant, &format!("view@{suffix}.test"), Level::Viewer);
    }
    World { fx, tenant_a, tenant_b }
}

// ── API: creating users ──────────────────────────────────────────────────────

#[test]
fn given_a_tenant_admin_when_a_user_is_created_without_a_group_then_the_user_is_a_viewer_of_that_tenant() {
    let w = world();
    // WHEN the admin of tenant A creates a user without naming a group
    let reply = w.fx.request(
        "POST",
        "/api/users",
        "admin@a.test",
        Some(&json!({ "login": "new@a.test", "password": "a-good-password-1" })),
    );
    // THEN the user is a viewer of tenant A, in the viewer group only
    assert_eq!(reply.status, 200);
    let created = reply.body["user_id"].as_i64().unwrap();
    let stored = w.fx.store.get_user(created).unwrap().unwrap();
    assert_eq!(stored.tenant_id, w.tenant_a);
    assert_eq!(stored.level, Level::Viewer);
    assert_eq!(
        groups_of(&w.fx, "new@a.test"),
        vec![w.fx.group_id(w.tenant_a, Level::Viewer)]
    );
}

#[test]
fn given_a_tenant_admin_when_a_user_is_created_in_each_group_then_the_level_is_that_of_the_group() {
    let w = world();
    // WHEN the admin creates a user in each of the three groups
    for (name, level) in [
        ("viewer", Level::Viewer),
        ("operator", Level::Operator),
        ("admin", Level::Admin),
    ] {
        let login = format!("{name}-new@a.test");
        assert_eq!(post_user(&w.fx, "admin@a.test", &login, Some(name)), 200);
        // THEN each user has the level of the group they were put in
        assert_eq!(level_of(&w.fx, &login), level);
        assert_eq!(groups_of(&w.fx, &login), vec![w.fx.group_id(w.tenant_a, level)]);
    }
}

#[test]
fn given_a_tenant_admin_when_the_user_list_is_read_then_it_holds_that_tenants_users_with_login_level_and_groups() {
    let w = world();
    // WHEN a viewer of tenant A reads the user list
    let reply = w.fx.request("GET", "/api/users", "view@a.test", None);
    // THEN it holds tenant A's three users with login, level, groups and flags, and none of tenant B's
    assert_eq!(reply.status, 200);
    let users = reply.body.as_array().unwrap();
    let mut logins: Vec<&str> = users.iter().map(|user| user["login"].as_str().unwrap()).collect();
    logins.sort_unstable();
    assert_eq!(logins, vec!["admin@a.test", "ops@a.test", "view@a.test"]);
    let ops = users.iter().find(|user| user["login"] == "ops@a.test").unwrap();
    assert_eq!(ops["level"], "operator");
    assert_eq!(ops["group_ids"], json!([w.fx.group_id(w.tenant_a, Level::Operator)]));
    assert_eq!(ops["built_in"], false);
    assert_eq!(ops["disabled"], false);
    assert!(ops.get("username").is_none() && ops.get("role").is_none());
}

#[test]
fn given_a_login_that_is_not_an_email_address_when_a_user_is_created_then_it_is_a_400_and_nothing_is_created() {
    let w = world();
    // WHEN the admin creates users with logins that are not email addresses
    let bad = [
        "bob",
        "@a.test",
        "bob@",
        "bob@@a.test",
        "a@b@a.test",
        "bob smith@a.test",
        "bob@a.test\n",
        "",
    ];
    for login in bad {
        // THEN each is refused with 400
        assert_eq!(post_user(&w.fx, "admin@a.test", login, None), 400, "login {login:?}");
        assert!(w.fx.store.get_user_by_login(login).unwrap().is_none());
    }
    // AND the tenant still has only its three users
    assert_eq!(w.fx.store.list_users(w.tenant_a).unwrap().len(), 3);
}

#[test]
fn given_a_group_name_that_does_not_exist_when_a_user_is_created_then_it_is_a_400() {
    let w = world();
    // WHEN the admin names a group that is none of the three
    // THEN the request is refused and nothing is created
    for group in ["owner", "global_admin", "Admin", ""] {
        assert_eq!(
            post_user(&w.fx, "admin@a.test", "grp@a.test", Some(group)),
            400,
            "{group:?}"
        );
    }
    assert!(w.fx.store.get_user_by_login("grp@a.test").unwrap().is_none());
}

#[test]
fn given_a_taken_login_when_a_user_is_created_then_it_is_a_409_whatever_the_case_and_the_tenant() {
    let w = world();
    // WHEN a login is created that exists in the same tenant, in other capitals
    // THEN it is a 409
    assert_eq!(post_user(&w.fx, "admin@a.test", "view@a.test", None), 409);
    assert_eq!(post_user(&w.fx, "admin@a.test", "VIEW@A.TEST", None), 409);
    // AND the same holds when the login belongs to another tenant
    assert_eq!(post_user(&w.fx, "admin@b.test", "view@a.test", None), 409);
    assert_eq!(post_user(&w.fx, "admin@b.test", "View@A.test", None), 409);
    // AND the built-in admin's login cannot be made, as it is no email address
    assert_eq!(post_user(&w.fx, "admin@a.test", "THEWATCHER", None), 400);
    assert_eq!(w.fx.store.list_users(w.tenant_a).unwrap().len(), 3);
    assert_eq!(w.fx.store.list_users(w.tenant_b).unwrap().len(), 3);
}

#[test]
fn given_a_user_below_admin_when_a_user_is_created_then_it_is_refused() {
    let w = world();
    // WHEN an operator, a viewer and an anonymous client create a user
    // THEN the answers are 403, 403 and 401
    assert_eq!(post_user(&w.fx, "ops@a.test", "x@a.test", None), 403);
    assert_eq!(post_user(&w.fx, "view@a.test", "x@a.test", None), 403);
    assert_eq!(post_user(&w.fx, "", "x@a.test", None), 401);
    assert!(w.fx.store.get_user_by_login("x@a.test").unwrap().is_none());
}

#[test]
fn given_the_removed_user_edit_route_when_a_user_is_put_then_it_is_a_404_and_nothing_changes() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    // WHEN the admin sends the old role/group edit
    let reply = w.fx.request(
        "PUT",
        &format!("/api/users/{target}"),
        "admin@a.test",
        Some(&json!({ "role": "admin", "group": "admin" })),
    );
    // THEN the route does not exist and the user is unchanged
    assert_eq!(reply.status, 404);
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Viewer);
}

#[test]
fn given_the_removed_group_create_route_when_a_group_is_posted_then_it_is_a_404() {
    let w = world();
    // WHEN the admin posts a new group
    let reply =
        w.fx.request("POST", "/api/groups", "admin@a.test", Some(&json!({ "name": "ops" })));
    // THEN the route does not exist and the tenant keeps its three groups
    assert_eq!(reply.status, 404);
    assert_eq!(w.fx.store.list_groups(w.tenant_a).unwrap().len(), 3);
}

#[test]
fn given_a_user_created_through_the_api_when_they_sign_in_then_they_get_their_tenant_and_level() {
    let w = world();
    // GIVEN the global admin signed in and a user created through the API
    let admin = w.fx.login_default_admin();
    assert!(!admin.is_empty());
    w.fx.create_user(&admin, "Casey@Example.Test", "casey-password-1", "operator");
    // WHEN the user signs in with the login typed in other capitals
    let cookie = w.fx.login("casey@example.test", "casey-password-1");
    // THEN the session says who they are: login as stored, operator, global tenant
    assert!(!cookie.is_empty());
    let session = w.fx.client.get("/api/session", &[("Cookie", &cookie)]).unwrap().json();
    assert_eq!(session["login"], "Casey@Example.Test");
    assert_eq!(session["level"], "operator");
    assert_eq!(session["tenant_id"], GLOBAL_TENANT_ID);
    assert_eq!(session["global"], true);
}

// ── API: groups and membership ───────────────────────────────────────────────

#[test]
fn given_a_tenant_when_the_groups_are_listed_then_its_three_groups_are_shown_viewer_first() {
    let w = world();
    // WHEN a viewer of tenant A lists the groups
    let reply = w.fx.request("GET", "/api/groups", "view@a.test", None);
    // THEN tenant A's three groups are shown, viewer first
    assert_eq!(reply.status, 200);
    let groups = reply.body.as_array().unwrap();
    let names: Vec<&str> = groups.iter().map(|group| group["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["viewer", "operator", "admin"]);
    assert_eq!(groups[2]["group_id"], w.fx.group_id(w.tenant_a, Level::Admin));
    // AND an anonymous client is refused
    assert_eq!(w.fx.request("GET", "/api/groups", "", None).status, 401);
}

#[test]
fn given_a_viewer_when_added_to_operator_then_their_level_and_groups_follow_and_removal_restores_viewer() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    let viewer = w.fx.group_id(w.tenant_a, Level::Viewer);
    let operator = w.fx.group_id(w.tenant_a, Level::Operator);
    // WHEN the admin adds the viewer to the operator group
    assert_eq!(add_member(&w.fx, "admin@a.test", operator, target), 200);
    // THEN the user is an operator and in both groups
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Operator);
    assert_eq!(groups_of(&w.fx, "view@a.test"), vec![viewer, operator]);
    let listed = w.fx.request("GET", "/api/users", "admin@a.test", None);
    let row = listed
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["login"] == "view@a.test")
        .unwrap()
        .clone();
    assert_eq!(row["level"], "operator");
    // WHEN the admin takes them out of operator again
    assert_eq!(remove_member(&w.fx, "admin@a.test", operator, target), 200);
    // THEN they are a viewer again
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Viewer);
    assert_eq!(groups_of(&w.fx, "view@a.test"), vec![viewer]);
}

#[test]
fn given_a_member_already_in_the_group_when_added_again_then_it_succeeds_and_changes_nothing() {
    let w = world();
    let target = user_id(&w.fx, "ops@a.test");
    let operator = w.fx.group_id(w.tenant_a, Level::Operator);
    // WHEN the admin adds a member to a group they are in
    // THEN it succeeds and the memberships are as before
    assert_eq!(add_member(&w.fx, "admin@a.test", operator, target), 200);
    assert_eq!(groups_of(&w.fx, "ops@a.test"), vec![operator]);
}

#[test]
fn given_an_operator_when_removed_from_their_only_group_then_they_are_put_in_viewer() {
    let w = world();
    let target = user_id(&w.fx, "ops@a.test");
    let operator = w.fx.group_id(w.tenant_a, Level::Operator);
    // WHEN the admin takes an operator out of their last group
    assert_eq!(remove_member(&w.fx, "admin@a.test", operator, target), 200);
    // THEN the user is in viewer
    assert_eq!(level_of(&w.fx, "ops@a.test"), Level::Viewer);
    assert_eq!(
        groups_of(&w.fx, "ops@a.test"),
        vec![w.fx.group_id(w.tenant_a, Level::Viewer)]
    );
}

#[test]
fn given_a_viewer_in_only_viewer_when_removed_from_it_then_it_is_a_409_and_the_user_stays() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    let viewer = w.fx.group_id(w.tenant_a, Level::Viewer);
    // WHEN the admin takes a user out of viewer, their only group
    // THEN it is a 409 and the user keeps the group
    assert_eq!(remove_member(&w.fx, "admin@a.test", viewer, target), 409);
    assert_eq!(groups_of(&w.fx, "view@a.test"), vec![viewer]);
    // AND once the user has another group, viewer can go
    let operator = w.fx.group_id(w.tenant_a, Level::Operator);
    assert_eq!(add_member(&w.fx, "admin@a.test", operator, target), 200);
    assert_eq!(remove_member(&w.fx, "admin@a.test", viewer, target), 200);
    assert_eq!(groups_of(&w.fx, "view@a.test"), vec![operator]);
}

#[test]
fn given_a_membership_request_when_it_is_malformed_then_it_is_a_400_and_nothing_changes() {
    let w = world();
    let operator = w.fx.group_id(w.tenant_a, Level::Operator);
    let path = format!("/api/groups/{operator}/members");
    // WHEN the body has no user_id, a zero one, a negative one or a string
    for body in [
        json!({}),
        json!({ "user_id": 0 }),
        json!({ "user_id": -3 }),
        json!({ "user_id": "7" }),
    ] {
        // THEN the request is a 400
        assert_eq!(
            w.fx.request("POST", &path, "admin@a.test", Some(&body)).status,
            400,
            "{body}"
        );
    }
    // AND a removal with a user id that is not a number is a 400 too
    assert_eq!(
        w.fx.request(
            "DELETE",
            &format!("/api/groups/{operator}/members/abc"),
            "admin@a.test",
            None
        )
        .status,
        400
    );
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Viewer);
}

#[test]
fn given_an_unknown_group_or_user_when_membership_changes_then_it_is_a_404() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    let operator = w.fx.group_id(w.tenant_a, Level::Operator);
    // WHEN the group is unknown, or the user is
    // THEN the answer is 404
    assert_eq!(add_member(&w.fx, "admin@a.test", 99_999, target), 404);
    assert_eq!(add_member(&w.fx, "admin@a.test", operator, 99_999), 404);
    assert_eq!(remove_member(&w.fx, "admin@a.test", 99_999, target), 404);
    assert_eq!(remove_member(&w.fx, "admin@a.test", operator, 99_999), 404);
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Viewer);
}

#[test]
fn given_another_tenants_group_or_user_when_membership_changes_then_it_is_a_403_and_nothing_changes() {
    let w = world();
    let own_user = user_id(&w.fx, "view@a.test");
    let foreign_user = user_id(&w.fx, "view@b.test");
    let own_group = w.fx.group_id(w.tenant_a, Level::Operator);
    let foreign_group = w.fx.group_id(w.tenant_b, Level::Operator);
    // WHEN the admin of A names B's group, B's user, or both
    // THEN every request is a 403
    assert_eq!(add_member(&w.fx, "admin@a.test", foreign_group, own_user), 403);
    assert_eq!(add_member(&w.fx, "admin@a.test", own_group, foreign_user), 403);
    assert_eq!(add_member(&w.fx, "admin@a.test", foreign_group, foreign_user), 403);
    assert_eq!(remove_member(&w.fx, "admin@a.test", foreign_group, own_user), 403);
    assert_eq!(remove_member(&w.fx, "admin@a.test", own_group, foreign_user), 403);
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Viewer);
    assert_eq!(level_of(&w.fx, "view@b.test"), Level::Viewer);
}

#[test]
fn given_a_user_below_admin_when_membership_changes_then_every_request_is_refused() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    let admin_group = w.fx.group_id(w.tenant_a, Level::Admin);
    // WHEN an operator, a viewer and an anonymous client try to change a membership
    for (as_user, status) in [("ops@a.test", 403), ("view@a.test", 403), ("", 401)] {
        // THEN each is refused
        assert_eq!(
            add_member(&w.fx, as_user, admin_group, target),
            status,
            "add as {as_user:?}"
        );
        assert_eq!(
            remove_member(&w.fx, as_user, admin_group, target),
            status,
            "remove as {as_user:?}"
        );
    }
    assert_eq!(level_of(&w.fx, "view@a.test"), Level::Viewer);
}

// ── API: levels apply to live sessions ───────────────────────────────────────

#[test]
fn given_a_signed_in_viewer_when_the_admin_promotes_them_then_the_same_session_carries_the_new_level() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    // GIVEN a viewer with a live session who cannot create users
    assert_eq!(session_level(&w.fx, "view@a.test"), "viewer");
    assert_eq!(post_user(&w.fx, "view@a.test", "p1@a.test", None), 403);
    // WHEN the admin adds them to the admin group
    assert_eq!(
        add_member(&w.fx, "admin@a.test", w.fx.group_id(w.tenant_a, Level::Admin), target),
        200
    );
    // THEN the next request on the same session has the admin level
    assert_eq!(session_level(&w.fx, "view@a.test"), "admin");
    assert_eq!(post_user(&w.fx, "view@a.test", "p1@a.test", None), 200);
}

#[test]
fn given_a_signed_in_admin_when_another_admin_demotes_them_then_the_next_request_sees_the_new_level() {
    let w = world();
    // GIVEN a second admin in tenant A with a live session
    let second = w.fx.add_user_in(w.tenant_a, "admin2@a.test", Level::Admin);
    assert_eq!(session_level(&w.fx, "admin2@a.test"), "admin");
    // WHEN the first admin takes them out of the admin group
    assert_eq!(
        remove_member(&w.fx, "admin@a.test", w.fx.group_id(w.tenant_a, Level::Admin), second),
        200
    );
    // THEN the same session is now a viewer and can no longer manage users
    assert_eq!(session_level(&w.fx, "admin2@a.test"), "viewer");
    assert_eq!(post_user(&w.fx, "admin2@a.test", "p2@a.test", None), 403);
    assert_eq!(w.fx.request("GET", "/api/users", "admin2@a.test", None).status, 200);
}

#[test]
fn given_a_signed_in_operator_when_the_admin_disables_them_then_the_existing_session_stops_working_for_good() {
    let w = world();
    let target = user_id(&w.fx, "ops@a.test");
    assert_eq!(session_level(&w.fx, "ops@a.test"), "operator");
    // WHEN the admin disables the user
    assert_eq!(account_action(&w.fx, "admin@a.test", target, "disable"), 200);
    // THEN the existing session stops working
    assert_eq!(w.fx.request("GET", "/api/session", "ops@a.test", None).status, 401);
    // AND enabling the account again does not bring that session back
    assert_eq!(account_action(&w.fx, "admin@a.test", target, "enable"), 200);
    assert_eq!(w.fx.request("GET", "/api/session", "ops@a.test", None).status, 401);
}

// ── API: disable, enable, delete, password reset ─────────────────────────────

#[test]
fn given_a_tenant_admin_when_they_disable_enable_and_delete_a_user_of_their_tenant_then_each_succeeds() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    // WHEN the admin disables, enables and deletes a user of their tenant
    // THEN each succeeds and the store shows it
    assert_eq!(account_action(&w.fx, "admin@a.test", target, "disable"), 200);
    assert!(w.fx.store.get_user(target).unwrap().unwrap().disabled);
    assert_eq!(account_action(&w.fx, "admin@a.test", target, "enable"), 200);
    assert!(!w.fx.store.get_user(target).unwrap().unwrap().disabled);
    assert_eq!(delete_user(&w.fx, "admin@a.test", target), 200);
    assert!(w.fx.store.get_user(target).unwrap().is_none());
}

#[test]
fn given_a_tenant_admin_when_they_act_on_a_user_of_another_tenant_then_every_action_is_a_403_and_nothing_changes() {
    let w = world();
    let foreign = user_id(&w.fx, "view@b.test");
    // WHEN the admin of A disables, enables, deletes or resets the password of B's user
    // THEN each is a 403
    assert_eq!(account_action(&w.fx, "admin@a.test", foreign, "disable"), 403);
    assert_eq!(account_action(&w.fx, "admin@a.test", foreign, "enable"), 403);
    assert_eq!(delete_user(&w.fx, "admin@a.test", foreign), 403);
    let reset = w.fx.request(
        "PUT",
        &format!("/api/users/{foreign}/password"),
        "admin@a.test",
        Some(&json!({ "password": "a-brand-new-password" })),
    );
    assert_eq!(reset.status, 403);
    // AND the user is untouched and still signed in
    let after = w.fx.store.get_user(foreign).unwrap().unwrap();
    assert!(!after.disabled);
    assert_eq!(w.fx.request("GET", "/api/session", "view@b.test", None).status, 200);
}

#[test]
fn given_an_unknown_user_id_when_an_admin_acts_on_it_then_every_action_is_a_404() {
    let w = world();
    // WHEN the admin disables, enables, deletes or resets the password of an unknown id
    // THEN each is a 404
    assert_eq!(account_action(&w.fx, "admin@a.test", 99_999, "disable"), 404);
    assert_eq!(account_action(&w.fx, "admin@a.test", 99_999, "enable"), 404);
    assert_eq!(delete_user(&w.fx, "admin@a.test", 99_999), 404);
    let reset = w.fx.request(
        "PUT",
        "/api/users/99999/password",
        "admin@a.test",
        Some(&json!({ "password": "a-brand-new-password" })),
    );
    assert_eq!(reset.status, 404);
}

#[test]
fn given_a_user_below_admin_when_they_act_on_accounts_then_every_request_is_refused() {
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    // WHEN an operator and a viewer disable, enable or delete a user
    for as_user in ["ops@a.test", "view@a.test"] {
        // THEN each request is a 403
        assert_eq!(account_action(&w.fx, as_user, target, "disable"), 403);
        assert_eq!(account_action(&w.fx, as_user, target, "enable"), 403);
        assert_eq!(delete_user(&w.fx, as_user, target), 403);
    }
    assert!(w.fx.store.get_user(target).unwrap().is_some());
    assert!(!w.fx.store.get_user(target).unwrap().unwrap().disabled);
}

#[test]
fn given_a_tenant_admin_when_they_reset_a_users_password_then_the_user_must_replace_it_at_sign_in_and_old_sessions_end()
{
    let w = world();
    // GIVEN a user of tenant A with a password and a live session
    let tenant_user =
        w.fx.store
            .create_user(w.tenant_a, "reset@a.test", "x", Level::Viewer)
            .unwrap()
            .unwrap();
    w.fx.store
        .update_user_password(
            tenant_user,
            &thewatcher_server::sodium::hash_password("first-password-1").unwrap(),
        )
        .unwrap();
    let old_session = w.fx.login("reset@a.test", "first-password-1");
    assert!(!old_session.is_empty());
    // WHEN the admin of tenant A resets that user's password
    let reset = w.fx.request(
        "PUT",
        &format!("/api/users/{tenant_user}/password"),
        "admin@a.test",
        Some(&json!({ "password": "second-password-2" })),
    );
    // THEN the old password no longer works and the old session ends
    assert_eq!(reset.status, 200);
    assert!(w.fx.login("reset@a.test", "first-password-1").is_empty());
    assert_eq!(w.fx.session_status(&old_session), 401);
    // AND the admin's password opens no session until the user replaces it
    let sign_in = |body: Value| {
        let reply =
            w.fx.client
                .post_json("/api/login", &[], &body.to_string())
                .expect("the server answers");
        (reply.status, reply.json(), reply.session_cookie())
    };
    let (status, body, cookie) = sign_in(json!({ "login": "reset@a.test", "password": "second-password-2" }));
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["password_change_required"], true);
    assert!(cookie.is_empty());
    let (status, body, cookie) = sign_in(json!({
        "login": "reset@a.test",
        "password": "second-password-2",
        "new_password": "third-password-33",
    }));
    assert_eq!(status, 200, "{body}");
    assert!(!cookie.is_empty());
    // AND from then on the user's own password signs in directly
    assert!(!w.fx.login("reset@a.test", "third-password-33").is_empty());
    assert!(w.fx.login("reset@a.test", "second-password-2").is_empty());
}

// ── API: the last admin and the built-in admin ───────────────────────────────

#[test]
fn given_the_only_admin_of_a_tenant_when_they_leave_admin_disable_or_delete_themselves_then_each_is_a_409() {
    let w = world();
    let admin_id = user_id(&w.fx, "admin@a.test");
    let admin_group = w.fx.group_id(w.tenant_a, Level::Admin);
    // WHEN the only admin of tenant A leaves admin, disables or deletes themselves
    // THEN each is a 409 and the account is unchanged
    assert_eq!(remove_member(&w.fx, "admin@a.test", admin_group, admin_id), 409);
    assert_eq!(account_action(&w.fx, "admin@a.test", admin_id, "disable"), 409);
    assert_eq!(delete_user(&w.fx, "admin@a.test", admin_id), 409);
    let after = w.fx.store.get_user(admin_id).unwrap().unwrap();
    assert!(!after.disabled);
    assert_eq!(after.level, Level::Admin);
    assert_eq!(session_level(&w.fx, "admin@a.test"), "admin");
}

#[test]
fn given_a_second_admin_when_the_first_leaves_then_the_survivor_is_protected() {
    let w = world();
    let first = user_id(&w.fx, "admin@a.test");
    let second = w.fx.add_user_in(w.tenant_a, "admin2@a.test", Level::Admin);
    let admin_group = w.fx.group_id(w.tenant_a, Level::Admin);
    // WHEN a second admin exists and the first leaves admin
    assert_eq!(remove_member(&w.fx, "admin2@a.test", admin_group, first), 200);
    // THEN the survivor can neither leave, be disabled nor be deleted
    assert_eq!(remove_member(&w.fx, "admin2@a.test", admin_group, second), 409);
    assert_eq!(account_action(&w.fx, "admin2@a.test", second, "disable"), 409);
    assert_eq!(delete_user(&w.fx, "admin2@a.test", second), 409);
    assert_eq!(level_of(&w.fx, "admin2@a.test"), Level::Admin);
}

#[test]
fn given_another_admin_who_is_disabled_when_the_sole_enabled_admin_is_removed_then_it_is_refused() {
    let w = world();
    let first = user_id(&w.fx, "admin@a.test");
    let second = w.fx.add_user_in(w.tenant_a, "admin2@a.test", Level::Admin);
    // GIVEN a second admin who is disabled
    assert_eq!(account_action(&w.fx, "admin@a.test", second, "disable"), 200);
    // WHEN the only enabled admin leaves admin or is deleted
    // THEN both are refused: a disabled admin is no admin to keep
    assert_eq!(
        remove_member(&w.fx, "admin@a.test", w.fx.group_id(w.tenant_a, Level::Admin), first),
        409
    );
    assert_eq!(delete_user(&w.fx, "admin@a.test", first), 409);
    // AND the disabled admin can be deleted, as it is not the last enabled one
    assert_eq!(delete_user(&w.fx, "admin@a.test", second), 200);
}

#[test]
fn given_the_last_admin_of_one_tenant_when_another_tenant_has_admins_then_the_guard_still_holds_per_tenant() {
    let w = world();
    // GIVEN tenant B with two admins, tenant A with one
    w.fx.add_user_in(w.tenant_b, "admin2@b.test", Level::Admin);
    let a_admin = user_id(&w.fx, "admin@a.test");
    // WHEN tenant A's only admin leaves admin
    // THEN it is refused: other tenants' admins do not count
    assert_eq!(
        remove_member(&w.fx, "admin@a.test", w.fx.group_id(w.tenant_a, Level::Admin), a_admin),
        409
    );
}

#[test]
fn given_a_non_admin_account_when_it_is_removed_then_the_guard_does_not_interfere() {
    let w = world();
    // WHEN a viewer and an operator are disabled and deleted
    for login in ["view@a.test", "ops@a.test"] {
        let target = user_id(&w.fx, login);
        // THEN the last-admin guard does not interfere
        assert_eq!(account_action(&w.fx, "admin@a.test", target, "disable"), 200);
        assert_eq!(delete_user(&w.fx, "admin@a.test", target), 200);
    }
}

#[test]
fn given_the_built_in_admin_when_it_leaves_admin_is_disabled_or_deleted_then_each_is_refused() {
    // GIVEN the built-in admin signed in, with a second admin in the global tenant
    let fx = ApiFixture::new();
    fx.add_user("global-admin@x.test", Level::Admin);
    let cookie = fx.login_default_admin();
    assert!(!cookie.is_empty());
    let built_in = fx.store.get_user_by_login("thewatcher").unwrap().unwrap();
    assert!(built_in.built_in);
    let admin_group = fx.group_id(GLOBAL_TENANT_ID, Level::Admin);
    let as_admin = |method: &str, path: &str| {
        fx.client
            .send(method, path, &[("Cookie", &cookie)], None)
            .unwrap()
            .status
    };
    // WHEN anyone tries to take the built-in admin out of admin, disable it or delete it
    // THEN leaving admin is a 409 even with other admins around, and disabling or deleting is a 404
    assert_eq!(
        as_admin(
            "DELETE",
            &format!("/api/groups/{admin_group}/members/{}", built_in.user_id)
        ),
        409
    );
    assert_eq!(
        as_admin("PUT", &format!("/api/users/{}/disable", built_in.user_id)),
        404
    );
    assert_eq!(as_admin("DELETE", &format!("/api/users/{}", built_in.user_id)), 404);
    let after = fx.store.get_user(built_in.user_id).unwrap().unwrap();
    assert!(!after.disabled);
    assert_eq!(after.level, Level::Admin);
    // AND another admin of the global tenant is refused the same way
    assert_eq!(
        remove_member(&fx, "global-admin@x.test", admin_group, built_in.user_id),
        409
    );
}

// ── Audit lines name the login ───────────────────────────────────────────────

#[test]
fn given_an_admin_when_users_are_created_and_changed_then_the_audit_lines_name_the_admins_login_and_the_target() {
    // GIVEN a captured log and a tenant with an admin
    let log = CapturedLog::new();
    let w = world();
    let target = user_id(&w.fx, "view@a.test");
    // WHEN the admin creates a user, changes a membership, disables, enables and deletes
    assert_eq!(post_user(&w.fx, "admin@a.test", "audited@a.test", None), 200);
    assert_eq!(
        add_member(
            &w.fx,
            "admin@a.test",
            w.fx.group_id(w.tenant_a, Level::Operator),
            target
        ),
        200
    );
    assert_eq!(account_action(&w.fx, "admin@a.test", target, "disable"), 200);
    assert_eq!(account_action(&w.fx, "admin@a.test", target, "enable"), 200);
    assert_eq!(delete_user(&w.fx, "admin@a.test", target), 200);
    // THEN each is audited with the admin's login, and the creation names the new login
    log.settle();
    let text = log.read();
    assert!(text.contains("AUDIT event=user_create outcome=success user=\"admin@a.test\""));
    assert!(text.contains("target=\"audited@a.test\""));
    for event in ["group_member_add", "user_disable", "user_enable", "user_delete"] {
        assert!(
            text.contains(&format!("AUDIT event={event} outcome=success user=\"admin@a.test\"")),
            "{event} is audited"
        );
    }
}

// ── Store: the guards live in the write ──────────────────────────────────────

struct Shared {
    _dir: tempfile::TempDir,
    db_path: String,
    store: Arc<dyn Store>,
    tenant: i64,
    admin_group: i64,
}

fn shared() -> Shared {
    // GIVEN a file database with a tenant
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("users.db").to_string_lossy().into_owned();
    let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).unwrap();
    let tenant = store.create_tenant("Racers", 1).unwrap().unwrap();
    let admin_group = store
        .list_groups(tenant)
        .unwrap()
        .iter()
        .find(|group| group.level == Level::Admin)
        .unwrap()
        .group_id;
    Shared {
        _dir: dir,
        db_path,
        store,
        tenant,
        admin_group,
    }
}

#[test]
fn given_the_store_when_a_user_is_unknown_foreign_or_built_in_then_the_codes_tell_them_apart() {
    let s = shared();
    let local = s
        .store
        .create_user(s.tenant, "local@x.test", "hash", Level::Viewer)
        .unwrap()
        .unwrap();
    let built_in = s.store.get_user_by_login("thewatcher").unwrap().unwrap();
    // WHEN accounts are disabled or deleted
    // THEN an unknown id and the built-in guard give 0, another tenant's user OUT_OF_SCOPE
    assert_eq!(s.store.disable_user(99_999, s.tenant).unwrap(), 0);
    assert_eq!(s.store.delete_user(99_999, s.tenant).unwrap(), 0);
    assert_eq!(s.store.disable_user(built_in.user_id, GLOBAL_TENANT_ID).unwrap(), 0);
    assert_eq!(s.store.delete_user(built_in.user_id, GLOBAL_TENANT_ID).unwrap(), 0);
    assert_eq!(s.store.disable_user(local, GLOBAL_TENANT_ID).unwrap(), OUT_OF_SCOPE);
    assert_eq!(s.store.delete_user(local, GLOBAL_TENANT_ID).unwrap(), OUT_OF_SCOPE);
    assert_eq!(s.store.disable_user(local, s.tenant).unwrap(), 1);
}

#[test]
fn given_the_store_when_membership_changes_are_refused_then_each_refusal_has_its_own_code() {
    let s = shared();
    let only = s
        .store
        .create_user(s.tenant, "only@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    let viewer = s
        .store
        .create_user(s.tenant, "viewer@x.test", "hash", Level::Viewer)
        .unwrap()
        .unwrap();
    let viewer_group = s.store.list_groups(s.tenant).unwrap()[0].group_id;
    let built_in = s.store.get_user_by_login("thewatcher").unwrap().unwrap();
    let global_admin_group = s.store.list_groups(GLOBAL_TENANT_ID).unwrap()[2].group_id;
    // WHEN a membership change would break a rule
    // THEN the store answers with the code of that rule
    assert_eq!(
        s.store.remove_group_member(s.tenant, s.admin_group, only).unwrap(),
        LAST_ADMIN
    );
    assert_eq!(
        s.store.remove_group_member(s.tenant, viewer_group, viewer).unwrap(),
        ONLY_GROUP
    );
    assert_eq!(
        s.store
            .remove_group_member(GLOBAL_TENANT_ID, global_admin_group, built_in.user_id)
            .unwrap(),
        BUILT_IN_ADMIN
    );
    assert_eq!(
        s.store
            .add_group_member(GLOBAL_TENANT_ID, s.admin_group, viewer)
            .unwrap(),
        OUT_OF_SCOPE
    );
    assert_eq!(s.store.add_group_member(s.tenant, s.admin_group, 99_999).unwrap(), 0);
}

/// Two threads, each with its own connection to the one database, run `action`
/// on their own user at the same moment. Returns how many saw success (1) and
/// how many were refused with `refusal`.
fn race(
    s: &Shared,
    first: i64,
    second: i64,
    refusal: i32,
    action: impl Fn(&dyn Store, i64) -> Result<i32, StoreError> + Send + Sync + Clone + 'static,
) -> (i32, i32) {
    // Open both connections before the race: opening runs the bootstrap writes.
    let store_1 = make_store("sqlite", &s.db_path, &crate::support::initial_admin_password).unwrap();
    let store_2 = make_store("sqlite", &s.db_path, &crate::support::initial_admin_password).unwrap();
    let go = Arc::new(AtomicBool::new(false));
    let succeeded = Arc::new(AtomicI32::new(0));
    let refused = Arc::new(AtomicI32::new(0));
    let spawn = |own: Arc<dyn Store>, id: i64| {
        let (go, succeeded, refused, action) = (
            Arc::clone(&go),
            Arc::clone(&succeeded),
            Arc::clone(&refused),
            action.clone(),
        );
        std::thread::spawn(move || {
            while !go.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            let mut result = 0;
            // Locked-database errors from the competing writer are retried.
            for _ in 0..200 {
                match action(own.as_ref(), id) {
                    Ok(value) => {
                        result = value;
                        break;
                    }
                    Err(StoreError::Failed(_) | StoreError::UniqueViolation(_)) => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
            }
            if result == 1 {
                succeeded.fetch_add(1, Ordering::SeqCst);
            } else if result == refusal {
                refused.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let t1 = spawn(store_1, first);
    let t2 = spawn(store_2, second);
    go.store(true, Ordering::SeqCst);
    t1.join().unwrap();
    t2.join().unwrap();
    (succeeded.load(Ordering::SeqCst), refused.load(Ordering::SeqCst))
}

#[test]
fn given_two_enabled_admins_when_two_threads_delete_one_each_then_exactly_one_deletion_succeeds() {
    // GIVEN exactly two enabled admins in a tenant
    let s = shared();
    let first = s
        .store
        .create_user(s.tenant, "one@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    let second = s
        .store
        .create_user(s.tenant, "two@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    // WHEN two threads delete one admin each at the same moment
    let tenant = s.tenant;
    let (removed, refused) = race(&s, first, second, LAST_ADMIN, move |store, id| {
        store.delete_user(id, tenant)
    });
    // THEN exactly one deletion succeeds, the other is refused, and one admin remains
    assert_eq!((removed, refused), (1, 1));
    let admins = s
        .store
        .list_users(s.tenant)
        .unwrap()
        .iter()
        .filter(|u| u.level == Level::Admin)
        .count();
    assert_eq!(admins, 1);
}

#[test]
fn given_two_enabled_admins_when_two_threads_remove_one_each_from_admin_then_exactly_one_removal_succeeds() {
    // GIVEN exactly two enabled admins in a tenant
    let s = shared();
    let first = s
        .store
        .create_user(s.tenant, "one@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    let second = s
        .store
        .create_user(s.tenant, "two@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    // WHEN two threads take one admin each out of the admin group at the same moment
    let (tenant, group) = (s.tenant, s.admin_group);
    let (removed, refused) = race(&s, first, second, LAST_ADMIN, move |store, id| {
        store.remove_group_member(tenant, group, id)
    });
    // THEN exactly one removal succeeds, the other is refused, and one admin remains
    assert_eq!((removed, refused), (1, 1));
    let admins = s
        .store
        .list_users(s.tenant)
        .unwrap()
        .iter()
        .filter(|u| u.level == Level::Admin)
        .count();
    assert_eq!(admins, 1);
}

#[test]
fn given_two_enabled_admins_when_two_threads_disable_one_each_then_exactly_one_disable_succeeds() {
    // GIVEN exactly two enabled admins in a tenant
    let s = shared();
    let first = s
        .store
        .create_user(s.tenant, "one@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    let second = s
        .store
        .create_user(s.tenant, "two@x.test", "hash", Level::Admin)
        .unwrap()
        .unwrap();
    // WHEN two threads disable one admin each at the same moment
    let tenant = s.tenant;
    let (disabled, refused) = race(&s, first, second, LAST_ADMIN, move |store, id| {
        store.disable_user(id, tenant)
    });
    // THEN exactly one disable succeeds, the other is refused, and one admin stays enabled
    assert_eq!((disabled, refused), (1, 1));
    let enabled = s
        .store
        .list_users(s.tenant)
        .unwrap()
        .iter()
        .filter(|u| !u.disabled)
        .count();
    assert_eq!(enabled, 1);
}

// ── Creation is all or nothing (PR #203 review) ──────────────────────────────

#[test]
fn given_a_membership_table_that_fails_when_a_user_is_created_in_a_group_then_it_is_500_and_no_user_is_left_behind() {
    // GIVEN an admin and a file database whose membership table is dropped behind the API's back
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fault.db");
    let store = make_store(
        "sqlite",
        &db_path.to_string_lossy(),
        &crate::support::initial_admin_password,
    )
    .unwrap();
    let fx = ApiFixture::with_store(store, |_| {});
    fx.add_user("admin@x.test", Level::Admin);
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute_batch("DROP TABLE user_groups;")
        .unwrap();

    // WHEN a user is created in a group
    let status = post_user(&fx, "admin@x.test", "half@x.test", Some("operator"));

    // THEN the request fails and the user was not created without its group
    assert_eq!(status, 500);
    let left: i64 = rusqlite::Connection::open(&db_path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM users WHERE login = 'half@x.test'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(left, 0);
}
