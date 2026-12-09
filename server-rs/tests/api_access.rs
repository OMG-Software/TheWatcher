//! Access rules of the user routes (port of the scenarios of
//! `server_tests/api_access_test.cpp` that exercise `/api/users`; the others
//! belong to the agents, views, silences, maintenance, alerts and settings
//! route groups).

mod support;

use serde_json::json;
use support::api::ApiFixture;

/// A world with two groups and one user per interesting role.
struct AccessWorld {
    fx: ApiFixture,
    group_a: i64,
}

impl AccessWorld {
    fn new() -> Self {
        let fx = ApiFixture::new();
        let group_a = fx.add_group("Group A");
        let group_b = fx.add_group("Group B");
        fx.add_user("admin", "global_admin", &[]);
        fx.add_user("global_viewer", "global_viewer", &[]);
        fx.add_user("g_op", "global_operator", &[]);
        fx.add_user("a_admin", "group_admin", &[group_a]);
        fx.add_user("a_op", "group_operator", &[group_a]);
        fx.add_user("a_viewer", "group_viewer", &[group_a]);
        fx.add_user("b_op", "group_operator", &[group_b]);
        fx.add_agent("agent-a", true, &[group_a]);
        fx.add_agent("agent-b", true, &[group_b]);
        Self { fx, group_a }
    }
}

#[test]
fn given_a_group_viewer_when_they_change_the_password_of_an_unknown_id_then_it_is_403_like_for_a_real_user() {
    // GIVEN a global admin, a group admin and a group viewer
    let w = AccessWorld::new();
    let victim = w.fx.add_user("victim", "group_viewer", &[w.group_a]);
    let body = json!({ "password": "a-new-long-password" });

    // WHEN a group viewer targets an id that does not exist
    let res =
        w.fx.request("PUT", "/api/users/99999/password", "a_viewer", Some(&body));

    // THEN they get 403, the same as for a real user that is not them
    assert_eq!(res.status, 403);
    assert_eq!(
        w.fx.request("PUT", &format!("/api/users/{victim}/password"), "a_viewer", Some(&body))
            .status,
        403
    );
}

#[test]
fn given_a_group_admin_when_they_change_the_password_of_an_unknown_id_then_it_is_403() {
    // GIVEN a global admin, a group admin and a group viewer
    let w = AccessWorld::new();
    let body = json!({ "password": "a-new-long-password" });

    // WHEN a group admin targets an id that does not exist
    let res = w.fx.request("PUT", "/api/users/99999/password", "a_admin", Some(&body));

    // THEN they get 403: group admins may only change their own password
    assert_eq!(res.status, 403);
}

#[test]
fn given_a_global_admin_when_they_change_the_password_of_an_unknown_id_then_it_is_404() {
    // GIVEN a global admin, a group admin and a group viewer
    let w = AccessWorld::new();
    let body = json!({ "password": "a-new-long-password" });

    // WHEN a global admin targets an id that does not exist
    let res = w.fx.request("PUT", "/api/users/99999/password", "admin", Some(&body));

    // THEN they get 404 with a JSON error
    assert_eq!(res.status, 404);
    assert!(res.body["error"].as_str().is_some_and(|text| !text.is_empty()));
}

#[test]
fn given_a_global_admin_when_they_send_a_non_numeric_id_or_a_bad_body_then_both_stay_400() {
    // GIVEN a global admin, a group admin and a group viewer
    let w = AccessWorld::new();
    let victim = w.fx.add_user("victim", "group_viewer", &[w.group_a]);
    let body = json!({ "password": "a-new-long-password" });

    // WHEN a global admin sends a non-numeric id or a bad body
    let bad_id = w.fx.request("PUT", "/api/users/abc/password", "admin", Some(&body));
    let bad_body = w.fx.request(
        "PUT",
        &format!("/api/users/{victim}/password"),
        "admin",
        Some(&json!({ "password": "" })),
    );

    // THEN both stay 400
    assert_eq!(bad_id.status, 400);
    assert!(bad_id.body["error"].as_str().is_some_and(|text| !text.is_empty()));
    assert_eq!(bad_body.status, 400);
}
