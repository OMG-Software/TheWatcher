//! Access rules of the user routes (port of the scenarios of
//! `server_tests/api_access_test.cpp` that exercise `/api/users`, in the
//! tenant model of ADR-0018: a user acts only inside its own tenant).

mod support;

use serde_json::json;
use support::api::Level;
use support::api_config::AccessWorld;

#[test]
fn given_a_viewer_when_they_change_the_password_of_an_unknown_id_then_it_is_403_like_for_a_real_user() {
    // GIVEN a tenant A viewer and another user of tenant A
    let w = AccessWorld::new();
    let victim = w.fx.add_user_in(w.tenant_a, "victim", Level::Viewer);
    let body = json!({ "password": "a-new-long-password" });

    // WHEN the viewer targets an id that does not exist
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
fn given_an_operator_when_they_change_the_password_of_an_unknown_id_then_it_is_403() {
    // GIVEN the access world
    let w = AccessWorld::new();
    let body = json!({ "password": "a-new-long-password" });

    // WHEN an operator targets an id that does not exist
    let res = w.fx.request("PUT", "/api/users/99999/password", "a_op", Some(&body));

    // THEN they get 403: only admins may change another user's password
    assert_eq!(res.status, 403);
}

#[test]
fn given_a_tenant_admin_when_they_change_the_password_of_an_unknown_id_then_it_is_404() {
    // GIVEN the access world
    let w = AccessWorld::new();
    let body = json!({ "password": "a-new-long-password" });

    // WHEN a tenant admin targets an id that does not exist
    let res = w.fx.request("PUT", "/api/users/99999/password", "a_admin", Some(&body));

    // THEN they get 404 with a JSON error
    assert_eq!(res.status, 404);
    assert!(res.body["error"].as_str().is_some_and(|text| !text.is_empty()));
}

#[test]
fn given_a_tenant_admin_when_they_change_the_password_of_a_user_of_another_tenant_then_it_is_403() {
    // GIVEN a user of tenant B
    let w = AccessWorld::new();
    let b_op = w.fx.store.get_user_by_login("b_op").unwrap().unwrap().user_id;
    let body = json!({ "password": "a-new-long-password" });

    // WHEN tenant A's admin and the global admin target it
    let from_a =
        w.fx.request("PUT", &format!("/api/users/{b_op}/password"), "a_admin", Some(&body));
    let from_global =
        w.fx.request("PUT", &format!("/api/users/{b_op}/password"), "admin", Some(&body));

    // THEN both get 403: a user belongs to one tenant, and admins act inside their own
    assert_eq!(from_a.status, 403);
    assert_eq!(from_global.status, 403);
}

#[test]
fn given_an_admin_when_they_send_a_non_numeric_id_or_a_bad_body_then_both_stay_400() {
    // GIVEN a tenant A admin and a user of tenant A
    let w = AccessWorld::new();
    let victim = w.fx.add_user_in(w.tenant_a, "victim", Level::Viewer);
    let body = json!({ "password": "a-new-long-password" });

    // WHEN the admin sends a non-numeric id or a bad body
    let bad_id = w.fx.request("PUT", "/api/users/abc/password", "a_admin", Some(&body));
    let bad_body = w.fx.request(
        "PUT",
        &format!("/api/users/{victim}/password"),
        "a_admin",
        Some(&json!({ "password": "" })),
    );

    // THEN both stay 400
    assert_eq!(bad_id.status, 400);
    assert!(bad_id.body["error"].as_str().is_some_and(|text| !text.is_empty()));
    assert_eq!(bad_body.status, 400);
}

#[test]
fn given_the_global_tenant_when_its_admin_lists_users_then_only_its_own_tenant_is_listed() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN the global admin and a tenant A admin list users
    let global = w.fx.request("GET", "/api/users", "admin", None);
    let tenant_a = w.fx.request("GET", "/api/users", "a_admin", None);

    // THEN each sees only the users of its own tenant
    let logins = |reply: &support::api::ApiReply| {
        let mut logins: Vec<String> = reply
            .body
            .as_array()
            .unwrap()
            .iter()
            .map(|user| user["login"].as_str().unwrap().to_string())
            .collect();
        logins.sort();
        logins
    };
    assert_eq!(global.status, 200);
    assert_eq!(logins(&global), ["admin", "g_op", "global_viewer", "thewatcher"]);
    assert_eq!(logins(&tenant_a), ["a_admin", "a_op", "a_viewer"]);
}
