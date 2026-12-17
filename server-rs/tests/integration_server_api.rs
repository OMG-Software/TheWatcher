//! The REST API of a running server: settings, silences, maintenance windows,
//! users, groups, views, alerts, sessions, enrollment rejection, agent
//! configuration and runbooks. Port of the API scenarios of
//! `integration_tests/server_agent_integration_test.cpp`; the real-agent
//! scenario is in `integration_server_agent.rs`.

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::api::{HttpClient, HttpReply, login_as, login_changing_password, now_ms};
use support::enrollment_client::{enroll, make_enroll_request};
use support::server_fixture::{
    ServerFixture, ServerFixtureOptions, delete_ok, find_agent, find_pending_agent, get_json, post_json_created,
    post_json_ok, post_ok, put_json_error, put_json_ok,
};
use support::timing::eventually;
use thewatcher::crypto::generate_curve_keypair;

const WAIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(50);

/// A CURVE-enabled server with the default admin logged in.
fn admin_server() -> ServerFixture {
    let mut fx = started_server();
    assert!(fx.login(), "the default admin could not log in");
    fx
}

fn started_server() -> ServerFixture {
    let fx = ServerFixture::new(&ServerFixtureOptions::with_curve(true));
    assert!(fx.runner.startup.wait().started);
    fx
}

fn client_as(fx: &ServerFixture, login: &str, password: &str) -> HttpClient {
    let mut client = fx.anonymous_client();
    assert!(login_as(&mut client, login, password), "{login} could not log in");
    client
}

fn status_of(reply: Option<HttpReply>) -> u16 {
    reply.expect("the API answers").status
}

fn int(value: &Value, key: &str) -> i64 {
    value[key]
        .as_i64()
        .unwrap_or_else(|| panic!("{key} is not an integer in {value}"))
}

fn list_of(client: &HttpClient, path: &str) -> Vec<Value> {
    get_json(client, path)
        .unwrap_or_else(|| panic!("GET {path} failed"))
        .as_array()
        .unwrap_or_else(|| panic!("GET {path} is not an array"))
        .clone()
}

fn create_user(fx: &ServerFixture, body: &Value) -> Value {
    post_json_ok(&fx.client, "/api/users", body).expect("the user is created")
}

/// The id of the signed-in tenant's group called `name` (viewer, operator or admin).
fn group_id_named(client: &HttpClient, name: &str) -> i64 {
    let groups = list_of(client, "/api/groups");
    let group = groups
        .iter()
        .find(|group| group["name"] == name)
        .unwrap_or_else(|| panic!("no group {name}"));
    int(group, "group_id")
}

// ── Settings API ─────────────────────────────────────────────────────────────

#[test]
fn given_a_running_server_with_default_settings_when_the_admin_reads_them_then_every_expected_key_has_a_sensible_default()
 {
    let fx = admin_server();

    // WHEN the admin reads the current settings
    let settings = get_json(&fx.client, "/api/settings").expect("the settings");

    // THEN the response contains all expected setting keys with sensible defaults
    for key in ["webhook_url", "offline_after_seconds", "escalation_timeout_seconds"] {
        assert!(settings.get(key).is_some(), "{key}");
    }
    assert!(int(&settings, "offline_after_seconds") > 0);
    let retention = get_json(&fx.client, "/api/control/settings").expect("the retention");
    assert_eq!(int(&retention, "metrics_retention_days"), 30);
}

#[test]
fn given_a_running_server_when_the_admin_updates_metrics_retention_days_to_7_then_the_next_read_reflects_it() {
    let fx = admin_server();

    // WHEN the admin updates metrics_retention_days to 7
    assert!(put_json_ok(
        &fx.client,
        "/api/control/settings",
        &json!({ "metrics_retention_days": 7 })
    ));

    // THEN subsequent GET /api/control/settings reflects the new value
    let updated = get_json(&fx.client, "/api/control/settings").expect("the settings");
    assert_eq!(int(&updated, "metrics_retention_days"), 7);
}

#[test]
fn given_a_running_server_when_the_admin_submits_an_out_of_range_metrics_retention_days_then_the_server_rejects_it_with_400()
 {
    let fx = admin_server();

    // WHEN the admin submits an out-of-range metrics_retention_days value
    // THEN the server rejects it with a 400 response
    assert!(put_json_error(
        &fx.client,
        "/api/control/settings",
        &json!({ "metrics_retention_days": 0 })
    ));
    assert!(put_json_error(
        &fx.client,
        "/api/control/settings",
        &json!({ "metrics_retention_days": 366 })
    ));
}

#[test]
fn given_a_running_server_when_the_admin_updates_offline_after_seconds_then_the_value_is_persisted() {
    let fx = admin_server();

    // WHEN the admin updates offline_after_seconds
    assert!(put_json_ok(
        &fx.client,
        "/api/settings",
        &json!({ "offline_after_seconds": 60 })
    ));

    // THEN the value is persisted
    let updated = get_json(&fx.client, "/api/settings").expect("the settings");
    assert_eq!(int(&updated, "offline_after_seconds"), 60);
}

#[test]
fn given_a_running_server_when_an_unauthenticated_request_is_made_to_get_settings_then_the_server_returns_401() {
    let fx = admin_server();

    // WHEN an unauthenticated request is made to GET /api/settings
    let reply = fx.anonymous_client().get("/api/settings", &[]);

    // THEN the server returns 401
    assert_eq!(status_of(reply), 401);
}

// ── Silence rules API ────────────────────────────────────────────────────────

#[test]
fn given_a_fresh_server_when_the_operator_lists_silence_rules_then_the_list_is_empty() {
    let fx = admin_server();

    let list = get_json(&fx.client, "/api/silences").expect("the list");

    assert_eq!(list.as_array().map(Vec::len), Some(0));
}

/// Creates a global silence rule and returns its id and `until_ms`.
fn create_global_silence(fx: &ServerFixture) -> (i64, i64) {
    let until_ms = now_ms() + 3_600_000;
    let result = post_json_ok(
        &fx.client,
        "/api/silences",
        &json!({ "agent_id": "*", "indicator": "*", "reason": "integration test", "until_ms": until_ms }),
    )
    .expect("the silence is created");
    let silence_id = int(&result, "silence_id");
    assert!(silence_id > 0);
    (silence_id, until_ms)
}

#[test]
fn given_a_created_global_silence_rule_when_the_silences_are_listed_then_the_new_rule_has_the_correct_fields() {
    let fx = admin_server();

    // WHEN the operator creates a global silence rule
    let (_, until_ms) = create_global_silence(&fx);

    // THEN GET /api/silences returns the new rule with correct fields
    let list = list_of(&fx.client, "/api/silences");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["agent_id"], "*");
    assert_eq!(list[0]["indicator"], "*");
    assert_eq!(list[0]["reason"], "integration test");
    assert_eq!(int(&list[0], "until_ms"), until_ms);
    assert_eq!(list[0]["created_by"], "thewatcher");
}

#[test]
fn given_a_created_global_silence_rule_when_it_is_deleted_then_it_is_removed_from_the_list() {
    let fx = admin_server();
    let (silence_id, _) = create_global_silence(&fx);

    assert!(delete_ok(&fx.client, &format!("/api/silences/{silence_id}")));

    assert!(list_of(&fx.client, "/api/silences").is_empty());
}

#[test]
fn given_a_running_server_when_the_operator_creates_a_silence_with_until_ms_in_the_past_then_the_server_rejects_it() {
    let fx = admin_server();

    let result = post_json_ok(
        &fx.client,
        "/api/silences",
        &json!({ "agent_id": "*", "indicator": "*", "reason": "stale", "until_ms": 1000 }),
    );

    assert!(result.is_none());
}

#[test]
fn given_an_existing_agent_when_a_silence_scoped_to_it_and_an_indicator_is_created_then_the_scoped_rule_appears_in_the_list()
 {
    let fx = admin_server();
    // A silence may only name an agent that exists.
    assert!(fx.enroll_and_approve_default("my-agent"));

    // WHEN a silence scoped to a specific agent and indicator is created
    let until_ms = now_ms() + 7_200_000;
    let result = post_json_ok(
        &fx.client,
        "/api/silences",
        &json!({ "agent_id": "my-agent", "indicator": "cpu", "reason": "cpu spike window", "until_ms": until_ms }),
    );

    // THEN the scoped rule appears in the list with correct fields
    assert!(result.is_some());
    let list = list_of(&fx.client, "/api/silences");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["agent_id"], "my-agent");
    assert_eq!(list[0]["indicator"], "cpu");
}

// ── Maintenance windows API ──────────────────────────────────────────────────

#[test]
fn given_a_fresh_server_when_the_operator_lists_maintenance_windows_then_the_list_is_empty() {
    let fx = admin_server();

    let list = get_json(&fx.client, "/api/maintenance-windows").expect("the list");

    assert_eq!(list.as_array().map(Vec::len), Some(0));
}

/// Schedules a window for all agents and returns its id, start and end.
fn create_window(fx: &ServerFixture) -> (i64, i64, i64) {
    let start_ms = now_ms() + 60_000;
    let end_ms = start_ms + 3_600_000;
    let result = post_json_ok(
        &fx.client,
        "/api/maintenance-windows",
        &json!({ "agent_id": "*", "start_ms": start_ms, "end_ms": end_ms, "reason": "weekly patching" }),
    )
    .expect("the window is created");
    let window_id = int(&result, "window_id");
    assert!(window_id > 0);
    (window_id, start_ms, end_ms)
}

#[test]
fn given_a_scheduled_maintenance_window_when_the_windows_are_listed_then_it_is_returned_with_its_fields() {
    let fx = admin_server();

    let (_, start_ms, end_ms) = create_window(&fx);

    let list = list_of(&fx.client, "/api/maintenance-windows");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["agent_id"], "*");
    assert_eq!(int(&list[0], "start_ms"), start_ms);
    assert_eq!(int(&list[0], "end_ms"), end_ms);
    assert_eq!(list[0]["reason"], "weekly patching");
    assert_eq!(list[0]["created_by"], "thewatcher");
}

#[test]
fn given_a_scheduled_maintenance_window_when_it_is_deleted_then_it_is_removed() {
    let fx = admin_server();
    let (window_id, _, _) = create_window(&fx);

    assert!(delete_ok(&fx.client, &format!("/api/maintenance-windows/{window_id}")));

    assert!(list_of(&fx.client, "/api/maintenance-windows").is_empty());
}

#[test]
fn given_a_running_server_when_a_window_with_end_before_start_is_submitted_then_the_server_rejects_it() {
    let fx = admin_server();
    let start_ms = now_ms() + 3_600_000;

    let result = post_json_ok(
        &fx.client,
        "/api/maintenance-windows",
        &json!({ "agent_id": "*", "start_ms": start_ms, "end_ms": start_ms - 1, "reason": "bad" }),
    );

    assert!(result.is_none());
}

// ── User management API ──────────────────────────────────────────────────────

fn create_alice(fx: &ServerFixture) -> i64 {
    let result = create_user(
        fx,
        &json!({ "login": "alice@x.test", "password": "s3cure!password", "group": "viewer" }),
    );
    let user_id = int(&result, "user_id");
    assert!(user_id > 0);
    user_id
}

#[test]
fn given_a_created_viewer_when_the_users_are_listed_then_alice_appears() {
    let fx = admin_server();

    create_alice(&fx);

    let users = list_of(&fx.client, "/api/users");
    assert!(users.iter().any(|user| user["login"] == "alice@x.test"));
}

#[test]
fn given_a_created_viewer_when_alice_logs_in_with_her_initial_password_then_she_reads_the_users_of_her_tenant_without_hashes()
 {
    let fx = admin_server();
    create_alice(&fx);

    // WHEN alice logs in with her initial password
    let alice = client_as(&fx, "alice@x.test", "s3cure!password");

    // THEN a viewer reads the users of her tenant, with levels and without password hashes
    let users = list_of(&alice, "/api/users");
    let mut logins: Vec<&str> = users.iter().map(|user| user["login"].as_str().unwrap()).collect();
    logins.sort_unstable();
    assert_eq!(logins, vec!["alice@x.test", "thewatcher"]);
    let admin = users.iter().find(|user| user["login"] == "thewatcher").unwrap();
    assert_eq!(admin["level"], "admin");
    assert_eq!(admin["built_in"], true);
    assert!(users.iter().all(|user| user.get("password_hash").is_none()));
    // AND a viewer cannot create users
    assert!(
        post_json_ok(
            &alice,
            "/api/users",
            &json!({ "login": "carol@x.test", "password": "carol-password-1!" })
        )
        .is_none()
    );
}

#[test]
fn given_a_created_user_when_the_admin_changes_her_password_then_the_old_password_stops_working_and_she_must_replace_the_new_one()
 {
    let fx = admin_server();
    let user_id = create_alice(&fx);

    assert!(put_json_ok(
        &fx.client,
        &format!("/api/users/{user_id}/password"),
        &json!({ "password": "n3w-password-1!" })
    ));

    let mut alice = fx.anonymous_client();
    assert!(!login_as(&mut alice, "alice@x.test", "s3cure!password"));
    // The password the admin set opens no session until she replaces it.
    assert!(!login_as(&mut alice, "alice@x.test", "n3w-password-1!"));
    assert!(login_changing_password(
        &mut alice,
        "alice@x.test",
        "n3w-password-1!",
        "her-own-password-2!"
    ));
    assert!(login_as(&mut alice, "alice@x.test", "her-own-password-2!"));
}

#[test]
fn given_a_created_user_when_the_admin_disables_her_then_login_fails_and_re_enabling_restores_it() {
    let fx = admin_server();
    let user_id = create_alice(&fx);

    let disabled = fx
        .client
        .put_json(&format!("/api/users/{user_id}/disable"), &[], "")
        .expect("the API answers");
    assert_eq!(disabled.status, 200);
    let mut alice = fx.anonymous_client();
    assert!(!login_as(&mut alice, "alice@x.test", "s3cure!password"));

    let enabled = fx
        .client
        .put_json(&format!("/api/users/{user_id}/enable"), &[], "")
        .expect("the API answers");
    assert_eq!(enabled.status, 200);
    assert!(login_as(&mut alice, "alice@x.test", "s3cure!password"));
}

#[test]
fn given_a_created_user_when_the_admin_deletes_her_then_she_no_longer_appears_in_the_user_list() {
    let fx = admin_server();
    let user_id = create_alice(&fx);

    assert!(delete_ok(&fx.client, &format!("/api/users/{user_id}")));

    let users = list_of(&fx.client, "/api/users");
    assert!(!users.iter().any(|user| user["login"] == "alice@x.test"));
}

#[test]
fn given_a_running_server_when_the_admin_submits_a_user_with_an_unknown_group_then_the_server_rejects_it_with_400() {
    let fx = admin_server();

    let result = post_json_ok(
        &fx.client,
        "/api/users",
        &json!({ "login": "baduser@x.test", "password": "pw123-long-enough", "group": "superadmin" }),
    );

    assert!(result.is_none());
}

#[test]
fn given_a_running_server_when_the_admin_submits_a_user_with_an_empty_login_or_one_that_is_no_email_address_then_the_server_rejects_it_with_400()
 {
    let fx = admin_server();

    for login in ["", "alice", "alice@", "@x.test"] {
        let reply = fx.client.post_json(
            "/api/users",
            &[],
            &json!({ "login": login, "password": "pw123-long-enough" }).to_string(),
        );
        assert_eq!(status_of(reply), 400, "{login:?}");
    }
}

// ── Group management API ─────────────────────────────────────────────────────

#[test]
fn given_a_fresh_server_when_the_admin_lists_groups_then_the_tenants_three_groups_are_returned_viewer_first() {
    let fx = admin_server();

    let list = list_of(&fx.client, "/api/groups");

    let names: Vec<&str> = list.iter().map(|group| group["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["viewer", "operator", "admin"]);
    assert!(list.iter().all(|group| int(group, "group_id") > 0));
}

#[test]
fn given_a_running_server_when_the_admin_posts_a_group_then_the_route_is_gone_and_the_groups_are_unchanged() {
    let fx = admin_server();

    let reply = fx
        .client
        .post_json("/api/groups", &[], &json!({ "name": "ops-team" }).to_string());

    assert_eq!(status_of(reply), 404);
    assert_eq!(list_of(&fx.client, "/api/groups").len(), 3);
}

#[test]
fn given_a_created_viewer_when_the_admin_adds_her_to_operator_then_the_user_list_shows_her_as_operator_and_removal_restores_viewer()
 {
    let fx = admin_server();
    let alice_id = create_alice(&fx);
    let operator = group_id_named(&fx.client, "operator");
    let members = format!("/api/groups/{operator}/members");

    // WHEN the admin adds alice to the operator group
    assert!(post_json_ok(&fx.client, &members, &json!({ "user_id": alice_id })).is_some());

    // THEN the user list shows her as an operator
    let level_of_alice = |fx: &ServerFixture| {
        let users = list_of(&fx.client, "/api/users");
        users.iter().find(|user| user["login"] == "alice@x.test").unwrap()["level"].clone()
    };
    assert_eq!(level_of_alice(&fx), "operator");
    // AND removing her from the group makes her a viewer again
    assert!(delete_ok(&fx.client, &format!("{members}/{alice_id}")));
    assert_eq!(level_of_alice(&fx), "viewer");
}

// ── Views API ────────────────────────────────────────────────────────────────

struct ScopedViews {
    _fx: ServerFixture,
    ops: HttpClient,
    shared_view_id: i64,
    own_view_id: i64,
    admin_private_view_id: i64,
}

/// An operator, a public view and a private view of the admin's, and a private
/// view of the operator's own.
fn scoped_views() -> ScopedViews {
    let fx = admin_server();
    create_user(
        &fx,
        &json!({
            "login": "ops_operator@x.test",
            "password": "operator-password!",
            "group": "operator",
        }),
    );
    let view = |client: &HttpClient, name: &str, is_public: bool| {
        let created = post_json_created(client, "/api/views", &json!({ "name": name, "is_public": is_public }))
            .expect("the view is created");
        int(&created, "view_id")
    };
    let shared_view_id = view(&fx.client, "Shared view", true);
    let admin_private_view_id = view(&fx.client, "Admin private view", false);
    let ops = client_as(&fx, "ops_operator@x.test", "operator-password!");
    let own_view_id = view(&ops, "Operator's own view", false);
    ScopedViews {
        _fx: fx,
        ops,
        shared_view_id,
        own_view_id,
        admin_private_view_id,
    }
}

#[test]
fn given_an_operator_when_it_lists_groups_then_the_tenants_three_groups_are_returned() {
    let scoped = scoped_views();

    let groups = list_of(&scoped.ops, "/api/groups");

    let names: Vec<&str> = groups.iter().map(|group| group["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["viewer", "operator", "admin"]);
}

#[test]
fn given_an_operator_when_it_lists_views_then_public_views_and_its_own_are_returned_but_not_anothers_private_one() {
    let scoped = scoped_views();

    let views = list_of(&scoped.ops, "/api/views");

    let mut ids: Vec<i64> = views.iter().map(|view| int(view, "view_id")).collect();
    ids.sort_unstable();
    let mut expected = vec![scoped.shared_view_id, scoped.own_view_id];
    expected.sort_unstable();
    assert_eq!(ids, expected);
    assert!(views.iter().all(|view| view.get("group_id").is_none()));
    assert!(views.iter().all(|view| view["owner_login"].is_string()));
}

#[test]
fn given_an_operator_when_it_opens_a_private_view_of_the_admin_then_the_server_rejects_access() {
    let scoped = scoped_views();

    let reply = scoped
        .ops
        .get(&format!("/api/views/{}", scoped.admin_private_view_id), &[]);

    assert_eq!(status_of(reply), 403);
}

/// A private view of agents a and b (and c, for the update) made by the admin.
fn production_view(fx: &ServerFixture) -> Value {
    // A view may only name agents that exist (404 otherwise); agent-c is used by the update below.
    for agent_id in ["agent-a", "agent-b", "agent-c"] {
        assert!(fx.enroll_and_approve_default(agent_id));
        std::thread::sleep(Duration::from_millis(1100)); // per-source enrollment rate limit
    }
    post_json_created(
        &fx.client,
        "/api/views",
        &json!({ "name": "Production", "is_public": false, "agent_ids": ["agent-a", "agent-b"] }),
    )
    .expect("the view is created")
}

#[test]
fn given_a_created_private_view_with_two_agents_when_the_server_answers_then_it_returns_the_full_view_record() {
    let fx = admin_server();

    let created = production_view(&fx);

    assert!(int(&created, "view_id") > 0);
    assert_eq!(created["name"], "Production");
    assert_eq!(created["is_public"], false);
    assert_eq!(created["agent_ids"].as_array().map(Vec::len), Some(2));
}

#[test]
fn given_a_created_view_when_the_views_are_listed_and_fetched_then_the_created_view_is_returned() {
    let fx = admin_server();
    let view_id = int(&production_view(&fx), "view_id");

    let list = list_of(&fx.client, "/api/views");
    assert_eq!(list.len(), 1);
    assert_eq!(int(&list[0], "view_id"), view_id);
    let view = get_json(&fx.client, &format!("/api/views/{view_id}")).expect("the view");
    assert_eq!(view["name"], "Production");
    assert_eq!(view["agent_ids"].as_array().map(Vec::len), Some(2));
}

#[test]
fn given_a_created_view_when_it_is_updated_then_the_name_and_agent_list_change() {
    let fx = admin_server();
    let view_id = int(&production_view(&fx), "view_id");

    assert!(put_json_ok(
        &fx.client,
        &format!("/api/views/{view_id}"),
        &json!({ "name": "Production (updated)", "agent_ids": ["agent-a", "agent-b", "agent-c"] })
    ));

    let view = get_json(&fx.client, &format!("/api/views/{view_id}")).expect("the view");
    assert_eq!(view["name"], "Production (updated)");
    assert_eq!(view["agent_ids"].as_array().map(Vec::len), Some(3));
}

#[test]
fn given_a_created_view_when_it_is_deleted_then_the_view_list_is_empty() {
    let fx = admin_server();
    let view_id = int(&production_view(&fx), "view_id");

    assert!(delete_ok(&fx.client, &format!("/api/views/{view_id}")));

    assert!(list_of(&fx.client, "/api/views").is_empty());
}

#[test]
fn given_a_fresh_server_when_the_admin_lists_views_then_the_response_is_an_empty_array() {
    let fx = admin_server();

    let list = get_json(&fx.client, "/api/views").expect("the list");

    assert_eq!(list.as_array().map(Vec::len), Some(0));
}

/// A private view owned by the admin and a viewer, alice, who tries to use it.
fn private_view_and_alice() -> (ServerFixture, HttpClient, i64) {
    let fx = admin_server();
    create_user(
        &fx,
        &json!({ "login": "alice_view@x.test", "password": "alice-password-1!", "group": "viewer" }),
    );
    let created = post_json_created(
        &fx.client,
        "/api/views",
        &json!({ "name": "Private", "is_public": false }),
    )
    .expect("the view is created");
    let view_id = int(&created, "view_id");
    let alice = client_as(&fx, "alice_view@x.test", "alice-password-1!");
    (fx, alice, view_id)
}

#[test]
fn given_a_private_view_when_a_different_viewer_gets_it_then_the_server_returns_403() {
    let (_fx, alice, view_id) = private_view_and_alice();

    assert_eq!(status_of(alice.get(&format!("/api/views/{view_id}"), &[])), 403);
}

#[test]
fn given_a_private_view_when_a_different_viewer_lists_views_then_the_private_view_is_absent() {
    let (_fx, alice, _) = private_view_and_alice();

    assert!(list_of(&alice, "/api/views").is_empty());
}

#[test]
fn given_a_private_view_owned_by_the_admin_when_a_different_viewer_deletes_it_then_the_server_returns_403() {
    let (_fx, alice, view_id) = private_view_and_alice();

    assert_eq!(status_of(alice.delete(&format!("/api/views/{view_id}"), &[])), 403);
}

/// A public view of the admin's and a viewer, bob, in the same tenant.
fn public_view_and_bob() -> (ServerFixture, HttpClient, i64) {
    let fx = admin_server();
    create_user(
        &fx,
        &json!({ "login": "bob_view@x.test", "password": "bob-password-1!", "group": "viewer" }),
    );
    let created = post_json_created(
        &fx.client,
        "/api/views",
        &json!({ "name": "Public Fleet", "is_public": true }),
    )
    .expect("the view is created");
    let view_id = int(&created, "view_id");
    let bob = client_as(&fx, "bob_view@x.test", "bob-password-1!");
    (fx, bob, view_id)
}

#[test]
fn given_a_public_view_when_another_user_gets_it_directly_then_the_view_is_returned() {
    let (_fx, bob, view_id) = public_view_and_bob();

    let view = get_json(&bob, &format!("/api/views/{view_id}")).expect("the view");

    assert_eq!(view["name"], "Public Fleet");
}

#[test]
fn given_a_public_view_when_another_user_lists_views_then_the_public_view_appears() {
    let (_fx, bob, view_id) = public_view_and_bob();

    let list = list_of(&bob, "/api/views");

    assert_eq!(list.len(), 1);
    assert_eq!(int(&list[0], "view_id"), view_id);
}

#[test]
fn given_a_running_server_when_a_view_is_created_with_an_empty_name_then_the_server_rejects_it_with_400() {
    let fx = admin_server();

    let reply = fx
        .client
        .post_json("/api/views", &[], &json!({ "name": "" }).to_string());

    assert_eq!(status_of(reply), 400);
}

// ── Alert listing API ────────────────────────────────────────────────────────

#[test]
fn given_a_server_with_no_agents_when_the_alert_listings_are_requested_then_each_is_an_empty_json_array() {
    let fx = admin_server();

    for path in [
        "/api/alerts",
        "/api/alerts?include_archived=1",
        "/api/alerts/unacknowledged",
    ] {
        // WHEN the listing is called
        let alerts = get_json(&fx.client, path).unwrap_or_else(|| panic!("GET {path} failed"));

        // THEN the response is an empty JSON array
        assert_eq!(alerts.as_array().map(Vec::len), Some(0), "{path}");
    }
}

#[test]
fn given_a_server_with_no_agents_when_bulk_ack_and_bulk_archive_get_an_empty_alert_ids_array_then_the_server_responds_ok_with_count_0()
 {
    let fx = admin_server();

    let acked = post_json_ok(
        &fx.client,
        "/api/alerts/bulk-ack",
        &json!({ "alert_ids": [], "note": "integration test" }),
    )
    .expect("bulk-ack answers");
    let archived = post_json_ok(&fx.client, "/api/alerts/bulk-archive", &json!({ "alert_ids": [] }))
        .expect("bulk-archive answers");

    for result in [acked, archived] {
        assert_eq!(result["ok"], true);
        assert_eq!(int(&result, "count"), 0);
    }
}

#[test]
fn given_a_server_with_no_agents_when_an_unauthenticated_client_calls_get_alerts_then_the_server_returns_401() {
    let fx = admin_server();

    assert_eq!(status_of(fx.anonymous_client().get("/api/alerts", &[])), 401);
}

// ── Session and login API ────────────────────────────────────────────────────

#[test]
fn given_a_running_server_when_an_unauthenticated_client_calls_get_session_then_the_server_returns_401() {
    let fx = started_server();
    let unauthenticated = fx.anonymous_client();
    let mut status = None;

    // THEN the server returns 401
    assert!(eventually(
        || {
            status = unauthenticated.get("/api/session", &[]).map(|reply| reply.status);
            status.is_some()
        },
        WAIT,
        POLL
    ));
    assert_eq!(status, Some(401));
}

#[test]
fn given_an_admin_that_logged_in_when_get_session_is_requested_then_it_returns_login_level_and_tenant() {
    let fx = admin_server();

    let session = get_json(&fx.client, "/api/session").expect("the session");

    assert_eq!(session["login"], "thewatcher");
    assert_eq!(session["level"], "admin");
    assert_eq!(session["global"], true);
    assert!(session["tenant_id"].as_i64().is_some_and(|id| id > 0));
    assert!(session.get("username").is_none() && session.get("role").is_none());
}

#[test]
fn given_an_admin_that_logged_in_when_the_admin_logs_out_then_get_session_returns_401() {
    let fx = admin_server();

    assert!(post_ok(&fx.client, "/api/logout"));

    assert_eq!(status_of(fx.client.get("/api/session", &[])), 401);
}

/// An unsafe request that changes state: creates the user `login`.
fn post_user(fx: &ServerFixture, headers: &[(&str, &str)], login: &str) -> HttpReply {
    fx.client
        .post_json(
            "/api/users",
            headers,
            &json!({ "login": login, "password": "origin-test-password-1" }).to_string(),
        )
        .expect("the API answers")
}

#[test]
fn given_a_logged_in_admin_when_a_browser_sends_an_unsafe_request_from_another_origin_then_the_server_rejects_it_before_it_changes_state()
 {
    let fx = admin_server();

    // WHEN a browser sends an unsafe authenticated request from another origin
    let reply = post_user(&fx, &[("Origin", "http://evil.example")], "cross-origin@x.test");

    // THEN the server rejects the request before it changes state
    assert_eq!(reply.status, 403);
    let users = list_of(&fx.client, "/api/users");
    assert!(users.iter().all(|user| user["login"] != "cross-origin@x.test"));
}

#[test]
fn given_a_logged_in_admin_when_the_same_request_comes_from_the_api_host_origin_then_the_server_allows_it() {
    let fx = admin_server();
    let origin = format!("http://127.0.0.1:{}", fx.runner.config.api_port);

    let reply = post_user(&fx, &[("Origin", &origin)], "same-origin@x.test");

    assert_eq!(reply.status, 200);
}

#[test]
fn given_a_logged_in_admin_when_a_proxied_https_request_uses_an_origin_with_an_implicit_default_port_then_the_server_normalizes_it_and_allows_it()
 {
    let fx = admin_server();

    let reply = post_user(
        &fx,
        &[
            ("Host", "watcher.example.com:443"),
            ("Origin", "https://watcher.example.com"),
            ("X-Forwarded-Proto", "https"),
        ],
        "default-port@x.test",
    );

    assert_eq!(reply.status, 200);
}

#[test]
fn given_a_logged_in_admin_when_a_proxied_https_request_receives_an_http_origin_on_the_same_host_then_the_server_rejects_it_as_a_different_origin()
 {
    let fx = admin_server();

    let reply = post_user(
        &fx,
        &[
            ("Host", "watcher.example.com"),
            ("Origin", "http://watcher.example.com"),
            ("X-Forwarded-Proto", "https"),
        ],
        "wrong-scheme@x.test",
    );

    assert_eq!(reply.status, 403);
}

#[test]
fn given_a_logged_in_admin_when_the_request_comes_from_the_dashboard_on_the_same_loopback_host_then_the_server_allows_it_with_credentialed_cors_headers()
 {
    let fx = admin_server();

    let reply = post_user(&fx, &[("Origin", "http://localhost:5173")], "dashboard@x.test");

    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("Access-Control-Allow-Origin"), "http://localhost:5173");
    assert_eq!(reply.header("Access-Control-Allow-Credentials"), "true");
}

#[test]
fn given_a_running_server_when_login_uses_the_wrong_password_then_the_server_returns_401() {
    let fx = started_server();

    let reply = fx.anonymous_client().post_json(
        "/api/login",
        &[],
        &json!({ "login": "thewatcher", "password": "wrongpassword" }).to_string(),
    );

    assert_eq!(status_of(reply), 401);
}

#[test]
fn given_a_running_server_when_login_uses_a_non_existent_login_then_the_server_returns_401() {
    let fx = started_server();

    let reply = fx.anonymous_client().post_json(
        "/api/login",
        &[],
        &json!({ "login": "nobody@x.test", "password": "pw" }).to_string(),
    );

    assert_eq!(status_of(reply), 401);
}

// ── Enrollment rejection and agent configuration APIs ────────────────────────

const DASHBOARD_ORIGIN: [(&str, &str); 1] = [("Origin", "http://localhost:5173")];

/// Sends an enrollment request for a fresh agent and waits for it to be listed as pending.
fn enroll_pending(fx: &ServerFixture, agent_id: &str) -> thewatcher::proto::EnrollResponse {
    let keys = generate_curve_keypair().expect("agent keys");
    let reply = enroll(
        &fx.runner.config.enrollment_address,
        &make_enroll_request(
            agent_id,
            &keys.public_key_z85,
            "integration-host",
            &fx.runner.enrollment_token(),
        ),
    )
    .expect("the server answers the enrollment");
    assert!(eventually(
        || find_pending_agent(&fx.client, agent_id).is_some(),
        WAIT,
        POLL
    ));
    reply
}

#[test]
fn given_an_enrollment_request_when_the_agent_is_listed_as_pending_then_it_has_the_correct_fields() {
    let fx = admin_server();
    let agent_id = format!("cfg-agent-{}", now_ms());

    // WHEN the agent sends an enrollment request
    let pending_response = enroll_pending(&fx, &agent_id);

    // THEN the agent appears in GET /api/pending-enrollments with the correct fields
    assert!(!pending_response.approved);
    assert_eq!(pending_response.message, "pending approval");
    let pending = find_pending_agent(&fx.client, &agent_id).expect("the pending agent");
    assert_eq!(pending["agent_id"], agent_id.as_str());
    assert_eq!(pending["approved"], false);
    assert_eq!(pending["rejected"], false);
    assert_eq!(pending["hostname"], "integration-host");
}

#[test]
fn given_a_pending_enrollment_when_the_admin_rejects_it_then_the_agent_leaves_the_pending_list() {
    let fx = admin_server();
    let agent_id = format!("cfg-agent-{}", now_ms());
    enroll_pending(&fx, &agent_id);

    // WHEN the admin rejects the enrollment
    let reply = fx
        .client
        .post_json(&format!("/api/agents/{agent_id}/reject"), &DASHBOARD_ORIGIN, "")
        .expect("the API answers");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("Access-Control-Allow-Origin"), "http://localhost:5173");

    // THEN the agent no longer appears in the pending-enrollments list
    assert!(find_pending_agent(&fx.client, &agent_id).is_none());
}

/// A second agent enrolled and approved through the API with the dashboard origin.
fn approved_config_agent() -> (ServerFixture, String) {
    let fx = admin_server();
    let agent_id = format!("cfg-agent-b-{}", now_ms() + 1);
    enroll_pending(&fx, &agent_id);
    let approved = fx
        .client
        .post_json(&format!("/api/agents/{agent_id}/approve"), &DASHBOARD_ORIGIN, "")
        .expect("the API answers");
    assert_eq!(approved.status, 200);
    assert_eq!(approved.header("Access-Control-Allow-Origin"), "http://localhost:5173");
    assert!(eventually(|| find_agent(&fx.client, &agent_id).is_some(), WAIT, POLL));
    (fx, agent_id)
}

fn thresholds(cpu: (f64, f64, f64)) -> Value {
    let band = |warning: f64, degraded: f64, critical: f64| json!({ "warning_pct_of_avg": warning, "degraded_pct_of_avg": degraded, "critical_pct_of_avg": critical });
    json!({ "thresholds": {
        "cpu": band(cpu.0, cpu.1, cpu.2),
        "memory": band(110.0, 130.0, 150.0),
        "disk": band(110.0, 130.0, 150.0),
        "network": band(110.0, 130.0, 150.0),
    } })
}

#[test]
fn given_an_approved_agent_when_the_admin_sets_its_description_then_it_is_reflected_in_get_agents() {
    let (fx, agent_id) = approved_config_agent();

    let result = post_json_ok(
        &fx.client,
        &format!("/api/agents/{agent_id}/description"),
        &json!({ "description": "Primary integration-test agent" }),
    )
    .expect("the description is accepted");

    assert_eq!(result["ok"], true);
    let agent = find_agent(&fx.client, &agent_id).expect("the agent");
    assert_eq!(agent["description"], "Primary integration-test agent");
}

#[test]
fn given_an_approved_agent_when_the_admin_updates_its_thresholds_then_the_server_acknowledges_ok() {
    let (fx, agent_id) = approved_config_agent();

    let result = post_json_ok(
        &fx.client,
        &format!("/api/agents/{agent_id}/thresholds"),
        &thresholds((110.0, 130.0, 150.0)),
    )
    .expect("the thresholds are accepted");

    assert_eq!(result["ok"], true);
}

#[test]
fn given_an_approved_agent_when_invalid_thresholds_with_warning_above_degraded_are_submitted_then_the_server_returns_400()
 {
    let (fx, agent_id) = approved_config_agent();

    let reply = fx
        .client
        .post_json(
            &format!("/api/agents/{agent_id}/thresholds"),
            &[],
            &thresholds((150.0, 110.0, 200.0)).to_string(),
        )
        .expect("the API answers");

    assert_eq!(reply.status, 400);
}

#[test]
fn given_an_approved_agent_without_samples_when_its_uptime_is_requested_then_the_response_is_well_formed_with_zero_samples()
 {
    let (fx, agent_id) = approved_config_agent();

    let uptime = get_json(&fx.client, &format!("/api/uptime/{agent_id}")).expect("the uptime");

    assert_eq!(uptime["agent_id"], agent_id.as_str());
    for key in ["uptime_percent", "actual_samples", "expected_samples"] {
        assert!(uptime.get(key).is_some(), "{key}");
    }
    assert_eq!(int(&uptime, "actual_samples"), 0);
}

#[test]
fn given_a_running_server_when_the_uptime_of_a_non_existent_agent_is_requested_then_the_server_returns_404() {
    let fx = admin_server();

    assert_eq!(status_of(fx.client.get("/api/uptime/does-not-exist", &[])), 404);
}

#[test]
fn given_an_approved_agent_with_no_log_data_when_its_log_matches_are_requested_then_an_empty_array_is_returned() {
    let (fx, agent_id) = approved_config_agent();

    let matches = get_json(&fx.client, &format!("/api/agents/{agent_id}/log-matches")).expect("the matches");

    assert_eq!(matches.as_array().map(Vec::len), Some(0));
}

#[test]
fn given_an_approved_agent_when_it_is_deleted_then_it_is_removed_from_get_agents() {
    let (fx, agent_id) = approved_config_agent();

    assert!(delete_ok(&fx.client, &format!("/api/agents/{agent_id}")));

    assert!(find_agent(&fx.client, &agent_id).is_none());
}

// ── Runbooks API ─────────────────────────────────────────────────────────────

const CPU_RUNBOOK_URL: &str = "https://wiki.example.com/cpu-runbook";

fn cpu_runbook() -> Value {
    json!({ "indicator": "cpu", "status": "red", "url": CPU_RUNBOOK_URL, "notes": "Check top processes" })
}

#[test]
fn given_an_empty_store_when_runbooks_are_listed_then_an_empty_array_is_returned() {
    let fx = admin_server();

    let list = get_json(&fx.client, "/api/runbooks").expect("the list");

    assert_eq!(list.as_array().map(Vec::len), Some(0));
}

#[test]
fn given_a_cpu_red_runbook_when_it_is_created_then_a_201_response_returns_the_runbook_record() {
    let fx = admin_server();

    let created = post_json_created(&fx.client, "/api/runbooks", &cpu_runbook()).expect("created");

    assert!(int(&created, "runbook_id") > 0);
    assert_eq!(created["indicator"], "cpu");
    assert_eq!(created["status"], "red");
    assert_eq!(created["url"], CPU_RUNBOOK_URL);
    assert_eq!(created["notes"], "Check top processes");
}

#[test]
fn given_a_created_runbook_when_runbooks_are_listed_then_the_new_runbook_is_listed() {
    let fx = admin_server();
    post_json_created(&fx.client, "/api/runbooks", &cpu_runbook()).expect("created");

    let list = list_of(&fx.client, "/api/runbooks");

    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["indicator"], "cpu");
}

#[test]
fn given_a_created_runbook_when_it_is_deleted_then_the_runbook_list_is_empty_again() {
    let fx = admin_server();
    let created = post_json_created(&fx.client, "/api/runbooks", &cpu_runbook()).expect("created");

    assert!(delete_ok(
        &fx.client,
        &format!("/api/runbooks/{}", int(&created, "runbook_id"))
    ));

    assert!(list_of(&fx.client, "/api/runbooks").is_empty());
}

#[test]
fn given_a_runbook_with_an_invalid_status_when_it_is_posted_then_a_400_error_is_returned() {
    let fx = admin_server();

    let reply = fx.client.post_json(
        "/api/runbooks",
        &[],
        &json!({ "indicator": "cpu", "status": "purple", "url": "https://example.com" }).to_string(),
    );

    assert_eq!(status_of(reply), 400);
}

#[test]
fn given_a_runbook_with_a_missing_url_when_it_is_posted_then_a_400_error_is_returned() {
    let fx = admin_server();

    let reply = fx.client.post_json(
        "/api/runbooks",
        &[],
        &json!({ "indicator": "cpu", "status": "red" }).to_string(),
    );

    assert_eq!(status_of(reply), 400);
}

fn runbook_viewer() -> (ServerFixture, HttpClient) {
    let fx = admin_server();
    create_user(
        &fx,
        &json!({ "login": "viewer_rb@x.test", "password": "viewer-password!", "group": "viewer" }),
    );
    let viewer = client_as(&fx, "viewer_rb@x.test", "viewer-password!");
    (fx, viewer)
}

#[test]
fn given_a_viewer_user_when_it_tries_to_create_a_runbook_then_a_403_forbidden_response_is_returned() {
    let (_fx, viewer) = runbook_viewer();

    let reply = viewer.post_json(
        "/api/runbooks",
        &[],
        &json!({ "indicator": "cpu", "status": "red", "url": "https://example.com" }).to_string(),
    );

    assert_eq!(status_of(reply), 403);
}

#[test]
fn given_a_viewer_user_when_it_lists_runbooks_then_it_can_still_read_them() {
    let (_fx, viewer) = runbook_viewer();

    let list = get_json(&viewer, "/api/runbooks").expect("the list");

    assert!(list.is_array());
}

#[test]
fn given_an_operator_when_it_creates_or_deletes_generic_runbooks_then_the_server_rejects_both_with_403() {
    let fx = admin_server();
    create_user(
        &fx,
        &json!({
            "login": "operator_rb@x.test",
            "password": "operator-password-1!",
            "group": "operator",
        }),
    );
    let created = post_json_created(
        &fx.client,
        "/api/runbooks",
        &json!({ "indicator": "cpu", "status": "red", "url": CPU_RUNBOOK_URL }),
    )
    .expect("the runbook is created");
    let operator = client_as(&fx, "operator_rb@x.test", "operator-password-1!");

    // WHEN an operator tries to mutate generic runbooks
    let create_reply = operator.post_json(
        "/api/runbooks",
        &[],
        &json!({ "indicator": "memory", "status": "red", "url": "https://example.com" }).to_string(),
    );
    let delete_reply = operator.delete(&format!("/api/runbooks/{}", int(&created, "runbook_id")), &[]);

    // THEN the server rejects create and delete with 403
    assert_eq!(status_of(create_reply), 403);
    assert_eq!(status_of(delete_reply), 403);
}
