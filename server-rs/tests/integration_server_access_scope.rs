//! Cross-group access-scope tests (SEC-11). Port of
//! `integration_tests/server_access_scope_test.cpp`.
//!
//! Per-agent endpoints, runbooks and views must all respect group scoping;
//! previously GET /api/agents/:id/history skipped the agent-access check,
//! GET /api/runbooks returned every runbook to every viewer, and view
//! agent_ids were never validated.

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::api::now_ms;
use support::server_fixture::ServerFixture;

const PASSWORD: &str = "sc0pe-password-1!";

struct ScopeFixture(ServerFixture);

impl ScopeFixture {
    fn start() -> Self {
        let mut fixture = ServerFixture::default();
        fixture.start_and_login();
        Self(fixture)
    }

    fn post(&self, path: &str, body: &Value) -> u16 {
        self.reply(path, body).0
    }

    fn reply(&self, path: &str, body: &Value) -> (u16, Value) {
        let reply = self
            .0
            .client
            .post_json(path, &[], &body.to_string())
            .expect("the API answers");
        let json = if reply.text().is_empty() {
            Value::Null
        } else {
            reply.json()
        };
        (reply.status, json)
    }

    /// Creates a group through the API and returns its id.
    fn create_group(&self, name: &str) -> i64 {
        let (status, body) = self.reply("/api/groups", &json!({ "name": name }));
        assert_eq!(status, 200);
        body["group_id"].as_i64().expect("a group id")
    }

    fn create_user(&self, username: &str, role: &str, group_ids: &[i64]) {
        let status = self.post(
            "/api/users",
            &json!({ "username": username, "password": PASSWORD, "role": role, "group_ids": group_ids }),
        );
        assert_eq!(status, 200, "creating {username}");
    }

    fn enroll_and_approve(&self, agent_id: &str, group_ids: &[i64]) {
        assert!(self.0.enroll_and_approve(
            agent_id,
            "scope-test-host",
            &json!({ "group_ids": group_ids }).to_string()
        ));
    }

    /// Creates groups "<prefix>-group-a" and "<prefix>-group-b", a user in
    /// group B, and one approved agent "<prefix>-agent-a/b" in each group.
    /// Returns group B's id.
    fn seed_two_groups(&self, prefix: &str, username: &str, role: &str) -> i64 {
        let group_a = self.create_group(&format!("{prefix}-group-a"));
        let group_b = self.create_group(&format!("{prefix}-group-b"));
        self.create_user(username, role, &[group_b]);
        self.enroll_and_approve(&format!("{prefix}-agent-a"), &[group_a]);
        std::thread::sleep(Duration::from_millis(1100)); // per-source enrollment rate limit
        self.enroll_and_approve(&format!("{prefix}-agent-b"), &[group_b]);
        group_b
    }

    fn sign_in(&mut self, username: &str) {
        assert!(self.0.login_as(username, PASSWORD), "{username} could not sign in");
    }

    fn status_of_get(&self, path: &str) -> u16 {
        self.0.client.get(path, &[]).expect("the API answers").status
    }
}

// ── Per-agent history ────────────────────────────────────────────────────────

fn history_fixture() -> ScopeFixture {
    // GIVEN a server with group A and group B, an agent in each, and a viewer in group B
    let mut fx = ScopeFixture::start();
    fx.seed_two_groups("scope", "scope_viewer", "group_viewer");
    fx.sign_in("scope_viewer");
    fx
}

#[test]
fn given_a_viewer_in_group_b_when_it_requests_the_history_of_group_as_agent_then_the_request_is_denied() {
    let fx = history_fixture();

    // WHEN the viewer requests the history of group A's agent
    let status = fx.status_of_get("/api/agents/scope-agent-a/history");

    // THEN the request is denied
    assert_eq!(status, 403);
}

#[test]
fn given_a_viewer_in_group_b_when_it_requests_the_history_of_group_bs_agent_then_the_request_is_allowed() {
    let fx = history_fixture();

    // WHEN the viewer requests the history of group B's agent
    let status = fx.status_of_get("/api/agents/scope-agent-b/history");

    // THEN the request is allowed
    assert_eq!(status, 200);
}

// ── Runbook scoping ──────────────────────────────────────────────────────────

const GENERIC_URL: &str = "https://wiki.example.com/generic";
const SECRET_URL: &str = "https://wiki.example.com/secret";

/// Two groups with an agent each, a viewer in group B, and a generic and an
/// agent-scoped (group A) runbook created by the admin.
fn runbook_fixture() -> ScopeFixture {
    let fx = ScopeFixture::start();
    fx.seed_two_groups("rb", "rb_viewer", "group_viewer");
    let generic = json!({ "indicator": "cpu", "status": "red", "url": GENERIC_URL });
    assert_eq!(fx.post("/api/runbooks", &generic), 201);
    let scoped = json!({ "agent_id": "rb-agent-a", "indicator": "cpu", "status": "red", "url": SECRET_URL });
    assert_eq!(fx.post("/api/runbooks", &scoped), 201);
    fx
}

fn runbook_urls(fx: &ScopeFixture) -> Vec<String> {
    let reply = fx.0.client.get("/api/runbooks", &[]).expect("the API answers");
    assert_eq!(reply.status, 200);
    reply
        .json()
        .as_array()
        .expect("an array")
        .iter()
        .map(|runbook| runbook["url"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn given_a_generic_and_a_group_a_runbook_when_the_group_b_viewer_lists_runbooks_then_the_generic_one_is_visible_and_the_group_a_one_is_not()
 {
    let mut fx = runbook_fixture();

    // WHEN the group B viewer lists runbooks
    fx.sign_in("rb_viewer");
    let urls = runbook_urls(&fx);

    // THEN the generic runbook is visible and the group A runbook is not
    assert!(urls.iter().any(|url| url == GENERIC_URL));
    assert!(!urls.iter().any(|url| url == SECRET_URL));
}

#[test]
fn given_a_generic_and_a_group_a_runbook_when_the_admin_lists_runbooks_then_both_are_visible() {
    let fx = runbook_fixture();

    // WHEN the admin lists runbooks
    let urls = runbook_urls(&fx);

    // THEN both runbooks are visible
    assert_eq!(urls.len(), 2);
}

// ── Views ────────────────────────────────────────────────────────────────────

fn view_body(name: &str, group_b: i64, agent_id: &str) -> Value {
    json!({ "name": name, "is_public": true, "group_id": group_b, "agent_ids": [agent_id] })
}

fn view_fixture() -> (ScopeFixture, i64) {
    // GIVEN a server with group A and group B, an agent in each, and an operator in group B
    let mut fx = ScopeFixture::start();
    let group_b = fx.seed_two_groups("view", "view_operator", "group_operator");
    fx.sign_in("view_operator");
    (fx, group_b)
}

#[test]
fn given_an_operator_in_group_b_when_it_creates_a_view_referencing_group_as_agent_then_the_request_is_rejected_with_400()
 {
    let (fx, group_b) = view_fixture();

    // WHEN the operator creates a view referencing group A's agent
    let status = fx.post("/api/views", &view_body("Cross-group leak", group_b, "view-agent-a"));

    // THEN the request is rejected with 400
    assert_eq!(status, 400);
}

#[test]
fn given_an_operator_in_group_b_when_it_creates_a_view_referencing_only_group_bs_agent_then_the_request_is_accepted() {
    let (fx, group_b) = view_fixture();

    // WHEN the operator creates a view referencing only group B's agent
    let status = fx.post("/api/views", &view_body("Own-group view", group_b, "view-agent-b"));

    // THEN the request is accepted
    assert_eq!(status, 201);
}

// ── Runbook URLs and operators ───────────────────────────────────────────────

fn runbook_operator_fixture() -> ScopeFixture {
    // GIVEN a server with group A and group B, an agent in each, and an operator in group B
    let fx = ScopeFixture::start();
    fx.seed_two_groups("rbop", "rbop_operator", "group_operator");
    fx
}

fn disk_runbook(agent_id: Option<&str>) -> Value {
    let mut body = json!({ "indicator": "disk", "status": "red", "url": "https://wiki.example.com/disk" });
    if let Some(agent_id) = agent_id {
        body["agent_id"] = json!(agent_id);
    }
    body
}

#[test]
fn given_the_admin_when_it_posts_a_runbook_with_a_javascript_url_then_it_is_rejected_with_400() {
    let fx = runbook_operator_fixture();

    // WHEN the admin posts a runbook with a javascript: URL
    let status = fx.post(
        "/api/runbooks",
        &json!({ "indicator": "cpu", "status": "red", "url": "javascript:alert(1)" }),
    );

    // THEN it is rejected with 400
    assert_eq!(status, 400);
}

#[test]
fn given_the_admin_when_it_posts_a_runbook_for_an_agent_that_does_not_exist_then_it_is_rejected_with_404() {
    let fx = runbook_operator_fixture();

    // WHEN the admin posts a runbook for an agent that does not exist
    let status = fx.post(
        "/api/runbooks",
        &json!({ "agent_id": "no-such-agent", "indicator": "cpu", "status": "red", "url": "https://wiki.example.com/x" }),
    );

    // THEN it is rejected with 404
    assert_eq!(status, 404);
}

#[test]
fn given_a_group_b_operator_when_it_adds_a_runbook_for_an_agent_in_its_group_then_it_is_created() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator");

    // WHEN they add a runbook for an agent in their group
    let (status, _) = fx.reply("/api/runbooks", &disk_runbook(Some("rbop-agent-b")));

    // THEN it is created
    assert_eq!(status, 201);
}

#[test]
fn given_a_runbook_an_operator_created_when_it_deletes_the_runbook_then_the_delete_succeeds() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator");
    let (status, body) = fx.reply("/api/runbooks", &disk_runbook(Some("rbop-agent-b")));
    assert_eq!(status, 201);
    let id = body["runbook_id"].as_i64().expect("a runbook id");

    // WHEN they delete it again
    let deleted =
        fx.0.client
            .delete(&format!("/api/runbooks/{id}"), &[])
            .expect("the API answers");

    // THEN the delete succeeds
    assert_eq!(deleted.status, 200);
}

#[test]
fn given_a_group_b_operator_when_it_adds_a_runbook_for_an_agent_outside_its_group_then_it_is_forbidden() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator");

    // WHEN they add a runbook for an agent outside their group
    let (status, _) = fx.reply("/api/runbooks", &disk_runbook(Some("rbop-agent-a")));

    // THEN it is forbidden
    assert_eq!(status, 403);
}

#[test]
fn given_a_group_b_operator_when_it_adds_a_global_runbook_then_it_is_forbidden() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator");

    // WHEN they add a global runbook
    let (status, _) = fx.reply("/api/runbooks", &disk_runbook(None));

    // THEN it is forbidden
    assert_eq!(status, 403);
}

#[test]
fn given_a_group_b_operator_when_it_saves_the_markdown_runbook_of_an_agent_in_its_group_then_it_is_saved() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator");

    // WHEN they save the markdown runbook of an agent in their group
    let status = fx.post("/api/agents/rbop-agent-b/runbook", &json!({ "markdown": "# Steps" }));

    // THEN it is saved
    assert_eq!(status, 200);
}

// ── Indicator kinds ──────────────────────────────────────────────────────────

#[test]
fn given_a_signed_in_server_when_the_indicators_are_requested_then_the_kinds_the_status_engine_raises_are_returned() {
    let fx = ScopeFixture::start();

    // WHEN GET /api/indicators is requested
    let reply = fx.0.client.get("/api/indicators", &[]).expect("the API answers");

    // THEN the kinds the status engine raises are returned
    assert_eq!(reply.status, 200);
    let kinds = reply.json();
    let names: Vec<&str> = kinds
        .as_array()
        .expect("an array")
        .iter()
        .map(|kind| kind["name"].as_str().expect("a name"))
        .collect();
    for wanted in ["cpu", "memory", "disk", "network", "process", "Heartbeat"] {
        assert!(names.contains(&wanted), "{wanted} is missing from {names:?}");
    }
}

#[test]
fn given_a_silence_for_the_old_lower_case_heartbeat_name_when_the_silences_are_listed_then_it_is_stored_under_the_canonical_name()
 {
    let fx = ScopeFixture::start();

    // WHEN a silence is created for the old lower-case 'heartbeat' name
    let status = fx.post(
        "/api/silences",
        &json!({ "agent_id": "*", "indicator": "heartbeat", "until_ms": now_ms() + 3_600_000 }),
    );
    assert_eq!(status, 200);

    // THEN it is stored under the canonical name the engine raises
    let list = fx.0.client.get("/api/silences", &[]).expect("the API answers");
    let rules = list.json();
    assert_eq!(rules.as_array().map(Vec::len), Some(1));
    assert_eq!(rules[0]["indicator"], "Heartbeat");
}
