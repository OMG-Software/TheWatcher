//! Cross-tenant access-scope tests (SEC-11, ADR-0018). Port of
//! `integration_tests/server_access_scope_test.cpp`.
//!
//! Per-agent endpoints, runbooks, views, silences and the agent list must all
//! respect the tenant of the session; previously GET /api/agents/:id/history
//! skipped the agent-access check, GET /api/runbooks returned every runbook to
//! every viewer, and view agent_ids were never validated.
//!
//! The tenants are made through a second connection to the running server's
//! database file, the way an operator tool would: the API has no route to
//! create one in phase 1. The server reads the shared file on every request.

mod support;

use std::sync::Arc;

use serde_json::{Value, json};
use support::api::{Level, now_ms};
use support::server_fixture::ServerFixture;
use thewatcher_server::sodium;
use thewatcher_server::store::{AgentRecord, Store, make_store};

const PASSWORD: &str = "sc0pe-password-1!";

struct ScopeFixture {
    fx: ServerFixture,
    /// A second connection to the server's database.
    store: Arc<dyn Store>,
    password_hash: String,
}

impl ScopeFixture {
    /// The server started with the built-in admin signed in.
    fn start() -> Self {
        let mut fx = ServerFixture::default();
        fx.start_and_login();
        let store = make_store(
            "sqlite",
            &fx.runner.config.db_path,
            &crate::support::initial_admin_password,
        )
        .expect("open the server's database");
        Self {
            fx,
            store,
            password_hash: sodium::hash_password(PASSWORD).expect("hash the test password"),
        }
    }

    fn post(&self, path: &str, body: &Value) -> u16 {
        self.reply(path, body).0
    }

    fn reply(&self, path: &str, body: &Value) -> (u16, Value) {
        let reply = self
            .fx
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

    /// Creates a tenant with its three groups and returns its id.
    fn create_tenant(&self, name: &str) -> i64 {
        self.store
            .create_tenant(name, now_ms())
            .expect("create the tenant")
            .expect("a tenant name not yet taken")
    }

    /// Creates a user of `tenant_id` who signs in with [`PASSWORD`].
    fn create_user(&self, tenant_id: i64, login: &str, level: Level) {
        self.store
            .create_user(tenant_id, login, &self.password_hash, level)
            .expect("create the user")
            .unwrap_or_else(|| panic!("login {login} is free"));
    }

    /// Stores an approved agent of `tenant_id`.
    fn create_agent(&self, tenant_id: i64, agent_id: &str) {
        self.store
            .upsert_agent(&AgentRecord {
                agent_id: agent_id.to_string(),
                tenant_id,
                hostname: "scope-test-host".to_string(),
                platform: "linux".to_string(),
                approved: true,
                ..AgentRecord::default()
            })
            .expect("store the agent");
    }

    /// Creates tenants "<prefix>-a" and "<prefix>-b", an admin and a user of
    /// `level` in tenant B ("<prefix>-b-admin@x.test" and `login`), an admin in
    /// tenant A ("<prefix>-a-admin@x.test"), and one approved agent in each:
    /// "<prefix>-agent-a" and "<prefix>-agent-b". Returns tenant B's id.
    fn seed_two_tenants(&self, prefix: &str, login: &str, level: Level) -> i64 {
        let tenant_a = self.create_tenant(&format!("{prefix}-a"));
        let tenant_b = self.create_tenant(&format!("{prefix}-b"));
        self.create_user(tenant_a, &format!("{prefix}-a-admin@x.test"), Level::Admin);
        self.create_user(tenant_b, &format!("{prefix}-b-admin@x.test"), Level::Admin);
        self.create_user(tenant_b, login, level);
        self.create_agent(tenant_a, &format!("{prefix}-agent-a"));
        self.create_agent(tenant_b, &format!("{prefix}-agent-b"));
        tenant_b
    }

    fn sign_in(&mut self, login: &str) {
        assert!(self.fx.login_as(login, PASSWORD), "{login} could not sign in");
    }

    fn status_of_get(&self, path: &str) -> u16 {
        self.fx.client.get(path, &[]).expect("the API answers").status
    }

    fn get_array(&self, path: &str) -> Vec<Value> {
        let reply = self.fx.client.get(path, &[]).expect("the API answers");
        assert_eq!(reply.status, 200, "GET {path}");
        reply.json().as_array().expect("an array").clone()
    }
}

// ── Per-agent history and the agent list ─────────────────────────────────────

fn history_fixture() -> ScopeFixture {
    // GIVEN a server with tenants A and B, an agent in each, an agent of the
    // global tenant enrolled through the real enrollment path, and a viewer in tenant B
    let mut fx = ScopeFixture::start();
    fx.seed_two_tenants("scope", "scope_viewer@x.test", Level::Viewer);
    assert!(fx.fx.enroll_and_approve("scope-agent-global", "scope-test-host"));
    fx.sign_in("scope_viewer@x.test");
    fx
}

#[test]
fn given_a_viewer_in_tenant_b_when_it_requests_the_history_of_another_tenants_agent_then_the_request_is_denied() {
    let fx = history_fixture();

    // WHEN the viewer requests the history of tenant A's agent and of the global tenant's agent
    // THEN both requests are denied
    assert_eq!(fx.status_of_get("/api/agents/scope-agent-a/history"), 403);
    assert_eq!(fx.status_of_get("/api/agents/scope-agent-global/history"), 403);
}

#[test]
fn given_a_viewer_in_tenant_b_when_it_requests_the_history_of_its_own_tenants_agent_then_the_request_is_allowed() {
    let fx = history_fixture();

    // WHEN the viewer requests the history of tenant B's agent
    let status = fx.status_of_get("/api/agents/scope-agent-b/history");

    // THEN the request is allowed
    assert_eq!(status, 200);
}

#[test]
fn given_a_viewer_in_tenant_b_when_it_requests_the_history_of_an_unknown_agent_then_it_is_a_404() {
    let fx = history_fixture();

    // WHEN the viewer requests the history of an agent that does not exist
    // THEN the answer is 404, not 403: existence is checked first
    assert_eq!(fx.status_of_get("/api/agents/scope-no-such-agent/history"), 404);
}

#[test]
fn given_a_viewer_in_tenant_b_when_it_lists_agents_then_only_its_own_tenants_agent_is_listed() {
    let fx = history_fixture();

    // WHEN the viewer lists the agents
    let agents = fx.get_array("/api/agents");

    // THEN only tenant B's agent is listed
    let ids: Vec<&str> = agents.iter().map(|agent| agent["agent_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["scope-agent-b"]);
    assert!(agents[0].get("group_ids").is_none());
}

#[test]
fn given_the_global_admin_when_it_lists_agents_then_only_the_global_tenants_agents_are_listed() {
    let fx = history_fixture();
    // The history fixture ends signed in as the tenant B viewer: the admin signs in again.
    let mut fx = fx;
    assert!(fx.fx.login());

    // WHEN the global admin lists the agents
    let agents = fx.get_array("/api/agents");

    // THEN only the agent enrolled into the global tenant is listed
    let ids: Vec<&str> = agents.iter().map(|agent| agent["agent_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["scope-agent-global"]);
}

#[test]
fn given_a_user_in_tenant_b_when_it_acts_on_another_tenants_agent_then_each_write_is_denied_and_the_agent_is_unchanged()
{
    // GIVEN an operator in tenant B and an agent in tenant A
    let mut fx = ScopeFixture::start();
    fx.seed_two_tenants("write", "write_operator@x.test", Level::Operator);
    fx.sign_in("write_operator@x.test");

    // WHEN the operator posts a description, a silence and a maintenance window for tenant A's agent
    let description = fx.post(
        "/api/agents/write-agent-a/description",
        &json!({ "description": "mine now" }),
    );
    let silence = fx.post(
        "/api/silences",
        &json!({ "agent_id": "write-agent-a", "indicator": "cpu", "until_ms": now_ms() + 3_600_000 }),
    );
    let window = fx.post(
        "/api/maintenance-windows",
        &json!({ "agent_id": "write-agent-a", "start_ms": now_ms(), "end_ms": now_ms() + 3_600_000, "reason": "x" }),
    );

    // THEN each is denied and the agent is unchanged
    assert_eq!((description, silence, window), (403, 403, 403));
    let stored = fx.store.get_agent("write-agent-a").unwrap().unwrap();
    assert_ne!(stored.description, "mine now");
    // AND the same writes for an unknown agent are 404
    let unknown = fx.post("/api/agents/write-no-such/description", &json!({ "description": "x" }));
    assert_eq!(unknown, 404);
}

// ── Runbook scoping ──────────────────────────────────────────────────────────

const GENERIC_URL: &str = "https://wiki.example.com/generic";
const SECRET_URL: &str = "https://wiki.example.com/secret";
const OWN_URL: &str = "https://wiki.example.com/own";

/// Two tenants with an agent each and an admin each, a viewer in tenant B, a
/// generic and an agent-scoped runbook in tenant A, and a generic runbook in
/// tenant B. Signed in as the built-in admin.
fn runbook_fixture() -> ScopeFixture {
    let mut fx = ScopeFixture::start();
    fx.seed_two_tenants("rb", "rb_viewer@x.test", Level::Viewer);
    fx.sign_in("rb-a-admin@x.test");
    let generic = json!({ "indicator": "cpu", "status": "red", "url": GENERIC_URL });
    assert_eq!(fx.post("/api/runbooks", &generic), 201);
    let scoped = json!({ "agent_id": "rb-agent-a", "indicator": "cpu", "status": "red", "url": SECRET_URL });
    assert_eq!(fx.post("/api/runbooks", &scoped), 201);
    fx.sign_in("rb-b-admin@x.test");
    let own = json!({ "indicator": "cpu", "status": "red", "url": OWN_URL });
    assert_eq!(fx.post("/api/runbooks", &own), 201);
    fx
}

fn runbook_urls(fx: &ScopeFixture) -> Vec<String> {
    fx.get_array("/api/runbooks")
        .iter()
        .map(|runbook| runbook["url"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn given_runbooks_in_two_tenants_when_the_tenant_b_viewer_lists_runbooks_then_only_tenant_bs_are_visible() {
    let mut fx = runbook_fixture();

    // WHEN the tenant B viewer lists runbooks
    fx.sign_in("rb_viewer@x.test");
    let urls = runbook_urls(&fx);

    // THEN tenant B's generic runbook is visible, and neither of tenant A's is
    assert_eq!(urls, vec![OWN_URL.to_string()]);
}

#[test]
fn given_runbooks_in_two_tenants_when_the_tenant_a_admin_lists_runbooks_then_both_of_tenant_as_are_visible_and_tenant_bs_is_not()
 {
    let mut fx = runbook_fixture();

    // WHEN the tenant A admin lists runbooks
    fx.sign_in("rb-a-admin@x.test");
    let urls = runbook_urls(&fx);

    // THEN both of tenant A's runbooks are visible, and tenant B's is not
    assert_eq!(urls.len(), 2);
    assert!(urls.iter().any(|url| url == GENERIC_URL) && urls.iter().any(|url| url == SECRET_URL));
}

#[test]
fn given_runbooks_in_two_tenants_when_the_global_admin_lists_runbooks_then_none_are_visible() {
    let mut fx = runbook_fixture();

    // WHEN the global admin lists runbooks
    assert!(fx.fx.login());
    let urls = runbook_urls(&fx);

    // THEN none are: the global tenant has none of its own
    assert!(urls.is_empty());
}

#[test]
fn given_another_tenants_runbook_when_the_tenant_b_admin_deletes_it_then_it_is_a_403_and_the_runbook_stays() {
    let mut fx = runbook_fixture();
    fx.sign_in("rb-a-admin@x.test");
    let runbooks = fx.get_array("/api/runbooks");
    let a_runbook = runbooks[0]["runbook_id"].as_i64().expect("a runbook id");

    // WHEN the tenant B admin deletes tenant A's runbook
    fx.sign_in("rb-b-admin@x.test");
    let reply = fx
        .fx
        .client
        .delete(&format!("/api/runbooks/{a_runbook}"), &[])
        .expect("the API answers");

    // THEN it is a 403 and tenant A still has both runbooks
    assert_eq!(reply.status, 403);
    fx.sign_in("rb-a-admin@x.test");
    assert_eq!(runbook_urls(&fx).len(), 2);
}

// ── Views ────────────────────────────────────────────────────────────────────

fn view_body(name: &str, agent_id: &str) -> Value {
    json!({ "name": name, "is_public": true, "agent_ids": [agent_id] })
}

fn view_fixture() -> ScopeFixture {
    // GIVEN a server with tenants A and B, an agent in each, and an operator in tenant B
    let mut fx = ScopeFixture::start();
    fx.seed_two_tenants("view", "view_operator@x.test", Level::Operator);
    fx.sign_in("view_operator@x.test");
    fx
}

#[test]
fn given_an_operator_in_tenant_b_when_it_creates_a_view_referencing_another_tenants_agent_then_the_request_is_rejected_with_400()
 {
    let fx = view_fixture();

    // WHEN the operator creates a view referencing tenant A's agent
    let status = fx.post("/api/views", &view_body("Cross-tenant leak", "view-agent-a"));

    // THEN the request is rejected with 400
    assert_eq!(status, 400);
}

#[test]
fn given_an_operator_in_tenant_b_when_it_creates_a_view_referencing_an_unknown_agent_then_the_request_is_rejected_with_404()
 {
    let fx = view_fixture();

    // WHEN the operator creates a view referencing an agent that does not exist
    let status = fx.post("/api/views", &view_body("Ghost", "view-no-such-agent"));

    // THEN the request is rejected with 404
    assert_eq!(status, 404);
}

#[test]
fn given_an_operator_in_tenant_b_when_it_creates_a_view_referencing_only_its_tenants_agent_then_the_request_is_accepted()
 {
    let fx = view_fixture();

    // WHEN the operator creates a view referencing only tenant B's agent
    let status = fx.post("/api/views", &view_body("Own-tenant view", "view-agent-b"));

    // THEN the request is accepted
    assert_eq!(status, 201);
}

#[test]
fn given_a_public_view_of_tenant_b_when_tenant_as_admin_and_the_global_admin_list_views_then_neither_sees_it() {
    let mut fx = view_fixture();
    assert_eq!(
        fx.post("/api/views", &view_body("Own-tenant view", "view-agent-b")),
        201
    );

    // WHEN tenant A's admin and the global admin list views
    // THEN neither sees tenant B's public view
    fx.sign_in("view-a-admin@x.test");
    assert!(fx.get_array("/api/views").is_empty());
    assert!(fx.fx.login());
    assert!(fx.get_array("/api/views").is_empty());
}

// ── Runbook URLs and operators ───────────────────────────────────────────────

fn runbook_operator_fixture() -> ScopeFixture {
    // GIVEN a server with tenants A and B, an agent in each, and an operator in tenant B
    let fx = ScopeFixture::start();
    fx.seed_two_tenants("rbop", "rbop_operator@x.test", Level::Operator);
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
fn given_a_tenant_b_operator_when_it_adds_a_runbook_for_an_agent_of_its_tenant_then_it_is_created() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator@x.test");

    // WHEN they add a runbook for an agent of their tenant
    let (status, _) = fx.reply("/api/runbooks", &disk_runbook(Some("rbop-agent-b")));

    // THEN it is created
    assert_eq!(status, 201);
}

#[test]
fn given_a_runbook_an_operator_created_when_it_deletes_the_runbook_then_the_delete_succeeds() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator@x.test");
    let (status, body) = fx.reply("/api/runbooks", &disk_runbook(Some("rbop-agent-b")));
    assert_eq!(status, 201);
    let id = body["runbook_id"].as_i64().expect("a runbook id");

    // WHEN they delete it again
    let deleted = fx
        .fx
        .client
        .delete(&format!("/api/runbooks/{id}"), &[])
        .expect("the API answers");

    // THEN the delete succeeds
    assert_eq!(deleted.status, 200);
}

#[test]
fn given_a_tenant_b_operator_when_it_adds_a_runbook_for_an_agent_of_another_tenant_then_it_is_forbidden() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator@x.test");

    // WHEN they add a runbook for an agent of another tenant
    let (status, _) = fx.reply("/api/runbooks", &disk_runbook(Some("rbop-agent-a")));

    // THEN it is forbidden
    assert_eq!(status, 403);
}

#[test]
fn given_a_tenant_b_operator_when_it_adds_a_generic_runbook_then_it_is_forbidden() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator@x.test");

    // WHEN they add a generic runbook
    let (status, _) = fx.reply("/api/runbooks", &disk_runbook(None));

    // THEN it is forbidden
    assert_eq!(status, 403);
}

#[test]
fn given_a_tenant_b_operator_when_it_saves_the_markdown_runbook_of_an_agent_of_its_tenant_then_it_is_saved() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator@x.test");

    // WHEN they save the markdown runbook of an agent of their tenant
    let status = fx.post("/api/agents/rbop-agent-b/runbook", &json!({ "markdown": "# Steps" }));

    // THEN it is saved
    assert_eq!(status, 200);
}

#[test]
fn given_a_tenant_b_operator_when_it_saves_the_markdown_runbook_of_another_tenants_agent_then_it_is_forbidden() {
    let mut fx = runbook_operator_fixture();
    fx.sign_in("rbop_operator@x.test");

    // WHEN they save the markdown runbook of an agent of another tenant
    let status = fx.post("/api/agents/rbop-agent-a/runbook", &json!({ "markdown": "# Steps" }));

    // THEN it is forbidden
    assert_eq!(status, 403);
}

// ── Indicator kinds ──────────────────────────────────────────────────────────

#[test]
fn given_a_signed_in_server_when_the_indicators_are_requested_then_the_kinds_the_status_engine_raises_are_returned() {
    let fx = ScopeFixture::start();

    // WHEN GET /api/indicators is requested
    let reply = fx.fx.client.get("/api/indicators", &[]).expect("the API answers");

    // THEN the kinds the status engine raises are returned
    assert_eq!(reply.status, 200);
    let kinds = reply.json();
    let names: Vec<&str> = kinds
        .as_array()
        .expect("an array")
        .iter()
        .map(|kind| kind["name"].as_str().expect("a name"))
        .collect();
    for wanted in ["cpu", "memory", "disk", "network", "process", "logins", "Heartbeat"] {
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
    let list = fx.fx.client.get("/api/silences", &[]).expect("the API answers");
    let rules = list.json();
    assert_eq!(rules.as_array().map(Vec::len), Some(1));
    assert_eq!(rules[0]["indicator"], "Heartbeat");
}
