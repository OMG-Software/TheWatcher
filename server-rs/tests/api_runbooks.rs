//! `/api/runbooks` (port of the runbook scenarios of
//! `server_tests/api_validation_test.cpp` and the runbook rows of the access
//! rules).

mod support;

use std::path::PathBuf;

use serde_json::json;
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level};
use support::api_config::{AccessWorld, approved_agent, send_raw};
use thewatcher_server::store::{RunbookRecord, make_store};

const URL: &str = "https://wiki.example.com/rb";

fn runbook(tenant_id: i64, agent_id: &str) -> RunbookRecord {
    RunbookRecord {
        tenant_id,
        agent_id: agent_id.to_string(),
        indicator: "cpu".to_string(),
        status: "red".to_string(),
        url: URL.to_string(),
        created_by: "admin".to_string(),
        created_at: 1,
        ..RunbookRecord::default()
    }
}

// ── Permissions ──────────────────────────────────────────────────────────────

#[test]
fn given_runbooks_in_two_tenants_when_viewers_list_them_then_each_sees_only_their_tenants_runbooks() {
    // GIVEN a generic runbook and one for agent-a in tenant A, and the same for tenant B
    let w = AccessWorld::new();
    w.store().create_runbook(&runbook(w.tenant_a, "")).unwrap();
    w.store().create_runbook(&runbook(w.tenant_a, "agent-a")).unwrap();
    w.store().create_runbook(&runbook(w.tenant_b, "")).unwrap();
    w.store().create_runbook(&runbook(w.tenant_b, "agent-b")).unwrap();

    // WHEN a tenant A viewer and a global viewer list runbooks
    let tenant = w.fx.request("GET", "/api/runbooks", "a_viewer", None);
    let global = w.fx.request("GET", "/api/runbooks", "global_viewer", None);

    // THEN the tenant A viewer sees the generic and agent-a's runbook, the global viewer none
    let agents: Vec<&str> = tenant
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["agent_id"].as_str().unwrap())
        .collect();
    assert_eq!(agents, vec!["", "agent-a"]);
    assert!(global.body.as_array().unwrap().is_empty());
}

#[test]
fn given_the_levels_when_a_generic_runbook_is_created_then_only_an_admin_may() {
    // GIVEN the access world
    let w = AccessWorld::new();
    let body = json!({ "status": "red", "url": URL });

    // WHEN an operator and an admin of tenant A create a runbook with no agent
    let operator = w.fx.request("POST", "/api/runbooks", "a_op", Some(&body));
    let admin = w.fx.request("POST", "/api/runbooks", "a_admin", Some(&body));

    // THEN the operator is refused and the admin gets the created runbook
    assert_eq!(operator.status, 403);
    assert_eq!(operator.body["error"], "permission denied");
    assert_eq!(admin.status, 201);
    assert_eq!(admin.body["indicator"], "*");
    assert_eq!(admin.body["created_by"], "a_admin");
    assert_eq!(admin.body["agent_id"], "");
    assert!(admin.body["runbook_id"].as_i64().unwrap() > 0);
    let stored = w
        .store()
        .get_runbook_by_id(admin.body["runbook_id"].as_i64().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(stored.tenant_id, w.tenant_a);
}

#[test]
fn given_an_agent_runbook_when_a_tenant_operator_creates_for_own_other_and_unknown_agents_then_403_and_404() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN a tenant A operator creates a runbook for their agent, for agent-b and for an unknown agent
    let own = w.fx.request(
        "POST",
        "/api/runbooks",
        "a_op",
        Some(&json!({ "agent_id": "agent-a", "status": "amber", "url": URL })),
    );
    let foreign = w.fx.request(
        "POST",
        "/api/runbooks",
        "a_op",
        Some(&json!({ "agent_id": "agent-b", "status": "amber", "url": URL })),
    );
    let unknown = w.fx.request(
        "POST",
        "/api/runbooks",
        "a_op",
        Some(&json!({ "agent_id": "ghost", "status": "amber", "url": URL })),
    );

    // THEN their own is created, the other tenant's is refused and the unknown one is not found
    assert_eq!(own.status, 201);
    assert_eq!(foreign.status, 403);
    assert_eq!(foreign.body["error"], "agent is outside your tenant");
    assert_eq!(unknown.status, 404);
    assert_eq!(w.store().list_runbooks(w.tenant_b).unwrap().len(), 0);
}

#[test]
fn given_runbooks_when_a_tenant_operator_deletes_another_tenants_or_a_generic_one_then_it_is_403() {
    // GIVEN a generic runbook and one for agent-a in tenant A, and one for agent-b in tenant B
    let w = AccessWorld::new();
    let generic = w.store().create_runbook(&runbook(w.tenant_a, "")).unwrap();
    let own = w.store().create_runbook(&runbook(w.tenant_a, "agent-a")).unwrap();
    let foreign = w.store().create_runbook(&runbook(w.tenant_b, "agent-b")).unwrap();

    // WHEN a tenant A operator deletes each
    let generic_res =
        w.fx.request("DELETE", &format!("/api/runbooks/{generic}"), "a_op", None);
    let foreign_res =
        w.fx.request("DELETE", &format!("/api/runbooks/{foreign}"), "a_op", None);
    let own_res = w.fx.request("DELETE", &format!("/api/runbooks/{own}"), "a_op", None);

    // THEN only their own agent's is deleted
    assert_eq!(generic_res.status, 403);
    assert_eq!(foreign_res.status, 403);
    assert_eq!(own_res.status, 200);
    assert_eq!(own_res.body, json!({ "ok": true }));
    assert_eq!(w.store().list_runbooks(w.tenant_a).unwrap().len(), 1);
    assert_eq!(w.store().list_runbooks(w.tenant_b).unwrap().len(), 1);
}

#[test]
fn given_a_generic_runbook_when_an_operator_deletes_it_then_it_is_403_and_an_admin_of_the_tenant_may() {
    // GIVEN a generic runbook of tenant A
    let w = AccessWorld::new();
    let id = w.store().create_runbook(&runbook(w.tenant_a, "")).unwrap();

    // WHEN an operator, the global admin and then the tenant admin delete it
    let operator = w.fx.request("DELETE", &format!("/api/runbooks/{id}"), "a_op", None);
    let global = w.fx.request("DELETE", &format!("/api/runbooks/{id}"), "admin", None);
    let admin = w.fx.request("DELETE", &format!("/api/runbooks/{id}"), "a_admin", None);

    // THEN the operator and the global admin are refused and the tenant admin deletes it
    assert_eq!(operator.status, 403);
    assert_eq!(global.status, 403);
    assert_eq!(admin.status, 200);
    assert!(w.store().list_runbooks(w.tenant_a).unwrap().is_empty());
}

#[test]
fn given_no_such_runbook_when_it_is_deleted_then_it_is_a_404() {
    // GIVEN no runbook with id 99999
    let w = AccessWorld::new();

    // WHEN an operator deletes it
    let res = w.fx.request("DELETE", "/api/runbooks/99999", "a_op", None);

    // THEN it is a 404
    assert_eq!(res.status, 404);
}

// ── Validation ───────────────────────────────────────────────────────────────

fn admin_fixture() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

#[test]
fn given_an_admin_when_a_runbook_url_or_notes_are_too_long_then_both_are_400() {
    // GIVEN an admin session and an agent
    let fx = admin_fixture();

    // WHEN a runbook has a 2058-byte URL, or 4097 bytes of notes
    let url = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": format!("https://x/{}", "u".repeat(2048)) })),
    );
    let notes = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": URL, "notes": "n".repeat(4097) })),
    );

    // THEN runbooks bound their url and notes
    assert_eq!(url.status, 400);
    assert_eq!(notes.status, 400);
}

#[test]
fn given_an_admin_when_a_runbook_has_a_bad_url_status_or_indicator_then_it_is_400_with_its_message() {
    // GIVEN an admin session
    let fx = admin_fixture();

    // WHEN a runbook has a non-http URL, a bad status or an over-long indicator
    let url = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": "ftp://x/y" })),
    );
    let status = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "purple", "url": URL })),
    );
    let indicator = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": URL, "indicator": "i".repeat(257) })),
    );
    let missing = fx.request("POST", "/api/runbooks", "admin", Some(&json!({ "url": URL })));

    // THEN each is a 400 with the C++ message
    assert_eq!(
        url.body["error"],
        "url must be an http:// or https:// URL without spaces, at most 2048 bytes"
    );
    assert_eq!(status.body["error"], "status must be yellow, amber, or red");
    assert_eq!(indicator.status, 400);
    assert_eq!(missing.status, 400);
}

#[test]
fn given_an_admin_when_a_runbook_is_posted_as_text_plain_then_it_is_415() {
    // GIVEN an admin session
    let fx = admin_fixture();

    // WHEN a runbook is posted as text/plain
    let status = send_raw(&fx, "POST", "/api/runbooks", "admin", "text/plain", "{}");

    // THEN it is 415
    assert_eq!(status, 415);
}

#[test]
fn given_an_admin_when_a_runbook_indicator_is_spelled_in_another_case_then_it_is_stored_canonically() {
    // GIVEN an admin session and an agent
    let fx = admin_fixture();

    // WHEN a runbook is created for "CPU"
    let res = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "agent_id": "a1", "indicator": "CPU", "status": "red", "url": URL, "notes": "n" })),
    );

    // THEN it is stored as "cpu"
    assert_eq!(res.status, 201);
    assert_eq!(res.body["indicator"], "cpu");
    assert_eq!(res.body["notes"], "n");
}

// ── A storage fault is a generic 500 ─────────────────────────────────────────

fn fixture_with_dropped_runbooks_table() -> (ApiFixture, tempfile::TempDir) {
    // GIVEN an API on a file database whose runbooks table is dropped behind its back
    let dir = tempfile::tempdir().unwrap();
    let db_path: PathBuf = dir.path().join("fault.db");
    let db_text = db_path.to_string_lossy().into_owned();
    let store = make_store("sqlite", &db_text, &crate::support::initial_admin_password).unwrap();
    let fx = ApiFixture::with_store(store, |_| {});
    fx.add_user("admin", Level::Admin);
    let raw = rusqlite::Connection::open(&db_path).unwrap();
    raw.execute_batch("DROP TABLE runbooks;").unwrap();
    (fx, dir)
}

#[test]
fn given_a_dropped_runbooks_table_when_a_valid_runbook_is_created_then_it_is_a_generic_500_without_sql_text() {
    let (fx, _dir) = fixture_with_dropped_runbooks_table();

    // WHEN a valid runbook is created
    let res = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": URL })),
    );

    // THEN the answer is 500 with the generic message and no SQL text
    assert_eq!(res.status, 500);
    assert_eq!(res.body, json!({ "error": "internal error" }));
}

#[test]
fn given_a_dropped_runbooks_table_when_an_invalid_runbook_is_created_then_it_is_still_a_400() {
    let (fx, _dir) = fixture_with_dropped_runbooks_table();

    // WHEN an invalid runbook is created
    let res = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "purple", "url": URL })),
    );

    // THEN it is still a 400 validation error
    assert_eq!(res.status, 400);
}

#[test]
fn given_an_admin_when_a_runbook_names_a_100_byte_indicator_then_it_is_stored() {
    // GIVEN an admin session
    let fx = admin_fixture();
    let indicator = format!("disk:/{}", "m".repeat(94));

    // WHEN a runbook is created for a 100-byte per-mount indicator
    let reply = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": URL, "indicator": indicator })),
    );

    // THEN it is created, as a silence for the same indicator is
    assert_eq!(reply.status, 201);
    let stored = fx.store.list_runbooks(GLOBAL_TENANT_ID).unwrap();
    assert!(stored.iter().any(|runbook| runbook.indicator == indicator));
}
