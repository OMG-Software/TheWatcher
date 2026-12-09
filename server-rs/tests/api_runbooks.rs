//! `/api/runbooks` (port of the runbook scenarios of
//! `server_tests/api_validation_test.cpp` and the runbook rows of the access
//! rules).

mod support;

use std::path::PathBuf;

use serde_json::json;
use support::api::ApiFixture;
use support::api_config::{AccessWorld, approved_agent, send_raw};
use thewatcher_server::store::{RunbookRecord, make_store};

const URL: &str = "https://wiki.example.com/rb";

fn runbook(agent_id: &str) -> RunbookRecord {
    RunbookRecord {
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
fn given_runbooks_when_a_group_viewer_lists_them_then_generic_and_own_agent_runbooks_only() {
    // GIVEN a generic runbook, one for agent-a and one for agent-b
    let w = AccessWorld::new();
    w.store().create_runbook(&runbook("")).unwrap();
    w.store().create_runbook(&runbook("agent-a")).unwrap();
    w.store().create_runbook(&runbook("agent-b")).unwrap();

    // WHEN a group A viewer and a global viewer list runbooks
    let group = w.fx.request("GET", "/api/runbooks", "a_viewer", None);
    let global = w.fx.request("GET", "/api/runbooks", "global_viewer", None);

    // THEN the group viewer sees the generic and their agent's runbook, the global viewer all
    let agents: Vec<&str> = group
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["agent_id"].as_str().unwrap())
        .collect();
    assert_eq!(agents, vec!["", "agent-a"]);
    assert_eq!(global.body.as_array().unwrap().len(), 3);
}

#[test]
fn given_the_roles_when_a_global_runbook_is_created_then_only_a_global_admin_may() {
    // GIVEN the access world
    let w = AccessWorld::new();
    let body = json!({ "status": "red", "url": URL });

    // WHEN a global operator and a global admin create a runbook with no agent
    let operator = w.fx.request("POST", "/api/runbooks", "g_op", Some(&body));
    let admin = w.fx.request("POST", "/api/runbooks", "admin", Some(&body));

    // THEN the operator is refused and the admin gets the created runbook
    assert_eq!(operator.status, 403);
    assert_eq!(operator.body["error"], "permission denied");
    assert_eq!(admin.status, 201);
    assert_eq!(admin.body["indicator"], "*");
    assert_eq!(admin.body["created_by"], "admin");
    assert_eq!(admin.body["agent_id"], "");
    assert!(admin.body["runbook_id"].as_i64().unwrap() > 0);
}

#[test]
fn given_an_agent_runbook_when_a_group_operator_creates_for_own_and_foreign_agents_then_foreign_is_403() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN a group A operator creates a runbook for their agent and for agent-b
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

    // THEN their own is created and the other is refused
    assert_eq!(own.status, 201);
    assert_eq!(foreign.status, 403);
    assert_eq!(foreign.body["error"], "agent is outside the user's groups");
}

#[test]
fn given_runbooks_when_a_group_operator_deletes_a_foreign_or_global_one_then_it_is_403() {
    // GIVEN a global runbook, one for agent-a and one for agent-b
    let w = AccessWorld::new();
    let global = w.store().create_runbook(&runbook("")).unwrap();
    let own = w.store().create_runbook(&runbook("agent-a")).unwrap();
    let foreign = w.store().create_runbook(&runbook("agent-b")).unwrap();

    // WHEN a group A operator deletes each
    let global_res = w.fx.request("DELETE", &format!("/api/runbooks/{global}"), "a_op", None);
    let foreign_res =
        w.fx.request("DELETE", &format!("/api/runbooks/{foreign}"), "a_op", None);
    let own_res = w.fx.request("DELETE", &format!("/api/runbooks/{own}"), "a_op", None);

    // THEN only their own is deleted
    assert_eq!(global_res.status, 403);
    assert_eq!(foreign_res.status, 403);
    assert_eq!(own_res.status, 200);
    assert_eq!(own_res.body, json!({ "ok": true }));
    assert_eq!(w.store().list_runbooks().unwrap().len(), 2);
}

#[test]
fn given_a_global_runbook_when_a_global_operator_deletes_it_then_it_is_403_and_a_global_admin_may() {
    // GIVEN a global runbook
    let w = AccessWorld::new();
    let id = w.store().create_runbook(&runbook("")).unwrap();

    // WHEN a global operator and then a global admin delete it
    let operator = w.fx.request("DELETE", &format!("/api/runbooks/{id}"), "g_op", None);
    let admin = w.fx.request("DELETE", &format!("/api/runbooks/{id}"), "admin", None);

    // THEN the operator is refused and the admin deletes it
    assert_eq!(operator.status, 403);
    assert_eq!(admin.status, 200);
    assert!(w.store().list_runbooks().unwrap().is_empty());
}

// ── Validation ───────────────────────────────────────────────────────────────

fn admin_fixture() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", "global_admin", &[]);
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
    fx.add_user("admin", "global_admin", &[]);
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
    let stored = fx.store.list_runbooks().unwrap();
    assert!(stored.iter().any(|runbook| runbook.indicator == indicator));
}
