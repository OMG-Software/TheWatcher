//! Text with a NUL byte is refused with 400 before it reaches the store (PR
//! #203 review). SQLite would keep the NUL while PostgreSQL cannot bind it and
//! fails the request with a 500, so the two backends answered differently.

mod support;

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use support::api_config::approved_agent;

const HOUR_MS: i64 = 3_600_000;

fn admin_with_agent() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", "global_admin", &[]);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

#[test]
fn given_an_admin_when_a_group_name_contains_a_nul_byte_then_it_is_400_and_no_group_is_created() {
    // GIVEN an admin session
    let fx = admin_with_agent();

    // WHEN a group is created with a NUL byte in its name
    let reply = fx.request(
        "POST",
        "/api/groups",
        "admin",
        Some(&json!({ "name": "ops\u{0}shadow" })),
    );

    // THEN it is a 400 and nothing is stored
    assert_eq!(reply.status, 400);
    assert!(
        fx.store
            .list_groups()
            .unwrap()
            .iter()
            .all(|group| !group.name.starts_with("ops"))
    );
}

#[test]
fn given_an_admin_when_a_maintenance_reason_contains_a_nul_byte_then_it_is_400_and_no_window_is_created() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();
    let start = now_ms();

    // WHEN a maintenance window is created with a NUL byte in its reason
    let reply = fx.request(
        "POST",
        "/api/maintenance-windows",
        "admin",
        Some(&json!({
            "agent_id": "a1",
            "start_ms": start,
            "end_ms": start + HOUR_MS,
            "reason": "before\u{0}after",
        })),
    );

    // THEN it is a 400 naming the field, and nothing is stored
    assert_eq!(reply.status, 400);
    assert_eq!(reply.body["error"], "reason must not contain NUL characters");
    assert!(fx.store.list_maintenance_windows().unwrap().is_empty());
}

#[test]
fn given_an_admin_when_a_silence_reason_contains_a_nul_byte_then_it_is_400_and_no_silence_is_created() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN a silence is created with a NUL byte in its reason
    let reply = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "reason": "x\u{0}y", "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN it is a 400 and nothing is stored
    assert_eq!(reply.status, 400);
    assert!(fx.store.list_silences().unwrap().is_empty());
}

#[test]
fn given_an_admin_when_runbook_notes_contain_a_nul_byte_then_it_is_400_and_no_runbook_is_created() {
    // GIVEN an admin session
    let fx = admin_with_agent();

    // WHEN a runbook is created with a NUL byte in its notes
    let reply = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "status": "red", "url": "https://wiki.example.com/rb", "notes": "a\u{0}b" })),
    );

    // THEN it is a 400 and nothing is stored
    assert_eq!(reply.status, 400);
    assert!(fx.store.list_runbooks().unwrap().is_empty());
}
