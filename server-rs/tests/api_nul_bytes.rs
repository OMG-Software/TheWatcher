//! Text with a NUL byte is refused with 400 before it reaches the store (PR
//! #203 review). SQLite would keep the NUL while PostgreSQL cannot bind it and
//! fails the request with a 500, so the two backends answered differently.

mod support;

use serde_json::json;
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level, now_ms};
use support::api_config::approved_agent;

const HOUR_MS: i64 = 3_600_000;

fn admin_with_agent() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

#[test]
fn given_an_admin_when_a_new_users_login_contains_a_nul_byte_then_it_is_400_and_no_user_is_created() {
    // GIVEN an admin session
    let fx = admin_with_agent();
    let users_before = fx.store.list_users(GLOBAL_TENANT_ID).unwrap().len();

    // WHEN a user is created with a NUL byte in its login
    let reply = fx.request(
        "POST",
        "/api/users",
        "admin",
        Some(&json!({ "login": "ops\u{0}shadow@example.com", "password": "a-long-password" })),
    );

    // THEN it is a 400 and nothing is stored
    assert_eq!(reply.status, 400);
    assert_eq!(fx.store.list_users(GLOBAL_TENANT_ID).unwrap().len(), users_before);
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
    assert!(fx.store.list_maintenance_windows(GLOBAL_TENANT_ID).unwrap().is_empty());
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
    assert!(fx.store.list_silences(GLOBAL_TENANT_ID).unwrap().is_empty());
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
    assert!(fx.store.list_runbooks(GLOBAL_TENANT_ID).unwrap().is_empty());
}

/// A collector config whose `field` holds a NUL byte, every other text valid.
#[test]
fn given_an_admin_when_a_runbook_agent_id_contains_a_nul_byte_then_it_is_400_before_any_lookup() {
    // GIVEN an admin session and an agent "a1"
    let fx = admin_with_agent();

    // WHEN a runbook is created for "a1" followed by a NUL byte
    let reply = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "agent_id": "a1\u{0}x", "status": "red", "url": "https://wiki.example.com/cpu" })),
    );

    // THEN it is a 400 naming the field, as for every other agent id in a
    // body, on both backends (PostgreSQL could not even look it up), and
    // nothing is stored
    assert_eq!(reply.status, 400);
    assert_eq!(reply.body["error"], "agent_id must not contain NUL characters");
    assert!(fx.store.list_runbooks(GLOBAL_TENANT_ID).unwrap().is_empty());
}

#[test]
fn given_an_admin_when_an_agent_path_holds_an_encoded_nul_byte_then_it_is_404_from_the_router() {
    // GIVEN an admin session and an agent "a1"
    let fx = admin_with_agent();

    // WHEN the agent's history is asked for with %00 in its id
    let reply = fx.request("GET", "/api/agents/a1%00x/history", "admin", None);

    // THEN no route matches it: the router's 404, without a body, on both
    // backends (the handler would have asked the store for that id)
    assert_eq!(reply.status, 404);
    assert_eq!(reply.body, serde_json::Value::Null);
}

fn collector_config_with_nul_in(field: &str) -> thewatcher::collector_config::CollectorConfig {
    use thewatcher::collector_config::{
        CollectorConfig, DiskMonitorConfig, LogMonitorConfig, NetworkInterfaceConfig, ProcessWatchConfig,
    };
    let text = |name: &str, valid: &str| {
        if name == field {
            format!("{valid}\u{0}shadow")
        } else {
            valid.to_string()
        }
    };
    let mut config = CollectorConfig::default();
    config.disks.push(DiskMonitorConfig {
        mount_point: text("mount_point", "/data"),
        device: text("device", "sdb1"),
        ..DiskMonitorConfig::default()
    });
    config.networks.push(NetworkInterfaceConfig {
        interface_name: text("interface_name", "eth1"),
        ..NetworkInterfaceConfig::default()
    });
    config.processes.push(ProcessWatchConfig {
        name: text("process name", "nginx"),
        ..ProcessWatchConfig::default()
    });
    config.logs.push(LogMonitorConfig {
        path: text("log path", "/var/log/app.log"),
        pattern: text("log pattern", "error"),
        indicator_name: text("log indicator_name", "app"),
        severity: "red".to_string(),
        ..LogMonitorConfig::default()
    });
    config
}

#[test]
fn given_an_admin_when_any_collector_config_text_contains_a_nul_byte_then_it_is_400_and_the_config_is_unchanged() {
    // GIVEN an admin session and an agent with the default collector config
    let fx = admin_with_agent();
    let before = fx.store.get_agent("a1").unwrap().unwrap().collector_config;

    for field in [
        "mount_point",
        "device",
        "interface_name",
        "process name",
        "log path",
        "log pattern",
        "log indicator_name",
    ] {
        // WHEN a Configure save carries a NUL byte in that field
        let body = json!({
            "collection_interval": 30,
            "process_limit": 10,
            "collector_config": thewatcher_server::json::ToJson::to_json(&collector_config_with_nul_in(field)),
        });
        let reply = fx.request("POST", "/api/agents/a1/collector_config", "admin", Some(&body));

        // THEN it is a 400 naming the field, and nothing is stored
        assert_eq!(reply.status, 400, "{field}: {}", reply.body);
        assert_eq!(
            reply.body["error"],
            format!("{field} must not contain NUL characters"),
            "{field}"
        );
        assert_eq!(
            fx.store.get_agent("a1").unwrap().unwrap().collector_config,
            before,
            "{field}"
        );
    }
}

#[test]
fn given_an_admin_when_a_collector_config_without_nul_bytes_is_saved_then_it_is_stored() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN the same config is saved with no NUL byte in it
    let body = json!({
        "collection_interval": 30,
        "process_limit": 10,
        "collector_config": thewatcher_server::json::ToJson::to_json(&collector_config_with_nul_in("none")),
    });
    let reply = fx.request("POST", "/api/agents/a1/collector_config", "admin", Some(&body));

    // THEN it is stored, so the refusals above come from the NUL bytes alone
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        fx.store.get_agent("a1").unwrap().unwrap().collector_config.logs.len(),
        1
    );
}

#[test]
fn given_an_open_alert_when_it_is_acknowledged_with_a_nul_byte_in_the_note_then_it_is_400_and_unacknowledged() {
    // GIVEN an admin and an open alert
    let fx = admin_with_agent();
    let alert = support::api_config::add_alert(fx.store.as_ref(), "a1", 1);

    // WHEN it is acknowledged, alone and in bulk, with a NUL byte in the note
    let single = fx.request(
        "POST",
        &format!("/api/alerts/{alert}/ack"),
        "admin",
        Some(&json!({ "note": "seen\u{0}fixed" })),
    );
    let bulk = fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        Some(&json!({ "alert_ids": [alert], "note": "seen\u{0}fixed" })),
    );

    // THEN both are 400 naming the note, and the alert stays open
    assert_eq!(single.status, 400);
    assert_eq!(single.body["error"], "note must not contain NUL characters");
    assert_eq!(bulk.status, 400);
    assert_eq!(bulk.body["error"], "note must not contain NUL characters");
    assert_eq!(fx.store.get_alert(alert).unwrap().unwrap().acknowledged_at, 0);
}

/// An operator of the global tenant, and an agent "a1" of another tenant. The
/// scope check looks the agent's tenant up in the store, which PostgreSQL
/// cannot do for an id with a NUL byte (500); the id must be refused before that.
fn tenant_operator() -> ApiFixture {
    let fx = ApiFixture::new();
    let other = fx.add_tenant("other");
    fx.add_user("op", Level::Operator);
    fx.add_agent_in(other, "a1", true);
    fx
}

#[test]
fn given_a_tenant_operator_when_a_maintenance_window_names_an_agent_id_with_a_nul_byte_then_it_is_400_before_any_lookup()
 {
    // GIVEN an operator of a tenant that does not hold the agent
    let fx = tenant_operator();
    let start = now_ms();

    // WHEN they create a maintenance window for an agent id holding a NUL byte
    let reply = fx.request(
        "POST",
        "/api/maintenance-windows",
        "op",
        Some(&json!({ "agent_id": "a1\u{0}x", "start_ms": start, "end_ms": start + HOUR_MS })),
    );

    // THEN it is 400 naming the field, as for any other caller, not a scope
    // answer, and nothing is stored
    assert_eq!(reply.status, 400);
    assert_eq!(reply.body["error"], "agent_id must not contain NUL characters");
    assert!(fx.store.list_maintenance_windows(GLOBAL_TENANT_ID).unwrap().is_empty());
}

#[test]
fn given_a_tenant_operator_when_a_silence_names_an_agent_id_with_a_nul_byte_then_it_is_400_before_any_lookup() {
    // GIVEN an operator of a tenant that does not hold the agent
    let fx = tenant_operator();

    // WHEN they create a silence for an agent id holding a NUL byte
    let reply = fx.request(
        "POST",
        "/api/silences",
        "op",
        Some(&json!({ "agent_id": "a1\u{0}x", "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN it is 400 naming the field, and nothing is stored
    assert_eq!(reply.status, 400);
    assert_eq!(reply.body["error"], "agent_id must not contain NUL characters");
    assert!(fx.store.list_silences(GLOBAL_TENANT_ID).unwrap().is_empty());
}
