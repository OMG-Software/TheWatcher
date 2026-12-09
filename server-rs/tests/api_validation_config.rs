//! Input validation across the alert, silence, view, runbook and settings
//! routes (port of the HTTP-level scenarios of
//! `server_tests/api_validation_test.cpp` that hit these routes; the agent,
//! command, maintenance and user routes of the same scenarios are tested with
//! their own groups).

mod support;

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use support::api_config::{approved_agent, send_raw};

const HOUR_MS: i64 = 3_600_000;

fn admin_with_agent() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", "global_admin", &[]);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

#[test]
fn given_an_admin_when_a_numeric_path_id_is_malformed_then_every_route_of_these_groups_answers_400_with_a_json_error() {
    // GIVEN an admin session
    let fx = admin_with_agent();

    // WHEN every route of these groups that takes a numeric path id gets "abc"
    let results = [
        fx.request("POST", "/api/alerts/abc/ack", "admin", None),
        fx.request("DELETE", "/api/alerts/abc", "admin", None),
        fx.request("DELETE", "/api/silences/abc", "admin", None),
        fx.request("DELETE", "/api/runbooks/abc", "admin", None),
        fx.request("GET", "/api/views/abc", "admin", None),
        fx.request("PUT", "/api/views/abc", "admin", Some(&json!({}))),
        fx.request("DELETE", "/api/views/abc", "admin", None),
    ];

    // THEN each answers 400 with an {"error": ...} body
    for res in results {
        assert_eq!(res.status, 400);
        assert_eq!(res.body, json!({ "error": "id must be a positive integer" }));
    }
}

#[test]
fn given_an_admin_when_a_numeric_path_id_is_unknown_then_every_route_of_these_groups_answers_404_with_a_json_error() {
    // GIVEN an admin session and no alerts, silences, runbooks or views
    let fx = admin_with_agent();

    // WHEN every numeric-id route of these groups gets an unknown id
    let results = [
        (
            fx.request("POST", "/api/alerts/12345/ack", "admin", None),
            "alert not found",
        ),
        (
            fx.request("DELETE", "/api/alerts/12345", "admin", None),
            "alert not found",
        ),
        (
            fx.request("DELETE", "/api/silences/12345", "admin", None),
            "silence not found",
        ),
        (
            fx.request("DELETE", "/api/runbooks/12345", "admin", None),
            "runbook not found",
        ),
        (fx.request("GET", "/api/views/12345", "admin", None), "not found"),
        (
            fx.request("PUT", "/api/views/12345", "admin", Some(&json!({}))),
            "not found",
        ),
        (fx.request("DELETE", "/api/views/12345", "admin", None), "not found"),
    ];

    // THEN each answers 404 with an {"error": ...} body
    for (res, message) in results {
        assert_eq!(res.status, 404);
        assert_eq!(res.body, json!({ "error": message }));
    }
}

#[test]
fn given_an_admin_when_a_body_references_an_unknown_agent_then_silence_and_runbook_answer_404_with_a_json_error() {
    // GIVEN an admin session and no agent "ghost"
    let fx = admin_with_agent();
    let until = now_ms() + HOUR_MS;

    // WHEN a silence and a runbook name the unknown agent
    let silence = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "ghost", "until_ms": until })),
    );
    let runbook = fx.request(
        "POST",
        "/api/runbooks",
        "admin",
        Some(&json!({ "agent_id": "ghost", "status": "red", "url": "https://wiki.example.com/rb" })),
    );

    // THEN both answer 404 with an {"error": ...} body
    assert_eq!(silence.status, 404);
    assert_eq!(silence.body, json!({ "error": "agent not found" }));
    assert_eq!(runbook.status, 404);
    assert_eq!(runbook.body, json!({ "error": "agent not found" }));
}

#[test]
fn given_an_admin_when_silence_values_are_oversize_then_reasons_and_timestamps_are_rejected() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();
    let until = now_ms() + HOUR_MS;

    // WHEN a silence carries an oversized reason, and another a timestamp beyond year 2100
    let reason = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": until, "reason": "r".repeat(1025) })),
    );
    let timestamp = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": 9_000_000_000_000_000_i64 })),
    );

    // THEN both are 400
    assert_eq!(reason.status, 400);
    assert_eq!(timestamp.status, 400);
}

#[test]
fn given_an_admin_when_settings_or_silences_carry_fractional_integers_then_each_is_400_instead_of_truncated() {
    // GIVEN an admin session and an online agent
    let fx = admin_with_agent();
    let until = now_ms() + HOUR_MS;

    // WHEN settings fields carry 3.5, and a silence a fractional until_ms
    // THEN each is a 400
    for field in [
        "offline_after_seconds",
        "escalation_timeout_seconds",
        "metrics_retention_days",
        "reports_hour",
        "reports_day_of_week",
    ] {
        assert_eq!(
            fx.request("PUT", "/api/settings", "admin", Some(&json!({ field: 3.5 })))
                .status,
            400,
            "{field}"
        );
    }
    let silence = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": until as f64 + 0.5 })),
    );
    assert_eq!(silence.status, 400);
}

#[test]
fn given_an_admin_when_a_settings_webhook_url_is_over_the_limit_then_it_is_400_like_the_report_webhook_url() {
    // GIVEN an admin session
    let fx = admin_with_agent();

    // WHEN a settings webhook url is over 2048 bytes
    let res = fx.request(
        "PUT",
        "/api/settings",
        "admin",
        Some(&json!({ "webhook_url": format!("https://x/{}", "u".repeat(2048)) })),
    );

    // THEN it is bounded like the report webhook url
    assert_eq!(res.status, 400);
}

#[test]
fn given_an_admin_when_a_body_is_text_plain_then_the_routes_of_these_groups_that_parse_one_answer_415() {
    // GIVEN an admin session, an agent and an alert
    let fx = admin_with_agent();
    let alert = support::api_config::add_alert(fx.store.as_ref(), "a1", 100);

    // WHEN bodies are sent as text/plain
    let ack = send_raw(
        &fx,
        "POST",
        &format!("/api/alerts/{alert}/ack"),
        "admin",
        "text/plain",
        r#"{"note":"x"}"#,
    );
    let bulk = send_raw(
        &fx,
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        "text/plain",
        &json!({ "alert_ids": [alert] }).to_string(),
    );
    let archive = send_raw(
        &fx,
        "POST",
        "/api/alerts/bulk-archive",
        "admin",
        "text/plain",
        &json!({ "alert_ids": [alert] }).to_string(),
    );

    // THEN each is 415 and the alert is untouched
    assert_eq!((ack, bulk, archive), (415, 415, 415));
    assert_eq!(fx.store.get_alert(alert).unwrap().unwrap().acknowledged_at, 0);
}

#[test]
fn given_an_admin_when_an_alert_is_acknowledged_with_an_empty_body_then_a_route_that_takes_no_body_accepts_it() {
    // GIVEN an admin session and an alert
    let fx = admin_with_agent();
    let alert = support::api_config::add_alert(fx.store.as_ref(), "a1", 100);

    // WHEN the ack route gets an empty application/json body
    let res = fx.request("POST", &format!("/api/alerts/{alert}/ack"), "admin", None);

    // THEN it is accepted
    assert_eq!(res.status, 200);
}
