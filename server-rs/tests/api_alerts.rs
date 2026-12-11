//! Alert routes: acknowledge, bulk acknowledge, bulk archive and archive
//! (port of the alert scenarios of `server_tests/api_server_test.cpp`,
//! `api_access_test.cpp` and `api_validation_test.cpp`; the listing scenarios
//! are in `api_alerts_listing.rs`).

mod support;

use serde_json::{Value, json};
use support::api::{ApiFixture, Level};
use support::api_config::{AccessWorld, add_alert, approved_agent, send_raw};
use thewatcher_server::store::{AlertRecord, make_store};

fn fixture_with_alert() -> (ApiFixture, i64) {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    let alert = add_alert(fx.store.as_ref(), "a1", 100);
    (fx, alert)
}

fn acknowledged_at(fx: &ApiFixture, alert_id: i64) -> i64 {
    fx.store.get_alert(alert_id).unwrap().unwrap().acknowledged_at
}

// ── Notes (issue #147) ───────────────────────────────────────────────────────

fn utf8_agent_with_open_alert() -> (ApiFixture, i64) {
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("utf8-agent")).unwrap();
    let alert_id = fx
        .store
        .insert_alert(&AlertRecord {
            agent_id: "utf8-agent".into(),
            indicator: "cpu".into(),
            old_status: "green".into(),
            new_status: "red".into(),
            message: "cpu high".into(),
            created_at: 1,
            ..AlertRecord::default()
        })
        .unwrap();
    (fx, alert_id)
}

#[test]
fn given_an_open_alert_when_acknowledged_with_a_4097_byte_note_ending_in_a_two_byte_character_then_the_whole_character_is_dropped()
 {
    // GIVEN an approved agent with one open alert
    let (fx, alert_id) = utf8_agent_with_open_alert();

    // WHEN the alert is acknowledged with a 4,097-byte note whose last character is two bytes
    let note = format!("{}\u{e9}", "a".repeat(4095));
    let ack = fx.request(
        "POST",
        &format!("/api/alerts/{alert_id}/ack"),
        "admin",
        Some(&json!({ "note": note })),
    );

    // THEN the stored note drops the whole character and GET /api/alerts still works
    assert_eq!(ack.status, 200);
    let alerts = fx.store.list_alerts(false).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].note, "a".repeat(4095));
    assert_eq!(fx.request("GET", "/api/alerts", "admin", None).status, 200);
}

#[test]
fn given_an_alert_with_an_invalid_utf8_note_in_the_database_when_listed_then_the_bad_byte_is_replaced() {
    // GIVEN a note with invalid UTF-8 already in the database (written behind the store's back,
    // because the store API only takes valid text)
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("alerts.db").to_string_lossy().into_owned();
    let store = make_store("sqlite", &db_path, &crate::support::initial_admin_password).unwrap();
    let fx = ApiFixture::with_store(store, |_| {});
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("utf8-agent")).unwrap();
    let alert_id = add_alert(fx.store.as_ref(), "utf8-agent", 1);
    fx.store
        .acknowledge_alert(alert_id, "thewatcher", 2, "placeholder")
        .unwrap();
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute("UPDATE alerts SET note = CAST(X'62616420C3' AS TEXT);", [])
        .unwrap();

    // WHEN GET /api/alerts is called
    let list = fx.request("GET", "/api/alerts", "admin", None);

    // THEN it returns 200 with the bad byte replaced
    assert_eq!(list.status, 200);
    let alerts = list.body.as_array().unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["note"], "bad \u{fffd}");
}

// ── Scope: a missing id is a 404, an out-of-scope one a 403 ──────────────────

struct AlertScope {
    w: AccessWorld,
    live_b: i64,
    archived_a: i64,
    archived_b: i64,
}

fn alert_scope() -> AlertScope {
    // GIVEN an archived alert on a tenant A agent, and a live and an archived alert on a tenant B agent
    let w = AccessWorld::new();
    let now = support::api::now_ms();
    let alert = AlertRecord {
        agent_id: "agent-b".into(),
        indicator: "cpu".into(),
        new_status: "red".into(),
        created_at: now,
        ..AlertRecord::default()
    };
    let live_b = w.store().insert_alert(&alert).unwrap();
    let archived_b = w.store().insert_alert(&alert).unwrap();
    w.store().soft_delete_alert(archived_b, now).unwrap();
    let archived_a = w
        .store()
        .insert_alert(&AlertRecord {
            agent_id: "agent-a".into(),
            ..alert
        })
        .unwrap();
    w.store().soft_delete_alert(archived_a, now).unwrap();
    AlertScope {
        w,
        live_b,
        archived_a,
        archived_b,
    }
}

#[test]
fn given_alerts_when_a_global_admin_and_a_tenant_operator_ack_an_unknown_id_then_both_get_404() {
    let s = alert_scope();

    // WHEN a global admin and a tenant A operator ack an alert id that does not exist
    let admin =
        s.w.fx
            .request("POST", "/api/alerts/999999/ack", "admin", Some(&json!({})));
    let tenant_op =
        s.w.fx
            .request("POST", "/api/alerts/999999/ack", "a_op", Some(&json!({})));

    // THEN both get 404
    assert_eq!(admin.status, 404);
    assert_eq!(tenant_op.status, 404);
}

#[test]
fn given_alerts_when_a_tenant_operator_deletes_an_unknown_id_then_it_is_404() {
    let s = alert_scope();

    // WHEN a tenant A operator deletes an alert id that does not exist
    let res = s.w.fx.request("DELETE", "/api/alerts/999999", "a_op", None);

    // THEN it is a 404
    assert_eq!(res.status, 404);
}

#[test]
fn given_a_live_alert_of_tenant_b_when_a_tenant_a_operator_acks_or_deletes_it_then_both_are_403() {
    let s = alert_scope();

    // WHEN a tenant A operator acks or deletes a live alert of tenant B
    let ack = s.w.fx.request(
        "POST",
        &format!("/api/alerts/{}/ack", s.live_b),
        "a_op",
        Some(&json!({})),
    );
    let del =
        s.w.fx
            .request("DELETE", &format!("/api/alerts/{}", s.live_b), "a_op", None);

    // THEN both are 403, the alert exists, and nothing changed
    assert_eq!(ack.status, 403);
    assert_eq!(del.status, 403);
    let stored = s.w.store().get_alert(s.live_b).unwrap().unwrap();
    assert_eq!((stored.acknowledged_at, stored.deleted_at), (0, 0));
}

#[test]
fn given_a_live_alert_of_tenant_b_when_the_global_admin_acks_or_deletes_it_then_both_are_403() {
    let s = alert_scope();

    // WHEN the global admin (phase 1: acting in the global tenant only) acks or deletes it
    let ack = s.w.fx.request(
        "POST",
        &format!("/api/alerts/{}/ack", s.live_b),
        "admin",
        Some(&json!({})),
    );
    let del =
        s.w.fx
            .request("DELETE", &format!("/api/alerts/{}", s.live_b), "admin", None);

    // THEN both are 403: a global user reaches another tenant's alerts only after selecting that tenant
    assert_eq!(ack.status, 403);
    assert_eq!(del.status, 403);
    let stored = s.w.store().get_alert(s.live_b).unwrap().unwrap();
    assert_eq!((stored.acknowledged_at, stored.deleted_at), (0, 0));
}

#[test]
fn given_an_archived_alert_of_tenant_b_when_a_tenant_a_operator_acks_it_then_it_is_403_not_404() {
    let s = alert_scope();

    // WHEN a tenant A operator acks an archived alert of tenant B
    let ack = s.w.fx.request(
        "POST",
        &format!("/api/alerts/{}/ack", s.archived_b),
        "a_op",
        Some(&json!({})),
    );

    // THEN it is a 403, not a 404: archived alerts still exist
    assert_eq!(ack.status, 403);
}

#[test]
fn given_an_archived_alert_when_an_admin_of_its_tenant_acks_it_then_it_is_404() {
    let s = alert_scope();

    // WHEN a tenant A admin acks an archived alert of tenant A
    let ack = s.w.fx.request(
        "POST",
        &format!("/api/alerts/{}/ack", s.archived_a),
        "a_admin",
        Some(&json!({})),
    );

    // THEN it is a 404 "alert not found" (archived alerts are gone for the caller who may see them)
    assert_eq!(ack.status, 404);
    assert_eq!(ack.body["error"], "alert not found");
}

#[test]
fn given_a_viewer_when_they_ack_or_archive_an_alert_then_it_is_403() {
    let s = alert_scope();

    // WHEN a viewer acks, archives or bulk-acks
    let ack = s.w.fx.request(
        "POST",
        &format!("/api/alerts/{}/ack", s.live_b),
        "global_viewer",
        Some(&json!({})),
    );
    let del =
        s.w.fx
            .request("DELETE", &format!("/api/alerts/{}", s.live_b), "global_viewer", None);
    let bulk = s.w.fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "global_viewer",
        Some(&json!({ "alert_ids": [] })),
    );

    // THEN all are 403
    assert_eq!(ack.status, 403);
    assert_eq!(del.status, 403);
    assert_eq!(bulk.status, 403);
}

#[test]
fn given_a_tenant_a_alert_and_a_tenant_b_alert_when_a_tenant_operator_acks_both_then_404_403_and_200() {
    // GIVEN a tenant A operator, an alert on a tenant A agent and an alert on a tenant B agent
    let w = AccessWorld::new();
    let alert_a = add_alert(w.store(), "agent-a", 100);
    let alert_b = add_alert(w.store(), "agent-b", 200);

    // WHEN they ack an unknown alert, another tenant's alert and their own
    let unknown = w.fx.request("POST", "/api/alerts/999999/ack", "a_op", None);
    let other =
        w.fx.request("POST", &format!("/api/alerts/{alert_b}/ack"), "a_op", None);
    let own =
        w.fx.request("POST", &format!("/api/alerts/{alert_a}/ack"), "a_op", None);

    // THEN an unknown alert is 404, another tenant's alert is 403 and their own is acknowledged
    assert_eq!(unknown.status, 404);
    assert_eq!(other.status, 403);
    assert_eq!(own.status, 200);
    assert!(w.store().get_alert(alert_a).unwrap().unwrap().acknowledged_at > 0);
    assert_eq!(w.store().get_alert(alert_b).unwrap().unwrap().acknowledged_at, 0);
}

// ── Acknowledge ──────────────────────────────────────────────────────────────

#[test]
fn given_an_alert_when_acknowledged_with_a_note_then_user_time_and_note_are_stored() {
    // GIVEN an open alert
    let (fx, alert) = fixture_with_alert();

    // WHEN an admin acknowledges it with a note
    let res = fx.request(
        "POST",
        &format!("/api/alerts/{alert}/ack"),
        "admin",
        Some(&json!({ "note": "looking" })),
    );

    // THEN the answer is ok and the alert carries who, when and the note
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    let stored = fx.store.get_alert(alert).unwrap().unwrap();
    assert_eq!(stored.acknowledged_by, "admin");
    assert!(stored.acknowledged_at > 0);
    assert_eq!(stored.note, "looking");
}

#[test]
fn given_an_alert_when_the_ack_body_is_not_an_object_or_the_note_not_a_string_then_it_is_400() {
    // GIVEN an open alert
    let (fx, alert) = fixture_with_alert();
    let path = format!("/api/alerts/{alert}/ack");

    // WHEN the body is an array, malformed, or carries a non-string note
    let array = send_raw(&fx, "POST", &path, "admin", "application/json", "[1]");
    let malformed = send_raw(&fx, "POST", &path, "admin", "application/json", "{nope");
    let note = fx.request("POST", &path, "admin", Some(&json!({ "note": 5 })));

    // THEN each is a 400 and nothing is acknowledged
    assert_eq!(array, 400);
    assert_eq!(malformed, 400);
    assert_eq!(note.status, 400);
    assert_eq!(note.body["error"], "note must be a string");
    assert_eq!(acknowledged_at(&fx, alert), 0);
}

// ── Malformed and unknown ids ────────────────────────────────────────────────

// ── Content type ─────────────────────────────────────────────────────────────

#[test]
fn given_an_alert_when_a_body_is_sent_as_text_plain_then_ack_and_bulk_ack_are_415_and_nothing_changes() {
    // GIVEN an admin session and an alert
    let (fx, alert) = fixture_with_alert();

    // WHEN text/plain bodies are posted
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

    // THEN both are 415 and the alert is untouched
    assert_eq!(ack, 415);
    assert_eq!(bulk, 415);
    assert_eq!(acknowledged_at(&fx, alert), 0);
}

#[test]
fn given_an_alert_when_ack_is_posted_with_an_empty_body_then_it_is_accepted() {
    // GIVEN an admin session and an alert
    let (fx, alert) = fixture_with_alert();

    // WHEN the ack route gets an empty body
    let res = send_raw(
        &fx,
        "POST",
        &format!("/api/alerts/{alert}/ack"),
        "admin",
        "application/json",
        "",
    );

    // THEN it is accepted
    assert_eq!(res, 200);
    assert!(acknowledged_at(&fx, alert) > 0);
}

#[test]
fn given_an_alert_when_bulk_ack_has_a_content_type_that_only_contains_json_then_it_is_415() {
    // GIVEN an admin session and an alert
    let (fx, alert) = fixture_with_alert();
    let body = json!({ "alert_ids": [alert] }).to_string();

    // WHEN the Content-Type only contains application/json or has a different subtype
    // THEN it is 415
    for bad in [
        "application/jsonp",
        "application/json-patch+json",
        "text/plain",
        "text/application/json",
        "xapplication/json",
    ] {
        assert_eq!(
            send_raw(&fx, "POST", "/api/alerts/bulk-ack", "admin", bad, &body),
            415,
            "{bad}"
        );
    }
    assert_eq!(acknowledged_at(&fx, alert), 0);
}

#[test]
fn given_an_alert_when_bulk_ack_has_application_json_in_any_case_or_with_parameters_then_it_is_accepted() {
    // GIVEN an admin session and an alert
    let (fx, alert) = fixture_with_alert();
    let body = json!({ "alert_ids": [alert] }).to_string();

    // WHEN the media type is application/json in any case, with or without parameters
    // THEN it is accepted
    for good in [
        "application/json",
        "Application/JSON",
        "application/json; charset=utf-8",
        "application/json;charset=UTF-8",
    ] {
        assert_eq!(
            send_raw(&fx, "POST", "/api/alerts/bulk-ack", "admin", good, &body),
            200,
            "{good}"
        );
    }
}

// ── Bulk acknowledge and archive ─────────────────────────────────────────────

#[test]
fn given_five_alerts_when_a_bulk_ack_names_a_real_an_unknown_and_an_archived_alert_then_only_the_real_one_counts() {
    // GIVEN five alerts, one of them archived
    let fx = ApiFixture::new();
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    let ids: Vec<i64> = (1..=5).map(|i| add_alert(fx.store.as_ref(), "a1", i * 100)).collect();
    fx.store.soft_delete_alert(ids[4], 2000).unwrap();

    // WHEN a bulk acknowledge names a real, an unknown and an archived alert
    let res = fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        Some(&json!({ "alert_ids": [ids[1], 99999, ids[4]] })),
    );

    // THEN only the real one is acknowledged and counted
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true, "count": 1 }));
    assert!(acknowledged_at(&fx, ids[1]) > 0);
    assert_eq!(acknowledged_at(&fx, ids[0]), 0);
}

#[test]
fn given_alerts_of_two_tenants_when_a_tenant_operator_bulk_archives_both_then_only_their_own_is_archived() {
    // GIVEN alerts on a tenant A and a tenant B agent
    let w = AccessWorld::new();
    let alert_a = add_alert(w.store(), "agent-a", 100);
    let alert_b = add_alert(w.store(), "agent-b", 200);

    // WHEN a tenant A operator bulk-archives both
    let res = w.fx.request(
        "POST",
        "/api/alerts/bulk-archive",
        "a_op",
        Some(&json!({ "alert_ids": [alert_a, alert_b] })),
    );

    // THEN only the alert of their tenant is archived and counted
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true, "count": 1 }));
    assert_ne!(w.store().get_alert(alert_a).unwrap().unwrap().deleted_at, 0);
    assert_eq!(w.store().get_alert(alert_b).unwrap().unwrap().deleted_at, 0);
}

#[test]
fn given_alerts_of_two_tenants_when_a_tenant_operator_bulk_acks_both_then_only_their_own_is_acknowledged() {
    // GIVEN alerts on a tenant A and a tenant B agent
    let w = AccessWorld::new();
    let alert_a = add_alert(w.store(), "agent-a", 100);
    let alert_b = add_alert(w.store(), "agent-b", 200);

    // WHEN a tenant A operator bulk-acknowledges both
    let res = w.fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "a_op",
        Some(&json!({ "alert_ids": [alert_a, alert_b] })),
    );

    // THEN only the alert of their tenant is acknowledged and counted
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true, "count": 1 }));
    assert!(w.store().get_alert(alert_a).unwrap().unwrap().acknowledged_at > 0);
    assert_eq!(w.store().get_alert(alert_b).unwrap().unwrap().acknowledged_at, 0);
}

#[test]
fn given_an_alert_when_an_operator_archives_it_then_it_is_soft_deleted() {
    // GIVEN an alert
    let (fx, alert) = fixture_with_alert();

    // WHEN an admin deletes it
    let res = fx.request("DELETE", &format!("/api/alerts/{alert}"), "admin", None);

    // THEN it is archived, not removed
    assert_eq!(res.status, 200);
    assert_eq!(res.body, json!({ "ok": true }));
    assert_ne!(fx.store.get_alert(alert).unwrap().unwrap().deleted_at, 0);
}

#[test]
fn given_an_alert_when_bulk_ack_has_a_non_string_note_then_it_is_400_and_nothing_is_acknowledged() {
    // GIVEN an admin, and an alert
    let (fx, alert) = fixture_with_alert();

    // WHEN a bulk ack carries a numeric note
    let res = fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        Some(&json!({ "alert_ids": [alert], "note": 123 })),
    );

    // THEN it is 400 and nothing is acknowledged
    assert_eq!(res.status, 400);
    assert_eq!(acknowledged_at(&fx, alert), 0);
}

#[test]
fn given_an_alert_when_bulk_ack_carries_a_long_note_then_it_is_cut_on_a_character_boundary() {
    // GIVEN an alert
    let (fx, alert) = fixture_with_alert();

    // WHEN a bulk ack carries a 4,097-byte note ending in a two-byte character
    let note = format!("{}\u{e9}", "a".repeat(4095));
    let res = fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        Some(&json!({ "alert_ids": [alert], "note": note })),
    );

    // THEN the stored note drops the whole character
    assert_eq!(res.status, 200);
    assert_eq!(fx.store.get_alert(alert).unwrap().unwrap().note, "a".repeat(4095));
}

#[test]
fn given_an_admin_when_a_bulk_body_is_missing_or_malformed_then_each_is_a_400_with_its_message() {
    // GIVEN an admin session
    let (fx, _) = fixture_with_alert();
    let post = |body: &str| {
        fx.client
            .post_json("/api/alerts/bulk-ack", &[("Cookie", "tw_session=token-admin")], body)
            .unwrap()
    };

    // WHEN the body is empty, not an object, or has no alert_ids array
    let empty = post("");
    let array = post("[1]");
    let missing = post("{}");
    let wrong = post(r#"{"alert_ids": 5}"#);

    // THEN each is a 400 with the C++ message
    let message = |reply: &support::api::HttpReply| reply.json()["error"].as_str().unwrap_or_default().to_string();
    assert_eq!((empty.status, message(&empty).as_str()), (400, "body required"));
    assert_eq!((array.status, message(&array).as_str()), (400, "invalid JSON"));
    assert_eq!(
        (missing.status, message(&missing).as_str()),
        (400, "alert_ids array required")
    );
    assert_eq!(
        (wrong.status, message(&wrong).as_str()),
        (400, "alert_ids array required")
    );
}

#[test]
fn given_an_admin_when_bulk_requests_exceed_the_id_limit_or_carry_non_integer_ids_then_they_are_400() {
    // GIVEN an admin session
    let (fx, _) = fixture_with_alert();

    // WHEN bulk requests carry 1001 ids, a string id or a fractional id
    let too_many = fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        Some(&json!({ "alert_ids": vec![1; 1001] })),
    );
    let text = fx.request(
        "POST",
        "/api/alerts/bulk-ack",
        "admin",
        Some(&json!({ "alert_ids": ["abc"] })),
    );
    let fraction = fx.request(
        "POST",
        "/api/alerts/bulk-archive",
        "admin",
        Some(&json!({ "alert_ids": [1.5] })),
    );
    let zero = fx.request(
        "POST",
        "/api/alerts/bulk-archive",
        "admin",
        Some(&json!({ "alert_ids": [0] })),
    );

    // THEN each is a 400
    assert_eq!(too_many.status, 400);
    assert_eq!(text.status, 400);
    assert_eq!(fraction.status, 400);
    assert_eq!(zero.status, 400);
    assert_eq!(zero.body, json!({ "error": "alert_ids must be positive integers" }));
    let _: Value = text.body;
}

#[test]
fn given_an_admin_when_a_bulk_request_names_no_alerts_then_the_count_is_zero() {
    // GIVEN an admin session
    let (fx, _) = fixture_with_alert();

    // WHEN a bulk archive names no alerts
    let res = fx.request(
        "POST",
        "/api/alerts/bulk-archive",
        "admin",
        Some(&json!({ "alert_ids": [] })),
    );

    // THEN it succeeds with a count of zero
    assert_eq!(res.body, json!({ "ok": true, "count": 0 }));
}

#[test]
fn given_a_session_less_client_when_an_alert_route_is_called_then_it_is_401() {
    // GIVEN no session
    let (fx, alert) = fixture_with_alert();

    // WHEN the alert routes are called
    // THEN each is 401
    assert_eq!(fx.request("GET", "/api/alerts", "", None).status, 401);
    assert_eq!(
        fx.request("POST", &format!("/api/alerts/{alert}/ack"), "", None).status,
        401
    );
    assert_eq!(
        fx.request("DELETE", &format!("/api/alerts/{alert}"), "", None).status,
        401
    );
}
