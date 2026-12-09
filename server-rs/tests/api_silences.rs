//! `/api/silences` and `GET /api/indicators` (port of the silence scenarios of
//! `server_tests/api_access_test.cpp` and `api_validation_test.cpp`).

mod support;

use serde_json::json;
use support::api::{ApiFixture, now_ms};
use support::api_config::{AccessWorld, approved_agent, send_raw};
use thewatcher_server::store::SilenceRecord;

const HOUR_MS: i64 = 3_600_000;

fn silence_for(w: &AccessWorld, agent_id: &str) -> i64 {
    w.store()
        .create_silence(&SilenceRecord {
            agent_id: agent_id.to_string(),
            indicator: "*".to_string(),
            until_ms: now_ms() + HOUR_MS,
            created_at: now_ms(),
            ..SilenceRecord::default()
        })
        .unwrap()
}

fn admin_with_agent() -> ApiFixture {
    let fx = ApiFixture::new();
    fx.add_user("admin", "global_admin", &[]);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

// ── #66 read access ──────────────────────────────────────────────────────────

#[test]
fn given_a_silence_when_a_global_viewer_lists_silences_then_it_is_200_with_data() {
    // GIVEN a silence for agent-a
    let w = AccessWorld::new();
    silence_for(&w, "agent-a");

    // WHEN a global viewer lists silences
    let silences = w.fx.request("GET", "/api/silences", "global_viewer", None);

    // THEN it is 200 with data
    assert_eq!(silences.status, 200);
    assert_eq!(silences.body.as_array().unwrap().len(), 1);
}

#[test]
fn given_silences_when_a_group_viewer_lists_them_then_only_those_of_their_agents_come_back() {
    // GIVEN a silence for agent-a, one for agent-b and one for every agent
    let w = AccessWorld::new();
    silence_for(&w, "agent-a");
    silence_for(&w, "agent-b");
    silence_for(&w, "*");

    // WHEN a group A viewer and a global viewer list silences
    let group = w.fx.request("GET", "/api/silences", "a_viewer", None);
    let global = w.fx.request("GET", "/api/silences", "global_viewer", None);

    // THEN the group viewer sees only the silence of their agent, the global viewer all three
    assert_eq!(group.body.as_array().unwrap().len(), 1);
    assert_eq!(group.body[0]["agent_id"], "agent-a");
    assert_eq!(global.body.as_array().unwrap().len(), 3);
}

// ── Creating and deleting ────────────────────────────────────────────────────

#[test]
fn given_an_admin_when_a_silence_is_created_then_it_is_stored_with_the_engines_indicator_spelling() {
    // GIVEN an admin and an agent
    let fx = admin_with_agent();
    let until = now_ms() + HOUR_MS;

    // WHEN a silence is created for "PROCESSES:nginx"
    let res = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "indicator": "PROCESSES:nginx", "reason": "deploy", "until_ms": until })),
    );

    // THEN the rule is stored with the engine's spelling and the creator
    assert_eq!(res.status, 200);
    let id = res.body["silence_id"].as_i64().unwrap();
    let stored = fx.store.list_silences().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].silence_id, id);
    assert_eq!(stored[0].indicator, "process:nginx");
    assert_eq!(stored[0].created_by, "admin");
    assert_eq!(stored[0].reason, "deploy");
    assert_eq!(stored[0].until_ms, until);
}

#[test]
fn given_an_admin_when_a_silence_has_no_agent_or_indicator_then_it_covers_every_agent_and_indicator() {
    // GIVEN an admin
    let fx = admin_with_agent();

    // WHEN a silence only names until_ms
    let res = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN it covers "*" and "*"
    assert_eq!(res.status, 200);
    let stored = fx.store.list_silences().unwrap();
    assert_eq!((stored[0].agent_id.as_str(), stored[0].indicator.as_str()), ("*", "*"));
}

#[test]
fn given_a_group_operator_when_they_silence_every_agent_or_a_foreign_agent_then_it_is_403() {
    // GIVEN the access world
    let w = AccessWorld::new();
    let until = now_ms() + HOUR_MS;

    // WHEN a group A operator silences every agent, a foreign agent, or their own agent
    let all =
        w.fx.request("POST", "/api/silences", "a_op", Some(&json!({ "until_ms": until })));
    let foreign = w.fx.request(
        "POST",
        "/api/silences",
        "a_op",
        Some(&json!({ "agent_id": "agent-b", "until_ms": until })),
    );
    let own = w.fx.request(
        "POST",
        "/api/silences",
        "a_op",
        Some(&json!({ "agent_id": "agent-a", "until_ms": until })),
    );

    // THEN the first two are 403 and the last is accepted
    assert_eq!(all.status, 403);
    assert_eq!(all.body["error"], "silence is outside the user's groups");
    assert_eq!(foreign.status, 403);
    assert_eq!(own.status, 200);
    assert_eq!(w.store().list_silences().unwrap().len(), 1);
}

#[test]
fn given_an_admin_when_the_silence_end_is_missing_or_not_in_the_future_then_it_is_400() {
    // GIVEN an admin and an agent
    let fx = admin_with_agent();

    // WHEN until_ms is missing or in the past
    let missing = fx.request("POST", "/api/silences", "admin", Some(&json!({ "agent_id": "a1" })));
    let past = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": 1000 })),
    );

    // THEN each is a 400
    assert_eq!(missing.status, 400);
    assert!(missing.body["error"].as_str().unwrap().contains("until_ms"));
    assert_eq!(past.status, 400);
    assert_eq!(past.body["error"], "until_ms must be in the future");
}

#[test]
fn given_an_admin_when_the_silence_body_is_not_json_content_then_it_is_415() {
    // GIVEN an admin
    let fx = admin_with_agent();

    // WHEN a silence is posted as text/plain
    let status = send_raw(&fx, "POST", "/api/silences", "admin", "text/plain", "{}");

    // THEN it is 415
    assert_eq!(status, 415);
}

#[test]
fn given_a_silence_when_a_global_operator_deletes_it_then_it_is_gone() {
    // GIVEN a silence
    let w = AccessWorld::new();
    let id = silence_for(&w, "agent-a");

    // WHEN a global operator deletes it
    let res = w.fx.request("DELETE", &format!("/api/silences/{id}"), "g_op", None);

    // THEN it is gone
    assert_eq!(res.body, json!({ "ok": true }));
    assert!(w.store().list_silences().unwrap().is_empty());
}

#[test]
fn given_silences_when_a_group_operator_deletes_a_foreign_or_global_one_then_it_is_403() {
    // GIVEN a silence for agent-a, one for agent-b and one for every agent
    let w = AccessWorld::new();
    let own = silence_for(&w, "agent-a");
    let foreign = silence_for(&w, "agent-b");
    let all = silence_for(&w, "*");

    // WHEN a group A operator deletes each
    let foreign_res =
        w.fx.request("DELETE", &format!("/api/silences/{foreign}"), "a_op", None);
    let all_res = w.fx.request("DELETE", &format!("/api/silences/{all}"), "a_op", None);
    let own_res = w.fx.request("DELETE", &format!("/api/silences/{own}"), "a_op", None);

    // THEN the foreign and the global ones are refused, their own is deleted
    assert_eq!(foreign_res.status, 403);
    assert_eq!(all_res.status, 403);
    assert_eq!(foreign_res.body["error"], "silence is outside the user's groups");
    assert_eq!(own_res.status, 200);
    assert_eq!(w.store().list_silences().unwrap().len(), 2);
}

// ── Shared limits (#69) ──────────────────────────────────────────────────────

#[test]
fn given_an_admin_when_a_silence_reason_is_over_1024_bytes_then_it_is_400_and_one_at_the_limit_is_accepted() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();
    let until = now_ms() + HOUR_MS;

    // WHEN a silence carries a 1025-byte reason, or a 1024-byte one
    let too_long = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": until, "reason": "r".repeat(1025) })),
    );
    let at_limit = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": until, "reason": "r".repeat(1024) })),
    );

    // THEN the long one is rejected and the other accepted
    assert_eq!(too_long.status, 400);
    assert_eq!(at_limit.status, 200);
}

#[test]
fn given_an_admin_when_a_silence_timestamp_is_out_of_range_then_it_is_400() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN until_ms is beyond year 2100
    let res = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": 9_000_000_000_000_000_i64 })),
    );

    // THEN timestamps must be sane
    assert_eq!(res.status, 400);
}

#[test]
fn given_an_admin_when_a_silence_agent_id_is_too_long_then_it_is_400() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN the agent id has 129 bytes
    let agent = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a".repeat(129), "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN silence agent ids are bounded (indicators: see the 257-byte scenario)
    assert_eq!(agent.status, 400);
}

#[test]
fn given_an_admin_when_a_silence_end_is_fractional_then_it_is_400() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN the silence time is not an integer
    let res = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "until_ms": (now_ms() + HOUR_MS) as f64 + 0.5 })),
    );

    // THEN silence times must be integers
    assert_eq!(res.status, 400);
}

// ── Indicators ───────────────────────────────────────────────────────────────

#[test]
fn given_a_viewer_when_the_indicator_kinds_are_listed_then_the_six_kinds_come_back_with_label_and_qualifier() {
    // GIVEN a global viewer
    let w = AccessWorld::new();

    // WHEN the indicator kinds are listed
    let res = w.fx.request("GET", "/api/indicators", "a_viewer", None);

    // THEN the six kinds come back with their label and qualifier
    assert_eq!(res.status, 200);
    let kinds = res.body.as_array().unwrap();
    assert_eq!(kinds.len(), 6);
    assert_eq!(kinds[0], json!({ "name": "cpu", "label": "CPU", "qualifier": "" }));
    assert_eq!(
        kinds[2],
        json!({ "name": "disk", "label": "Disk (every mount point)", "qualifier": "mount point" })
    );
    assert_eq!(w.fx.request("GET", "/api/indicators", "", None).status, 401);
}

// ── Indicator length (PR #203 review) ────────────────────────────────────────

#[test]
fn given_an_admin_when_a_silence_names_a_100_byte_indicator_then_it_is_stored() {
    // GIVEN an admin session and an agent with a long per-mount disk indicator
    let fx = admin_with_agent();
    let indicator = format!("disk:/{}", "m".repeat(94));
    assert_eq!(indicator.len(), 100);

    // WHEN a silence is created for that indicator
    let reply = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "indicator": indicator, "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN it is accepted and stored under that indicator
    assert_eq!(reply.status, 200);
    let stored = fx.store.list_silences().unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].indicator, indicator);
}

#[test]
fn given_an_admin_when_a_silence_names_a_257_byte_indicator_then_it_is_400() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent();

    // WHEN a silence names an indicator one byte over the limit
    let reply = fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "a1", "indicator": "i".repeat(257), "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN it is refused, naming the limit, and nothing is stored
    assert_eq!(reply.status, 400);
    assert_eq!(reply.body["error"], "indicator must be 1 to 256 characters");
    assert!(fx.store.list_silences().unwrap().is_empty());
}
