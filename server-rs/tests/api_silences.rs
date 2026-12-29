//! `/api/silences` and `GET /api/indicators` (port of the silence scenarios of
//! `server_tests/api_access_test.cpp` and `api_validation_test.cpp`).

mod support;

use serde_json::json;
use support::api::{ApiFixture, GLOBAL_TENANT_ID, Level, now_ms};
use support::api_config::{AccessWorld, approved_agent, send_raw};
use thewatcher_server::store::SilenceRecord;

const HOUR_MS: i64 = 3_600_000;

/// A silence of `tenant_id` for `agent_id`.
fn silence_for(w: &AccessWorld, tenant_id: i64, agent_id: &str) -> i64 {
    w.store()
        .create_silence(&SilenceRecord {
            tenant_id,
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
    fx.add_user("admin", Level::Admin);
    fx.store.upsert_agent(&approved_agent("a1")).unwrap();
    fx
}

// ── #66 read access ──────────────────────────────────────────────────────────

#[test]
fn given_a_silence_when_a_viewer_of_its_tenant_lists_silences_then_it_is_200_with_data() {
    // GIVEN a silence for agent-a
    let w = AccessWorld::new();
    silence_for(&w, w.tenant_a, "agent-a");

    // WHEN a tenant A viewer lists silences
    let silences = w.fx.request("GET", "/api/silences", "a_viewer", None);

    // THEN it is 200 with data
    assert_eq!(silences.status, 200);
    assert_eq!(silences.body.as_array().unwrap().len(), 1);
}

#[test]
fn given_silences_when_viewers_list_them_then_each_sees_only_those_of_their_tenant() {
    // GIVEN a silence for agent-a and one for every agent of tenant A, and the same for tenant B
    let w = AccessWorld::new();
    silence_for(&w, w.tenant_a, "agent-a");
    silence_for(&w, w.tenant_a, "*");
    silence_for(&w, w.tenant_b, "agent-b");
    silence_for(&w, w.tenant_b, "*");

    // WHEN a tenant A viewer and a global viewer list silences
    let tenant = w.fx.request("GET", "/api/silences", "a_viewer", None);
    let global = w.fx.request("GET", "/api/silences", "global_viewer", None);

    // THEN the tenant viewer sees the two of tenant A, the global viewer none
    let mut agents: Vec<&str> = tenant
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|silence| silence["agent_id"].as_str().unwrap())
        .collect();
    agents.sort_unstable();
    assert_eq!(agents, vec!["*", "agent-a"]);
    assert!(global.body.as_array().unwrap().is_empty());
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
    let stored = fx.store.list_silences(GLOBAL_TENANT_ID).unwrap();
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
    let stored = fx.store.list_silences(GLOBAL_TENANT_ID).unwrap();
    assert_eq!((stored[0].agent_id.as_str(), stored[0].indicator.as_str()), ("*", "*"));
}

#[test]
fn given_a_tenant_operator_when_they_silence_every_agent_or_a_foreign_agent_then_only_the_foreign_one_is_403() {
    // GIVEN the access world
    let w = AccessWorld::new();
    let until = now_ms() + HOUR_MS;

    // WHEN a tenant A operator silences every agent, a tenant B agent, an unknown agent, or their own agent
    let all =
        w.fx.request("POST", "/api/silences", "a_op", Some(&json!({ "until_ms": until })));
    let foreign = w.fx.request(
        "POST",
        "/api/silences",
        "a_op",
        Some(&json!({ "agent_id": "agent-b", "until_ms": until })),
    );
    let unknown = w.fx.request(
        "POST",
        "/api/silences",
        "a_op",
        Some(&json!({ "agent_id": "ghost", "until_ms": until })),
    );
    let own = w.fx.request(
        "POST",
        "/api/silences",
        "a_op",
        Some(&json!({ "agent_id": "agent-a", "until_ms": until })),
    );

    // THEN '*' (the tenant's agents) and their own agent are accepted, the other tenant's is 403, the unknown 404
    assert_eq!(all.status, 200);
    assert_eq!(foreign.status, 403);
    assert_eq!(foreign.body["error"], "silence is outside your tenant");
    assert_eq!(unknown.status, 404);
    assert_eq!(own.status, 200);
    let stored = w.store().list_silences(w.tenant_a).unwrap();
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|silence| silence.tenant_id == w.tenant_a));
    assert!(w.store().list_silences(w.tenant_b).unwrap().is_empty());
}

#[test]
fn given_the_global_admin_when_they_silence_a_tenant_agent_then_it_is_403() {
    // GIVEN the access world
    let w = AccessWorld::new();

    // WHEN the global admin silences a tenant A agent
    let res = w.fx.request(
        "POST",
        "/api/silences",
        "admin",
        Some(&json!({ "agent_id": "agent-a", "until_ms": now_ms() + HOUR_MS })),
    );

    // THEN it is refused: a global user acts inside the global tenant until it selects another
    assert_eq!(res.status, 403);
    assert!(w.store().list_silences(w.tenant_a).unwrap().is_empty());
}

#[test]
fn given_a_viewer_when_they_create_or_delete_a_silence_then_it_is_403() {
    // GIVEN a silence of tenant A
    let w = AccessWorld::new();
    let id = silence_for(&w, w.tenant_a, "agent-a");

    // WHEN a tenant A viewer creates and deletes one
    let create = w.fx.request(
        "POST",
        "/api/silences",
        "a_viewer",
        Some(&json!({ "agent_id": "agent-a", "until_ms": now_ms() + HOUR_MS })),
    );
    let delete = w.fx.request("DELETE", &format!("/api/silences/{id}"), "a_viewer", None);

    // THEN both are 403 and the silence stays
    assert_eq!(create.status, 403);
    assert_eq!(delete.status, 403);
    assert_eq!(w.store().list_silences(w.tenant_a).unwrap().len(), 1);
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
fn given_a_silence_when_an_operator_of_its_tenant_deletes_it_then_it_is_gone() {
    // GIVEN a silence
    let w = AccessWorld::new();
    let id = silence_for(&w, w.tenant_a, "agent-a");

    // WHEN a tenant A operator deletes it
    let res = w.fx.request("DELETE", &format!("/api/silences/{id}"), "a_op", None);

    // THEN it is gone
    assert_eq!(res.body, json!({ "ok": true }));
    assert!(w.store().list_silences(w.tenant_a).unwrap().is_empty());
}

#[test]
fn given_silences_when_a_tenant_operator_deletes_another_tenants_or_an_unknown_one_then_403_and_404() {
    // GIVEN a silence for agent-a and one for every agent of tenant A, and the same for tenant B
    let w = AccessWorld::new();
    let own = silence_for(&w, w.tenant_a, "agent-a");
    let own_all = silence_for(&w, w.tenant_a, "*");
    let foreign = silence_for(&w, w.tenant_b, "agent-b");
    let foreign_all = silence_for(&w, w.tenant_b, "*");

    // WHEN a tenant A operator deletes each of tenant B's, an unknown one, then their own two
    let foreign_res =
        w.fx.request("DELETE", &format!("/api/silences/{foreign}"), "a_op", None);
    let foreign_all_res =
        w.fx.request("DELETE", &format!("/api/silences/{foreign_all}"), "a_op", None);
    let unknown_res = w.fx.request("DELETE", "/api/silences/999999", "a_op", None);
    let own_res = w.fx.request("DELETE", &format!("/api/silences/{own}"), "a_op", None);
    let own_all_res =
        w.fx.request("DELETE", &format!("/api/silences/{own_all}"), "a_op", None);

    // THEN the other tenant's are refused, the unknown one is not found, their own are deleted
    assert_eq!(foreign_res.status, 403);
    assert_eq!(foreign_all_res.status, 403);
    assert_eq!(foreign_res.body["error"], "silence is outside your tenant");
    assert_eq!(unknown_res.status, 404);
    assert_eq!(own_res.status, 200);
    assert_eq!(own_all_res.status, 200);
    assert!(w.store().list_silences(w.tenant_a).unwrap().is_empty());
    assert_eq!(w.store().list_silences(w.tenant_b).unwrap().len(), 2);
}

#[test]
fn given_a_silence_when_the_global_operator_deletes_it_then_it_is_403() {
    // GIVEN a silence of tenant A
    let w = AccessWorld::new();
    let id = silence_for(&w, w.tenant_a, "agent-a");

    // WHEN the global operator deletes it
    let res = w.fx.request("DELETE", &format!("/api/silences/{id}"), "g_op", None);

    // THEN it is refused and the silence stays
    assert_eq!(res.status, 403);
    assert_eq!(w.store().list_silences(w.tenant_a).unwrap().len(), 1);
}

#[test]
fn given_a_silence_of_the_global_tenant_when_the_global_operator_deletes_it_then_it_is_gone() {
    // GIVEN a silence of the global tenant
    let w = AccessWorld::new();
    let id = silence_for(&w, GLOBAL_TENANT_ID, "*");

    // WHEN the global operator deletes it
    let res = w.fx.request("DELETE", &format!("/api/silences/{id}"), "g_op", None);

    // THEN it is gone
    assert_eq!(res.status, 200);
    assert!(w.store().list_silences(GLOBAL_TENANT_ID).unwrap().is_empty());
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
fn given_a_viewer_when_the_indicator_kinds_are_listed_then_the_seven_kinds_come_back_with_label_and_qualifier() {
    // GIVEN a tenant viewer
    let w = AccessWorld::new();

    // WHEN the indicator kinds are listed
    let res = w.fx.request("GET", "/api/indicators", "a_viewer", None);

    // THEN the seven kinds come back with their label and qualifier
    assert_eq!(res.status, 200);
    let kinds = res.body.as_array().unwrap();
    assert_eq!(kinds.len(), 7);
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
    let stored = fx.store.list_silences(GLOBAL_TENANT_ID).unwrap();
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
    assert!(fx.store.list_silences(GLOBAL_TENANT_ID).unwrap().is_empty());
}
