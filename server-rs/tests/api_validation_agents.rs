//! REST API input validation on the agent, command, metrics and maintenance
//! routes (#67, #69, #54, #146, #147) and on the user, group and login routes
//! (port of the scenarios of `server_tests/api_validation_test.cpp` that hit
//! those routes. The parts of those scenarios that hit alerts, silences,
//! runbooks, views and settings belong to the other route groups' tests).

mod support;

use std::sync::Arc;

use serde_json::{Value, json};
use support::api::{ADMIN_PASSWORD, ApiFixture, now_ms};
use support::api_agents::{delete, get, online_agent, post, post_raw, queued, sign_in_default_admin, stored_agent};
use support::store_backend::store_scenarios;
use tempfile::TempDir;
use thewatcher::collector_config::{CollectorConfig, ProcessWatchConfig};
use thewatcher::metrics::SystemMetrics;
use thewatcher_server::json::ToJson;
use thewatcher_server::store::{MetricsRow, make_store};

/// An admin session on a fresh server with the online agent "a1".
fn admin_with_agent(agent_id: &str) -> ApiFixture {
    let mut fx = ApiFixture::new();
    fx.store.upsert_agent(&online_agent(agent_id)).unwrap();
    sign_in_default_admin(&mut fx);
    fx
}

/// True when the reply is JSON of the shape `{"error": "<non-empty text>"}`.
fn is_error_body(reply: &support::api::HttpReply) -> bool {
    let body = reply.json();
    reply.header("Content-Type").contains("application/json")
        && body.as_object().is_some_and(|map| {
            map.len() == 1
                && map
                    .get("error")
                    .and_then(Value::as_str)
                    .is_some_and(|text| !text.is_empty())
        })
}

// ── Ids and query values ─────────────────────────────────────────────────────

#[test]
fn given_an_admin_when_a_maintenance_window_id_is_not_numeric_then_it_is_a_400_with_a_json_error_never_a_500() {
    // GIVEN an admin session
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN a route with a numeric path id gets "abc"
    let res = delete(&fx, "/api/maintenance-windows/abc");

    // THEN it answers 400 with a JSON error
    assert_eq!(res.status, 400);
    assert!(is_error_body(&res));
}

#[test]
fn given_an_admin_and_an_agent_when_a_query_value_is_malformed_then_it_is_a_400_not_an_exception() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent("a1");

    // WHEN limit or days is malformed or zero
    // THEN each is a 400 with a JSON error
    for url in [
        "/api/metrics/a1?limit=abc",
        "/api/metrics/a1?limit=0",
        "/api/agents/a1/history?limit=x",
        "/api/agents/a1/log-matches?limit=abc",
        "/api/metrics/a1/series?points=0",
        "/api/metrics/a1/series?since=yesterday",
        "/api/metrics/a1/series?since=-1",
        "/api/metrics/a1/series?since=",
        "/api/metrics/a1/series?until=9999999999999999",
        "/api/metrics/a1/series?since=2000&until=1000",
        "/api/metrics/a1/series?since=1000&until=1000",
        "/api/metrics/a1/series?since=0&until=31622400001",
        "/api/uptime/a1?days=abc",
        "/api/uptime/a1?days=0",
    ] {
        let res = get(&fx, url);
        assert_eq!(res.status, 400, "{url}");
        assert!(is_error_body(&res), "{url}");
    }
}

// ── Unknown ids ──────────────────────────────────────────────────────────────

#[test]
fn given_an_admin_and_no_agents_when_agent_routes_get_an_unknown_agent_id_then_each_is_a_404_with_a_json_error() {
    // GIVEN an admin session and no agents
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN agent routes are used with an unknown agent id
    let mut results = Vec::new();
    for action in ["pause", "resume", "restart_collectors", "disconnect", "get_status"] {
        results.push(post(&fx, &format!("/api/agents/ghost/{action}"), &json!({})));
    }
    results.push(post(&fx, "/api/agents/ghost/command", &json!({ "command_type": 4 })));
    results.push(post(
        &fx,
        "/api/agents/ghost/set_interval",
        &json!({ "interval_seconds": 30 }),
    ));
    results.push(post(
        &fx,
        "/api/agents/ghost/set_process_limit",
        &json!({ "limit": 10 }),
    ));
    results.push(post(&fx, "/api/agents/ghost/maintenance", &json!({})));
    results.push(post(
        &fx,
        "/api/agents/ghost/description",
        &json!({ "description": "x" }),
    ));
    results.push(post(&fx, "/api/agents/ghost/runbook", &json!({ "markdown": "x" })));
    results.push(post(&fx, "/api/agents/ghost/approve", &json!({})));
    results.push(post(&fx, "/api/agents/ghost/reject", &json!({})));
    results.push(delete(&fx, "/api/agents/ghost"));
    results.push(get(&fx, "/api/agents/ghost/history"));
    results.push(get(&fx, "/api/agents/ghost/log-matches"));
    results.push(get(&fx, "/api/metrics/ghost"));
    results.push(get(&fx, "/api/uptime/ghost"));

    // THEN each answers 404 with a JSON error
    for (index, res) in results.iter().enumerate() {
        assert_eq!(res.status, 404, "route #{index}");
        assert!(is_error_body(res), "route #{index}");
    }
}

#[test]
fn given_an_admin_when_an_unknown_maintenance_window_is_deleted_then_it_is_a_404_with_a_json_error() {
    // GIVEN an admin session and no windows
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN a window id that does not exist is deleted
    let res = delete(&fx, "/api/maintenance-windows/12345");

    // THEN it answers 404 with a JSON error
    assert_eq!(res.status, 404);
    assert!(is_error_body(&res));
}

#[test]
fn given_an_admin_when_a_maintenance_window_body_references_an_unknown_agent_then_it_is_a_404_with_a_json_error() {
    // GIVEN an admin session and no agents
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN a window body names an agent that does not exist
    let until = now_ms() + 3_600_000;
    let res = post(
        &fx,
        "/api/maintenance-windows",
        &json!({ "agent_id": "ghost", "start_ms": now_ms(), "end_ms": until }),
    );

    // THEN it answers 404 with a JSON error
    assert_eq!(res.status, 404);
    assert!(is_error_body(&res));
}

// ── The same limits on every endpoint ────────────────────────────────────────

#[test]
fn given_an_admin_and_an_agent_when_a_reason_is_too_long_on_maintenance_or_a_window_then_both_are_400() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent("a1");
    let until = now_ms() + 3_600_000;
    let too_long = "r".repeat(1025);

    // WHEN an oversized reason is sent to maintenance and to a window
    // THEN both are rejected
    assert_eq!(
        post(&fx, "/api/agents/a1/maintenance", &json!({ "reason": too_long })).status,
        400
    );
    assert_eq!(
        post(
            &fx,
            "/api/maintenance-windows",
            &json!({ "agent_id": "a1", "start_ms": now_ms(), "end_ms": until, "reason": too_long })
        )
        .status,
        400
    );
}

#[test]
fn given_an_admin_and_an_agent_when_a_maintenance_reason_is_at_the_limit_then_it_is_accepted() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent("a1");

    // WHEN a reason of exactly 1024 bytes is sent
    let res = post(
        &fx,
        "/api/agents/a1/maintenance",
        &json!({ "reason": "r".repeat(1024) }),
    );

    // THEN it is accepted
    assert_eq!(res.status, 200);
}

#[test]
fn given_an_admin_and_an_agent_when_maintenance_or_window_timestamps_are_not_sane_then_each_is_a_400() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent("a1");
    let until = now_ms() + 3_600_000;

    // WHEN timestamps are negative or beyond the year 2100
    // THEN each is a 400
    assert_eq!(
        post(&fx, "/api/agents/a1/maintenance", &json!({ "until_ms": -5 })).status,
        400
    );
    assert_eq!(
        post(
            &fx,
            "/api/maintenance-windows",
            &json!({ "agent_id": "a1", "start_ms": -1, "end_ms": until })
        )
        .status,
        400
    );
    assert_eq!(
        post(
            &fx,
            "/api/maintenance-windows",
            &json!({ "agent_id": "a1", "start_ms": 1, "end_ms": 9_000_000_000_000_000_i64 })
        )
        .status,
        400
    );
}

#[test]
fn given_an_admin_and_an_agent_when_collection_intervals_and_process_limits_exceed_their_upper_bounds_then_each_is_a_400()
 {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent("a1");

    // WHEN the interval or process limit is above its maximum, or at it
    // THEN the excess is a 400 and the maximum is accepted
    assert_eq!(
        post(&fx, "/api/agents/a1/set_interval", &json!({ "interval_seconds": 3601 })).status,
        400
    );
    assert_eq!(
        post(&fx, "/api/agents/a1/set_interval", &json!({ "interval_seconds": 3600 })).status,
        200
    );
    assert_eq!(
        post(&fx, "/api/agents/a1/set_process_limit", &json!({ "limit": 1001 })).status,
        400
    );
}

#[test]
fn given_an_admin_and_an_agent_when_a_collector_runbook_is_over_65536_bytes_then_it_is_rejected_not_truncated() {
    // GIVEN an admin session and an agent
    let fx = admin_with_agent("a1");

    // WHEN a collector save carries a runbook of 65537 bytes
    let rec = fx.store.get_agent("a1").unwrap().unwrap();
    let body = json!({
        "collection_interval": 30,
        "process_limit": 25,
        "collector_config": rec.collector_config.to_json(),
        "runbook_markdown": "m".repeat(65537),
    });
    let res = post(&fx, "/api/agents/a1/collector_config", &body);

    // THEN it is a 400
    assert_eq!(res.status, 400);
}

// ── Metrics ──────────────────────────────────────────────────────────────────

/// Two agents, one of which has a corrupt latest metrics row.
fn corrupt_metrics_world() -> ApiFixture {
    let mut fx = ApiFixture::new();
    fx.store.upsert_agent(&online_agent("good")).unwrap();
    fx.store.upsert_agent(&online_agent("bad")).unwrap();
    let metrics = SystemMetrics {
        hostname: "good-host".to_string(),
        ..SystemMetrics::default()
    };
    fx.store
        .insert_metrics(&MetricsRow {
            agent_id: "good".to_string(),
            timestamp_ms: now_ms(),
            metrics_cbor: thewatcher::proto::pack(&metrics),
        })
        .unwrap();
    fx.store
        .insert_metrics(&MetricsRow {
            agent_id: "bad".to_string(),
            timestamp_ms: now_ms(),
            metrics_cbor: vec![0xff, 0x00, 0x13, 0x37],
        })
        .unwrap();
    sign_in_default_admin(&mut fx);
    fx
}

#[test]
fn given_a_corrupt_latest_metrics_row_when_all_latest_metrics_are_requested_then_the_response_carries_the_readable_agent_only()
 {
    // GIVEN two agents, one of which has a corrupt latest metrics row
    let fx = corrupt_metrics_world();

    // WHEN all latest metrics are requested
    let res = get(&fx, "/api/metrics");

    // THEN the response is 200 and carries the readable agent only
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body.as_array().unwrap().len(), 1);
    assert_eq!(body[0]["agent_id"], "good");
}

#[test]
fn given_a_corrupt_latest_metrics_row_when_the_corrupt_agents_history_is_requested_then_it_is_200_with_the_row_skipped()
{
    // GIVEN two agents, one of which has a corrupt latest metrics row
    let fx = corrupt_metrics_world();

    // WHEN the history of the corrupt agent is requested
    let res = get(&fx, "/api/metrics/bad");

    // THEN the response is 200 with the unreadable row skipped
    assert_eq!(res.status, 200);
    assert_eq!(res.json(), json!([]));
}

// ── Metric history ───────────────────────────────────────────────────────────

#[test]
fn given_an_agents_history_when_its_series_are_requested_then_each_monitored_thing_has_points_and_a_summary() {
    // GIVEN an agent with readings a minute apart, one of them unreadable
    let fx = admin_with_agent("graphed");
    for (minute, usage_percent) in [(1, 10.0), (2, 20.0), (3, 60.5)] {
        let mut metrics = SystemMetrics::default();
        metrics.cpu.usage_percent = usage_percent;
        metrics.logins.available = true;
        fx.store
            .insert_metrics(&MetricsRow {
                agent_id: "graphed".to_string(),
                timestamp_ms: minute * 60_000,
                metrics_cbor: thewatcher::proto::pack(&metrics),
            })
            .unwrap();
    }
    fx.store
        .insert_metrics(&MetricsRow {
            agent_id: "graphed".to_string(),
            timestamp_ms: 4 * 60_000,
            metrics_cbor: vec![0xff, 0x00],
        })
        .unwrap();

    // WHEN ten minutes of it are requested in ten points
    let res = get(&fx, "/api/metrics/graphed/series?since=0&until=600000&points=10");

    // THEN the readable readings are the points
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body["agent_id"], "graphed");
    assert_eq!((&body["since"], &body["until"]), (&json!(0), &json!(600_000)));
    assert_eq!((&body["bucket_ms"], &body["sample_ms"]), (&json!(66_667), &json!(29)));
    assert_eq!(body["samples"], 3);
    assert_eq!(
        (&body["first_sample"], &body["last_sample"]),
        (&json!(60_000), &json!(180_000))
    );
    assert_eq!(body["times"], json!([60_000, 120_000, 180_000]));
    let series = body["series"].as_array().unwrap();
    let measures: Vec<&str> = series.iter().map(|one| one["measure"].as_str().unwrap()).collect();
    assert_eq!(measures, ["cpu", "memory", "logins"]);
    assert_eq!(series[0]["unit"], "percent");
    assert_eq!(series[0]["max"], json!([10.0, 20.0, 60.5]));
    assert_eq!(
        series[0]["summary"],
        json!({ "avg": 30.167, "min": 10.0, "max": 60.5, "p95": 60.5, "last": 60.5 })
    );
}

#[test]
fn given_a_stored_interval_of_zero_when_series_are_requested_then_they_say_the_default_sent_to_the_agent() {
    // GIVEN an agent whose stored collection interval is 0
    let mut fx = ApiFixture::new();
    let mut agent = online_agent("hasty");
    agent.collection_interval = 0;
    fx.store.upsert_agent(&agent).unwrap();
    sign_in_default_admin(&mut fx);

    // WHEN an hour of its history is requested
    let res = get(&fx, "/api/metrics/hasty/series?since=0&until=3600000");

    // THEN the interval is the default, longer than the time per reading used: none are left out
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(body["collection_interval"], 30);
    assert!(body["sample_ms"].as_i64().unwrap() <= 30_000);
}

#[test]
fn given_a_process_looked_for_since_the_second_reading_when_its_series_is_requested_then_the_first_has_none() {
    // GIVEN three readings without nginx, of which the first did not look for it
    let mut fx = ApiFixture::new();
    let mut agent = online_agent("watching");
    agent.collector_config.processes = vec![ProcessWatchConfig {
        name: "nginx".to_string(),
        ..ProcessWatchConfig::default()
    }];
    fx.store.upsert_agent(&agent).unwrap();
    sign_in_default_admin(&mut fx);
    for minute in 1..=3 {
        fx.store
            .insert_metrics(&MetricsRow {
                agent_id: "watching".to_string(),
                timestamp_ms: minute * 60_000,
                metrics_cbor: thewatcher::proto::pack(&SystemMetrics {
                    watched_processes: if minute == 1 { vec![] } else { vec!["nginx".to_string()] },
                    ..SystemMetrics::default()
                }),
            })
            .unwrap();
    }

    // WHEN its history is requested
    let res = get(&fx, "/api/metrics/watching/series?since=0&until=600000&points=20");

    // THEN it was missing only once it was looked for
    let body = res.json();
    let process = body["series"]
        .as_array()
        .unwrap()
        .iter()
        .find(|series| series["measure"] == "process")
        .expect("a process series");
    assert_eq!(process["item"], "nginx");
    assert_eq!(process["avg"], json!([null, 0.0, 0.0]));
}

#[test]
fn given_an_agent_without_readings_when_its_series_are_requested_then_the_last_day_is_empty() {
    // GIVEN an agent that never reported
    let fx = admin_with_agent("silent");

    // WHEN its series are requested without a window
    let res = get(&fx, "/api/metrics/silent/series");

    // THEN the window is the last 24 hours, and holds nothing
    assert_eq!(res.status, 200);
    let body = res.json();
    assert_eq!(
        body["until"].as_i64().unwrap() - body["since"].as_i64().unwrap(),
        86_400_000
    );
    assert_eq!((&body["samples"], &body["first_sample"]), (&json!(0), &json!(null)));
    assert_eq!((&body["times"], &body["series"]), (&json!([]), &json!([])));
}

// ── Deleting an agent leaves nothing behind ──────────────────────────────────

#[test]
fn given_an_agent_with_a_silence_a_window_and_a_runbook_when_it_is_deleted_and_enrols_again_then_it_inherits_nothing() {
    // GIVEN an agent with a silence, a maintenance window and an agent runbook
    let fx = admin_with_agent("again");
    let until = now_ms() + 3_600_000;
    assert_eq!(
        post(&fx, "/api/silences", &json!({ "agent_id": "again", "until_ms": until })).status,
        200
    );
    assert_eq!(
        post(
            &fx,
            "/api/maintenance-windows",
            &json!({ "agent_id": "again", "start_ms": now_ms(), "end_ms": until })
        )
        .status,
        200
    );
    assert_eq!(
        post(
            &fx,
            "/api/runbooks",
            &json!({ "agent_id": "again", "indicator": "cpu", "status": "red", "url": "https://wiki.example.com/rb" })
        )
        .status,
        201
    );

    // WHEN the agent is deleted and later enrols again with the same id
    assert_eq!(delete(&fx, "/api/agents/again").status, 200);
    fx.store.upsert_agent(&online_agent("again")).unwrap();

    // THEN it is not silenced, in maintenance or given the old runbook
    assert!(!fx.store.is_silenced("again", "cpu", now_ms()).unwrap());
    assert!(fx.store.active_maintenance_windows(now_ms()).unwrap().is_empty());
    assert!(fx.store.get_runbook("again", "cpu", "red").unwrap().is_none());
}

// ── Commands ─────────────────────────────────────────────────────────────────

/// An admin session and an approved agent that is offline.
fn offline_world() -> ApiFixture {
    let mut fx = ApiFixture::new();
    let mut offline = online_agent("off1");
    offline.connected = false;
    fx.store.upsert_agent(&offline).unwrap();
    // Reachability is decided by the connectivity check; the agent is not reachable.
    fx.agents_reachable.store(false, std::sync::atomic::Ordering::SeqCst);
    sign_in_default_admin(&mut fx);
    fx
}

#[test]
fn given_an_offline_agent_when_a_command_interval_or_process_limit_body_is_malformed_or_invalid_then_each_route_answers_400_not_409()
 {
    // GIVEN an approved agent that is offline
    let fx = offline_world();

    // WHEN a command, interval or process limit request has a malformed or invalid body
    // THEN each route answers 400, not 409
    for route in ["command", "set_interval", "set_process_limit"] {
        let path = format!("/api/agents/off1/{route}");
        // Not JSON at all.
        assert_eq!(
            post_raw(&fx, &path, "application/json", "{not json").status,
            400,
            "{route} text"
        );
        // Valid JSON, required key missing.
        assert_eq!(post(&fx, &path, &json!({})).status, 400, "{route} empty");
    }
    // Out of range or unknown values.
    assert_eq!(
        post(&fx, "/api/agents/off1/command", &json!({ "command_type": 250 })).status,
        400
    );
    assert_eq!(
        post(
            &fx,
            "/api/agents/off1/set_interval",
            &json!({ "interval_seconds": 3601 })
        )
        .status,
        400
    );
    assert_eq!(
        post(&fx, "/api/agents/off1/set_process_limit", &json!({ "limit": 1001 })).status,
        400
    );
}

#[test]
fn given_an_offline_agent_when_the_bodies_are_valid_then_each_route_still_answers_409_and_nothing_is_queued() {
    // GIVEN an approved agent that is offline
    let fx = offline_world();

    // WHEN the bodies are valid (command_type 6 is GET_STATUS)
    let command = post(&fx, "/api/agents/off1/command", &json!({ "command_type": 6 }));
    let interval = post(&fx, "/api/agents/off1/set_interval", &json!({ "interval_seconds": 30 }));
    let limit = post(&fx, "/api/agents/off1/set_process_limit", &json!({ "limit": 50 }));

    // THEN each route still answers 409 and nothing is queued
    assert_eq!(command.status, 409);
    assert_eq!(interval.status, 409);
    assert_eq!(limit.status, 409);
    assert!(queued(&fx).is_empty());
}

#[test]
fn given_an_online_agent_when_command_type_is_wrapped_negative_or_not_an_integer_then_each_is_400_and_nothing_is_queued()
 {
    // GIVEN an online agent
    let fx = admin_with_agent("on1");
    let status_of = |value: Value| post(&fx, "/api/agents/on1/command", &json!({ "command_type": value })).status;

    // WHEN command_type is 256 plus a valid type, negative, or not an integer
    // THEN each is 400 and nothing is queued
    assert_eq!(status_of(json!(262)), 400); // 256 + 6 would wrap to GET_STATUS
    assert_eq!(status_of(json!(-255)), 400); // would wrap to 1
    assert_eq!(status_of(json!(6.5)), 400);
    assert_eq!(status_of(json!("6")), 400);
    assert_eq!(status_of(json!(true)), 400);
    assert_eq!(status_of(Value::Null), 400);
    assert!(queued(&fx).is_empty());
}

#[test]
fn given_an_online_agent_when_command_type_is_a_valid_type_then_it_is_queued() {
    // GIVEN an online agent
    let fx = admin_with_agent("on1");

    // WHEN command_type is a valid type
    let res = post(&fx, "/api/agents/on1/command", &json!({ "command_type": 6 }));

    // THEN it is queued
    assert_eq!(res.status, 200);
    let commands = queued(&fx);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].agent_id, "on1");
    assert_eq!(commands[0].cmd.command_type, 6); // GET_STATUS
    assert_eq!(res.json()["command_id"], commands[0].cmd.command_id.as_str());
}

/// An online and an offline agent, an admin session.
fn args_world() -> ApiFixture {
    let mut fx = ApiFixture::new();
    fx.store.upsert_agent(&online_agent("on1")).unwrap();
    let mut offline = online_agent("off1");
    offline.connected = false;
    fx.store.upsert_agent(&offline).unwrap();
    // Reachable only when stored as connected, like a server with persisted flags.
    let store = Arc::clone(&fx.store);
    fx.api
        .set_connectivity_check(move |id| store.get_agent(id).ok().flatten().is_some_and(|agent| agent.connected));
    sign_in_default_admin(&mut fx);
    fx
}

fn post_args(fx: &ApiFixture, agent: &str, args: Value) -> u16 {
    post(
        fx,
        &format!("/api/agents/{agent}/command"),
        &json!({ "command_type": 6, "args": args }),
    )
    .status
}

#[test]
fn given_an_online_and_an_offline_agent_when_args_are_fractional_out_of_range_non_numeric_or_oversized_then_each_is_400_for_both()
 {
    // GIVEN an online and an offline agent
    let fx = args_world();

    // WHEN an element is fractional, out of range, non numeric or the payload oversized
    // THEN it is 400 for both agents
    for agent in ["on1", "off1"] {
        assert_eq!(post_args(&fx, agent, json!([1.5])), 400);
        assert_eq!(post_args(&fx, agent, json!([256])), 400);
        assert_eq!(post_args(&fx, agent, json!([-1])), 400);
        assert_eq!(post_args(&fx, agent, json!(["1"])), 400);
        assert_eq!(post_args(&fx, agent, json!([true])), 400);
        assert_eq!(post_args(&fx, agent, json!("abc")), 400);
        assert_eq!(post_args(&fx, agent, json!(vec![1; 4097])), 400);
    }
}

#[test]
fn given_an_online_and_an_offline_agent_when_args_are_omitted_empty_or_maximum_size_then_they_are_valid() {
    // GIVEN an online and an offline agent
    let fx = args_world();

    // WHEN args are omitted, empty or of maximum size
    // THEN they are valid (and the offline agent still answers 409)
    assert_eq!(post_args(&fx, "on1", json!([])), 200);
    assert_eq!(post_args(&fx, "on1", json!(vec![255; 4096])), 200);
    assert_eq!(
        post(&fx, "/api/agents/on1/command", &json!({ "command_type": 6 })).status,
        200
    );
    assert_eq!(post_args(&fx, "off1", json!([])), 409);
}

// ── Integers ─────────────────────────────────────────────────────────────────

#[test]
fn given_an_admin_and_an_agent_when_interval_process_limit_or_collector_fields_are_not_integers_then_each_is_400() {
    // GIVEN an admin session and an online agent
    let fx = admin_with_agent("a1");
    let config = CollectorConfig::default().to_json();

    // WHEN interval, process limit and collector config fields are fractional
    // THEN each is 400
    assert_eq!(
        post(&fx, "/api/agents/a1/set_interval", &json!({ "interval_seconds": 30.5 })).status,
        400
    );
    assert_eq!(
        post(&fx, "/api/agents/a1/set_process_limit", &json!({ "limit": 50.5 })).status,
        400
    );
    assert_eq!(
        post(
            &fx,
            "/api/agents/a1/collector_config",
            &json!({ "collection_interval": 30.5, "process_limit": 50, "collector_config": config })
        )
        .status,
        400
    );
    assert_eq!(
        post(
            &fx,
            "/api/agents/a1/collector_config",
            &json!({
                "collection_interval": 30,
                "heartbeat_interval": 10.5,
                "process_limit": 50,
                "collector_config": config,
            })
        )
        .status,
        400
    );
}

#[test]
fn given_an_admin_and_an_agent_when_until_ms_is_fractional_then_it_never_becomes_the_until_resumed_sentinel() {
    // GIVEN an admin session and an online agent
    let fx = admin_with_agent("a1");

    // WHEN a fractional until_ms is sent to maintenance
    let fractional = post(&fx, "/api/agents/a1/maintenance", &json!({ "until_ms": 0.5 }));

    // THEN it is 400 and the agent is not in maintenance; a real 0 is accepted
    assert_eq!(fractional.status, 400);
    assert!(!fx.store.get_agent("a1").unwrap().unwrap().maintenance);
    assert_eq!(
        post(&fx, "/api/agents/a1/maintenance", &json!({ "until_ms": 0 })).status,
        200
    );
}

#[test]
fn given_an_admin_and_an_agent_when_a_window_start_is_fractional_then_it_is_400() {
    // GIVEN an admin session and an online agent
    let fx = admin_with_agent("a1");
    let until = now_ms() + 3_600_000;

    // WHEN a maintenance window time is not an integer
    let res = post(
        &fx,
        "/api/maintenance-windows",
        &json!({ "agent_id": "a1", "start_ms": now_ms() as f64 + 0.5, "end_ms": until }),
    );

    // THEN it is 400
    assert_eq!(res.status, 400);
}

// ── Content types ────────────────────────────────────────────────────────────

#[test]
fn given_an_online_agent_when_a_body_is_posted_as_text_plain_then_commands_and_maintenance_are_415() {
    // GIVEN an admin session and an online agent
    let fx = admin_with_agent("a1");

    // WHEN bodies are posted as text/plain
    let as_text = |path: &str, body: Value| post_raw(&fx, path, "text/plain", &body.to_string()).status;

    // THEN set_interval, set_process_limit, command and maintenance are 415
    assert_eq!(
        as_text("/api/agents/a1/set_interval", json!({ "interval_seconds": 30 })),
        415
    );
    assert_eq!(as_text("/api/agents/a1/set_process_limit", json!({ "limit": 50 })), 415);
    assert_eq!(as_text("/api/agents/a1/command", json!({ "command_type": 6 })), 415);
    assert_eq!(as_text("/api/agents/a1/maintenance", json!({ "reason": "x" })), 415);
}

#[test]
fn given_an_online_agent_when_maintenance_is_posted_with_an_empty_body_then_it_is_accepted() {
    // GIVEN an admin session and an online agent
    let fx = admin_with_agent("a1");

    // WHEN a route that takes no body gets an empty one
    let res = post_raw(&fx, "/api/agents/a1/maintenance", "application/json", "");

    // THEN it is accepted
    assert_eq!(res.status, 200);
}

// ── Storage faults ───────────────────────────────────────────────────────────

#[test]
fn given_a_file_database_whose_silences_table_is_gone_when_an_agent_is_deleted_then_it_is_a_500_and_its_zap_key_is_kept()
 {
    // GIVEN an API on a file database with an enrolled agent whose key is registered
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fault2.db").to_string_lossy().into_owned();
    let store = make_store("sqlite", &path, &crate::support::initial_admin_password).unwrap();
    let key = "a".repeat(40);
    store.upsert_agent(&stored_agent("keyed", &key, true)).unwrap();
    let mut fx = ApiFixture::with_store(store, |_| {});
    fx.zap.add_key(&key, "keyed");
    sign_in_default_admin(&mut fx);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE silences;")
        .unwrap();

    // WHEN deleting the agent fails in the store
    let res = delete(&fx, "/api/agents/keyed");

    // THEN the answer is 500 and the key is still registered
    assert_eq!(res.status, 500);
    assert_eq!(res.json(), json!({ "error": "internal error" }));
    assert!(fx.zap.has_key(&key));
}

#[test]
fn given_a_file_database_whose_sessions_table_is_gone_when_a_correct_login_is_posted_then_it_is_a_generic_500_and_malformed_json_is_still_400()
 {
    // GIVEN an API on a file database whose sessions table is gone
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("fault3.db").to_string_lossy().into_owned();
    let store = make_store("sqlite", &path, &crate::support::initial_admin_password).unwrap();
    let fx = ApiFixture::with_store(store, |_| {});
    fx.use_admin_password();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE sessions;")
        .unwrap();

    // WHEN a correct login is posted, and a malformed one
    let login = post(
        &fx,
        "/api/login",
        &json!({ "login": "thewatcher", "password": ADMIN_PASSWORD }),
    );
    let malformed = post_raw(&fx, "/api/login", "application/json", "{not json");

    // THEN the login is a generic 500 and the malformed body is still 400
    assert_eq!(login.status, 500);
    assert_eq!(login.json(), json!({ "error": "internal error" }));
    assert_eq!(malformed.status, 400);
}

// ── Users, groups and bulk bodies ────────────────────────────────────────────

fn put(fx: &ApiFixture, path: &str, body: &Value) -> support::api::HttpReply {
    fx.client
        .put_json(path, &[], &body.to_string())
        .expect("the server answers")
}

#[test]
fn given_an_existing_user_when_it_is_created_again_then_it_is_a_409_with_a_json_error() {
    // GIVEN an existing user
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);
    let user_body = json!({ "login": "dup@example.com", "password": "a-long-enough-password" });
    assert_eq!(post(&fx, "/api/users", &user_body).status, 200);

    // WHEN it is created again, and again with the login in another case
    let user = post(&fx, "/api/users", &user_body);
    let shouting = post(
        &fx,
        "/api/users",
        &json!({ "login": "DUP@Example.com", "password": "a-long-enough-password" }),
    );

    // THEN each conflicts with a JSON error (logins are unique whatever their case)
    assert_eq!(user.status, 409);
    assert!(is_error_body(&user));
    assert_eq!(shouting.status, 409);
    assert!(is_error_body(&shouting));
}

#[test]
fn given_an_admin_when_a_user_path_id_is_malformed_then_every_user_route_answers_400_with_a_json_error_never_a_500() {
    // GIVEN an admin session
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN every user route that takes a numeric path id gets "abc"
    let results = [
        put(&fx, "/api/users/abc/disable", &json!({})),
        put(&fx, "/api/users/abc/enable", &json!({})),
        delete(&fx, "/api/users/abc"),
        put(&fx, "/api/users/abc/password", &json!({ "password": "x" })),
    ];

    // THEN each answers 400 with a JSON error
    for res in &results {
        assert_eq!(res.status, 400);
        assert!(is_error_body(res));
    }
}

#[test]
fn given_an_admin_and_no_other_users_when_a_path_names_an_unknown_user_or_group_then_each_is_a_404_with_a_json_error() {
    // GIVEN an admin session and no user 12345 or group 777
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);
    let admin_id = fx.store.get_user_by_login("thewatcher").unwrap().unwrap().user_id;

    // WHEN enabling and setting a password for an unknown user, and changing the members of an unknown group
    // or adding an unknown user to a group
    let group = fx.store.list_groups(support::api::GLOBAL_TENANT_ID).unwrap()[0].group_id;
    let results = [
        put(&fx, "/api/users/12345/enable", &json!({})),
        put(
            &fx,
            "/api/users/12345/password",
            &json!({ "password": "a-long-enough-password" }),
        ),
        post(&fx, "/api/groups/777/members", &json!({ "user_id": admin_id })),
        post(
            &fx,
            &format!("/api/groups/{group}/members"),
            &json!({ "user_id": 12345 }),
        ),
        delete(&fx, &format!("/api/groups/777/members/{admin_id}")),
    ];

    // THEN each answers 404 with a JSON error
    for (index, res) in results.iter().enumerate() {
        assert_eq!(res.status, 404, "route #{index}");
        assert!(is_error_body(res), "route #{index}");
    }
}

#[test]
fn given_an_admin_when_a_new_users_group_is_not_one_of_the_three_names_then_it_is_a_400_and_no_user_is_created() {
    // GIVEN an admin session
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN a user is created in a group that is not viewer, operator or admin, or whose name is not text
    let unknown = post(
        &fx,
        "/api/users",
        &json!({ "login": "bob@example.com", "password": "a-long-enough-password", "group": "superuser" }),
    );
    let number = post(
        &fx,
        "/api/users",
        &json!({ "login": "bob@example.com", "password": "a-long-enough-password", "group": 3 }),
    );

    // THEN both are 400 with a JSON error and nothing is stored
    assert_eq!(unknown.status, 400);
    assert!(is_error_body(&unknown));
    assert_eq!(number.status, 400);
    assert!(is_error_body(&number));
    assert!(fx.store.get_user_by_login("bob@example.com").unwrap().is_none());
}

#[test]
fn given_an_admin_when_a_new_users_login_is_not_an_email_address_then_it_is_a_400_and_no_user_is_created() {
    // GIVEN an admin session
    let mut fx = ApiFixture::new();
    sign_in_default_admin(&mut fx);

    // WHEN a user is created with a login that is not an email address
    let res = post(
        &fx,
        "/api/users",
        &json!({ "login": "bob", "password": "a-long-enough-password" }),
    );

    // THEN it is 400 with a JSON error and nothing is stored
    assert_eq!(res.status, 400);
    assert!(is_error_body(&res));
    assert!(fx.store.get_user_by_login("bob").unwrap().is_none());
}

#[test]
fn given_an_admin_when_a_member_user_id_holds_a_fraction_then_adding_it_to_a_group_is_400_and_nothing_changes() {
    // GIVEN an admin session and a viewer of the global tenant
    let mut fx = ApiFixture::new();
    let viewer = fx.add_user("viewer@example.com", support::api::Level::Viewer);
    sign_in_default_admin(&mut fx);
    let operator_group = fx.group_id(support::api::GLOBAL_TENANT_ID, support::api::Level::Operator);

    // WHEN user_id holds the viewer's id plus 0.9, which a lax conversion makes that user
    #[allow(clippy::cast_precision_loss)]
    let fraction = viewer as f64 + 0.9;
    let res = post(
        &fx,
        &format!("/api/groups/{operator_group}/members"),
        &json!({ "user_id": fraction }),
    );

    // THEN it is 400 and the viewer stays in its one group
    assert_eq!(res.status, 400);
    assert!(is_error_body(&res));
    assert_eq!(
        fx.store.get_user_groups(viewer).unwrap(),
        vec![fx.group_id(support::api::GLOBAL_TENANT_ID, support::api::Level::Viewer)]
    );
}

store_scenarios! {
    given_a_store_when_a_tenant_is_created_twice_then_the_second_create_reports_the_name_taken(store) {
        // GIVEN a store
        // WHEN a tenant is created, and created again with the same name
        let first = store.create_tenant("Ops", 1).unwrap();
        let second = store.create_tenant("Ops", 2).unwrap();

        // THEN the first create returns the id and the second reports the name taken
        let first = first.expect("the first create inserts");
        assert!(second.is_none());
        assert_eq!(store.get_tenant(first).unwrap().expect("the tenant exists").name, "Ops");
    }
}

#[test]
fn given_pending_agents_when_approve_gets_a_body_that_is_not_a_json_object_then_it_is_ignored_and_each_is_approved() {
    // GIVEN an admin and one pending agent per body
    let mut fx = ApiFixture::new();
    let bodies = ["[]", "null", "\"x\"", "7"];
    for index in 0..bodies.len() {
        fx.store
            .upsert_agent(&stored_agent(&format!("p{index}"), &format!("p{index}-key"), false))
            .unwrap();
    }
    sign_in_default_admin(&mut fx);

    // WHEN approve gets a body that is not a JSON object (approval takes no body)
    for (index, body) in bodies.iter().enumerate() {
        let res = post_raw(&fx, &format!("/api/agents/p{index}/approve"), "application/json", body);

        // THEN it is ignored and the agent is approved
        assert_eq!(res.status, 200, "body: {body}");
        assert!(fx.store.get_agent(&format!("p{index}")).unwrap().unwrap().approved);
    }
}
