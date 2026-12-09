//! Agent approval, the agent list and command admission seen through the API
//! (port of the agent scenarios of `server_tests/api_server_test.cpp`).
//!
//! - Approval must not bind a CURVE key that already belongs to another
//!   approved agent: ZAP maps each key to one agent_id, so a duplicate would
//!   rebind the key and cut the original agent off.
//! - `GET /api/agents` survives odd stored text and carries the status
//!   engine's latest status per indicator (#114, #147).
//! - Commands for agents that are not connected are refused (#54).

mod support;

use serde_json::{Value, json};
use support::api::ApiFixture;
use support::api_agents::{PersistedConnectivityApi, delete, get, post, queued, sign_in_default_admin, stored_agent};
use tempfile::TempDir;
use thewatcher::crypto::generate_curve_keypair;
use thewatcher_server::store::{StatusHistoryRow, make_store};

fn history(agent_id: &str, indicator: &str, old: &str, new: &str, message: &str, at: i64) -> StatusHistoryRow {
    StatusHistoryRow {
        id: 0,
        agent_id: agent_id.to_string(),
        indicator: indicator.to_string(),
        old_status: old.to_string(),
        new_status: new.to_string(),
        message: message.to_string(),
        created_at: at,
    }
}

/// An admin fixture with an approved agent and a pending agent that share one
/// CURVE key, and a pending agent with a key of its own.
struct KeyWorld {
    fx: ApiFixture,
    shared: String,
    unique: String,
}

fn key_world() -> KeyWorld {
    let shared = generate_curve_keypair().unwrap().public_key_z85;
    let unique = generate_curve_keypair().unwrap().public_key_z85;
    let mut fx = ApiFixture::new();
    fx.store
        .upsert_agent(&stored_agent("original-agent", &shared, true))
        .unwrap();
    fx.zap.add_key(&shared, "original-agent");
    fx.store
        .upsert_agent(&stored_agent("duplicate-agent", &shared, false))
        .unwrap();
    fx.store
        .upsert_agent(&stored_agent("unique-agent", &unique, false))
        .unwrap();
    sign_in_default_admin(&mut fx);
    KeyWorld { fx, shared, unique }
}

#[test]
fn given_an_approved_agent_holding_a_key_when_a_pending_agent_with_the_same_key_is_approved_then_it_is_409_and_nothing_is_rebound()
 {
    // GIVEN an approved agent and a pending agent stored with the same key
    let w = key_world();

    // WHEN an admin approves the agent with the duplicated key
    let res = post(
        &w.fx,
        "/api/agents/duplicate-agent/approve",
        &json!({ "group_ids": [] }),
    );

    // THEN the request is refused with 409 and nothing is rebound
    assert_eq!(res.status, 409);
    let duplicate = w.fx.store.get_agent("duplicate-agent").unwrap().unwrap();
    assert!(!duplicate.approved);
    assert_eq!(w.fx.zap.user_id_for_key(&w.shared), Some("original-agent".to_string()));
}

#[test]
fn given_an_approved_agent_holding_a_key_when_a_pending_agent_with_the_same_key_is_deleted_then_the_key_stays_bound() {
    // GIVEN an approved agent and a pending agent stored with the same key
    let w = key_world();

    // WHEN an admin deletes the pending duplicate
    let res = delete(&w.fx, "/api/agents/duplicate-agent");

    // THEN it is gone, and the approved agent keeps its key in ZAP
    assert_eq!(res.status, 200);
    assert!(w.fx.store.get_agent("duplicate-agent").unwrap().is_none());
    assert_eq!(w.fx.zap.user_id_for_key(&w.shared), Some("original-agent".to_string()));
}

#[test]
fn given_an_approved_agent_when_it_is_deleted_then_its_key_is_removed_from_zap() {
    // GIVEN an approved agent bound in ZAP
    let w = key_world();

    // WHEN an admin deletes it
    let res = delete(&w.fx, "/api/agents/original-agent");

    // THEN its key no longer authenticates anyone
    assert_eq!(res.status, 200);
    assert!(!w.fx.zap.has_key(&w.shared));
}

#[test]
fn given_a_pending_agent_whose_key_is_unused_when_it_is_approved_then_the_key_is_bound_to_that_agent() {
    // GIVEN a pending agent whose key no approved agent holds
    let w = key_world();

    // WHEN an admin approves it
    let res = post(&w.fx, "/api/agents/unique-agent/approve", &json!({ "group_ids": [] }));

    // THEN the approval succeeds and the key is bound to that agent
    assert_eq!(res.status, 200);
    assert_eq!(w.fx.zap.user_id_for_key(&w.unique), Some("unique-agent".to_string()));
}

#[test]
fn given_an_agent_hostname_with_invalid_utf8_when_the_agent_list_is_requested_then_it_is_200_with_the_bad_byte_replaced()
 {
    // GIVEN an approved agent whose stored hostname ends in a lone UTF-8 lead byte
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("bad-host.db").to_string_lossy().into_owned();
    let store = make_store("sqlite", &path, &crate::support::initial_admin_password).unwrap();
    store.upsert_agent(&stored_agent("bad-host-agent", "", true)).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE agents SET hostname = CAST(x'686f7374c3' AS TEXT) WHERE agent_id = 'bad-host-agent';",
            [],
        )
        .unwrap();
    let mut fx = ApiFixture::with_store(store, |_| {});
    sign_in_default_admin(&mut fx);

    // WHEN the agent list is requested
    let res = get(&fx, "/api/agents");

    // THEN it returns 200 with the bad byte replaced
    assert_eq!(res.status, 200);
    let agents = res.json();
    assert_eq!(agents.as_array().unwrap().len(), 1);
    assert_eq!(agents[0]["hostname"], "host\u{FFFD}");
}

#[test]
fn given_agents_with_status_history_when_the_agent_list_is_requested_then_each_lists_the_newest_status_of_every_indicator()
 {
    // GIVEN an agent whose cpu went green to red and whose disk went green to amber, and a quiet one
    let mut fx = ApiFixture::new();
    fx.store.upsert_agent(&stored_agent("a1", "", true)).unwrap();
    fx.store.upsert_agent(&stored_agent("quiet", "", true)).unwrap();
    fx.store
        .insert_status_history(&history("a1", "cpu", "grey", "green", "cpu ok", 1000))
        .unwrap();
    fx.store
        .insert_status_history(&history("a1", "cpu", "green", "red", "cpu high", 2000))
        .unwrap();
    fx.store
        .insert_status_history(&history("a1", "disk:/", "grey", "amber", "disk full", 1500))
        .unwrap();
    sign_in_default_admin(&mut fx);

    // WHEN the agent list is requested
    let res = get(&fx, "/api/agents");

    // THEN each agent lists the newest status of every indicator it has history for
    assert_eq!(res.status, 200);
    let agents = res.json();
    let agents = agents.as_array().unwrap();
    assert_eq!(agents.len(), 2);
    for item in agents {
        if item["agent_id"] == "a1" {
            assert_eq!(item["indicator_status"]["cpu"], "red");
            assert_eq!(item["indicator_status"]["disk:/"], "amber");
            assert_eq!(item["indicator_status"].as_object().unwrap().len(), 2);
        } else {
            // No evaluation yet: an empty object, not a missing field.
            assert_eq!(item["indicator_status"], Value::Object(serde_json::Map::new()));
        }
    }
}

#[test]
fn given_a_stable_indicator_with_one_old_row_and_250_newer_cpu_rows_when_the_agent_list_is_requested_then_disk_is_still_green()
 {
    // GIVEN an agent with one old disk:/ transition to green and 250 newer cpu transitions
    let mut fx = ApiFixture::new();
    fx.store.upsert_agent(&stored_agent("a1", "", true)).unwrap();
    fx.store
        .insert_status_history(&history("a1", "disk:/", "grey", "green", "disk ok", 1))
        .unwrap();
    for i in 0..250 {
        let high = i % 2 == 0;
        fx.store
            .insert_status_history(&history(
                "a1",
                "cpu",
                if high { "green" } else { "yellow" },
                if high { "yellow" } else { "green" },
                "cpu flaps",
                1000 + i,
            ))
            .unwrap();
    }
    sign_in_default_admin(&mut fx);

    // WHEN the agent list is requested
    let res = get(&fx, "/api/agents");

    // THEN disk:/ is still green and cpu has its newest status
    assert_eq!(res.status, 200);
    let agents = res.json();
    assert_eq!(agents.as_array().unwrap().len(), 1);
    assert_eq!(agents[0]["indicator_status"]["disk:/"], "green");
    // i=249 is odd: yellow -> green
    assert_eq!(agents[0]["indicator_status"]["cpu"], "green");
}

/// An offline and a connected agent on a server that relies on the persisted `connected` flag.
fn persisted_world() -> PersistedConnectivityApi {
    let w = PersistedConnectivityApi::new();
    let mut offline = stored_agent("agent-offline", "", true);
    offline.connected = false;
    w.store.upsert_agent(&offline).unwrap();
    let mut online = stored_agent("agent-online", "", true);
    online.connected = true;
    w.store.upsert_agent(&online).unwrap();
    w
}

#[test]
fn given_an_offline_agent_when_an_operator_sends_it_a_command_then_it_is_409_and_nothing_is_queued() {
    // GIVEN an approved agent that is offline and one that is connected
    let w = persisted_world();

    // WHEN an operator sends a command to the offline agent
    let res = w.post("/api/agents/agent-offline/restart_collectors", "");

    // THEN the API answers 409 and queues nothing
    assert_eq!(res.status, 409);
    assert!(w.api.drain_commands().is_empty());
}

#[test]
fn given_an_offline_agent_when_an_operator_pauses_it_then_it_is_refused_and_not_put_into_maintenance() {
    // GIVEN an approved agent that is offline
    let w = persisted_world();

    // WHEN an operator pauses it
    let res = w.post("/api/agents/agent-offline/pause", "");

    // THEN it is refused and the agent is not put into maintenance
    assert_eq!(res.status, 409);
    assert!(!w.store.get_agent("agent-offline").unwrap().unwrap().maintenance);
}

#[test]
fn given_a_connected_agent_when_an_operator_sends_it_a_command_then_the_command_is_queued_for_it() {
    // GIVEN an approved agent that is connected
    let w = persisted_world();

    // WHEN an operator sends it a command
    let res = w.post("/api/agents/agent-online/restart_collectors", "");

    // THEN the command is queued for it
    assert_eq!(res.status, 200);
    let commands = w.api.drain_commands();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].agent_id, "agent-online");
}

#[test]
fn given_an_agent_stored_as_connected_with_no_live_route_when_the_command_routes_are_used_then_all_are_409_and_nothing_changes()
 {
    // GIVEN an agent stored as connected but with no live route
    // (the server has no learned route for anyone)
    let mut fx = ApiFixture::configured(|api| api.set_connectivity_check(|_| false));
    let mut stale = stored_agent("agent-stale", "", true);
    stale.connected = true;
    stale.collection_interval = 30;
    stale.process_limit = 25;
    fx.store.upsert_agent(&stale).unwrap();
    sign_in_default_admin(&mut fx);

    // WHEN an operator uses the command, set_interval, set_process_limit and pause routes
    let command = post(&fx, "/api/agents/agent-stale/command", &json!({ "command_type": 6 }));
    let interval = post(
        &fx,
        "/api/agents/agent-stale/set_interval",
        &json!({ "interval_seconds": 10 }),
    );
    let limit = post(&fx, "/api/agents/agent-stale/set_process_limit", &json!({ "limit": 5 }));
    let pause = post(&fx, "/api/agents/agent-stale/pause", &json!({}));

    // THEN all are refused with 409, nothing is queued and the store is unchanged
    assert_eq!(command.status, 409);
    assert_eq!(interval.status, 409);
    assert_eq!(limit.status, 409);
    assert_eq!(pause.status, 409);
    assert!(queued(&fx).is_empty());
    let after = fx.store.get_agent("agent-stale").unwrap().unwrap();
    assert_eq!(after.collection_interval, 30);
    assert_eq!(after.process_limit, 25);
    assert!(!after.maintenance);
}

#[test]
fn given_an_agent_the_server_can_reach_when_an_operator_sets_its_interval_then_the_change_is_stored_and_queued() {
    // GIVEN an agent the server can reach
    let mut fx = ApiFixture::configured(|api| api.set_connectivity_check(|id| id == "agent-live"));
    let mut live = stored_agent("agent-live", "", true);
    live.connected = true;
    fx.store.upsert_agent(&live).unwrap();
    sign_in_default_admin(&mut fx);

    // WHEN an operator sets its interval
    let res = post(
        &fx,
        "/api/agents/agent-live/set_interval",
        &json!({ "interval_seconds": 10 }),
    );

    // THEN the change is stored and the command is queued
    assert_eq!(res.status, 200);
    assert_eq!(
        fx.store.get_agent("agent-live").unwrap().unwrap().collection_interval,
        10
    );
    assert_eq!(queued(&fx).len(), 1);
}
