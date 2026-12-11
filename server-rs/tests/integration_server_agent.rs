//! A real agent enrolls, sends metrics, disconnects, and the server records
//! the lifecycle. Port of the first scenario of
//! `integration_tests/server_agent_integration_test.cpp`; the API-only
//! scenarios of that file are in `integration_server_api.rs`.

mod support;

use std::time::Duration;

use serde_json::Value;
use support::api::now_ms;
use support::enrollment_client::{enroll, make_enroll_request};
use support::server_fixture::{
    ServerFixture, ServerFixtureOptions, find_agent, find_metrics, find_pending_agent, get_json, post_ok,
};
use support::timing::eventually;
use thewatcher::config::AgentConfig;
use thewatcher::crypto::generate_curve_keypair;
use thewatcher::stop::StopSource;
use thewatcher_agent::enrollment::EnrollTimings;
use thewatcher_agent::runtime::{Agent, AgentTimings};

/// How long a queued DISCONNECT is given to be recorded. It goes out on the
/// server loop's next pass, and the real agent, which collects metrics every
/// second, acknowledges it between collections: on a busy Windows runner that
/// took longer than 5 s (PR 215). `eventually` returns as soon as it holds.
const DISCONNECT_WAIT: Duration = Duration::from_secs(15);

/// Stops the agent before it is dropped (and so joined), even when an assertion fails.
struct AgentGuard(Agent);

impl Drop for AgentGuard {
    fn drop(&mut self) {
        self.0.stop();
    }
}

struct Lifecycle {
    fx: ServerFixture,
    agent_id: String,
    _agent: AgentGuard,
}

/// A server on isolated local endpoints with CURVE keys and a real agent that
/// enrolled, was approved through the API, and is connected.
fn approved_running_agent() -> Lifecycle {
    // GIVEN a server configured with isolated local endpoints and a real agent using generated CURVE keys
    let mut fx = ServerFixture::new(&ServerFixtureOptions::with_curve(true));
    let agent_keys = generate_curve_keypair().expect("agent keys");
    let agent_id = format!("integration-agent-{}", now_ms());
    let startup = fx.runner.startup.wait();
    assert!(startup.started, "{}", startup.message);
    assert_eq!(fx.runner.error(), None);
    // The agent connects to the endpoints the server actually bound.
    let agent_config = AgentConfig {
        agent_id: agent_id.clone(),
        agent_public_key: agent_keys.public_key_z85.clone(),
        agent_secret_key: agent_keys.secret_key_z85.clone(),
        server_address: fx.runner.server.router_endpoint().to_string(),
        enrollment_address: fx.runner.server.enrollment_endpoint().to_string(),
        collection_interval: 1,
        process_limit: 5,
        ..AgentConfig::default()
    };

    // WHEN the agent enrollment is approved through the server API
    assert!(fx.login(), "the default admin could not log in");
    assert!(eventually(
        || get_json(&fx.client, "/api/agents").is_some(),
        Duration::from_secs(5),
        Duration::from_millis(50)
    ));
    let pending = enroll(
        &agent_config.enrollment_address,
        &make_enroll_request(
            &agent_id,
            &agent_keys.public_key_z85,
            "integration-host",
            &fx.runner.enrollment_token(),
        ),
    )
    .expect("the server answers the enrollment");
    assert!(!pending.approved);
    assert_eq!(pending.message, "pending approval");
    assert!(eventually(
        || find_pending_agent(&fx.client, &agent_id)
            .is_some_and(|agent| agent["approved"] == false && agent["rejected"] == false),
        Duration::from_secs(5),
        Duration::from_millis(50)
    ));
    assert!(fx.approve(&agent_id));
    // A second enrollment request within 10 s is rate-limited, and the agent
    // asks again until it is answered; verify approval via the HTTP API and
    // let the CURVE handshake prove key exchange.
    assert!(eventually(
        || find_agent(&fx.client, &agent_id).is_some_and(|agent| agent["approved"] == true),
        Duration::from_secs(5),
        Duration::from_millis(50)
    ));

    let timings = AgentTimings {
        enrollment: EnrollTimings {
            poll_interval: Duration::from_secs(1),
            ..EnrollTimings::default()
        },
        ..AgentTimings::default()
    };
    let mut agent = Agent::new(agent_config, timings, StopSource::new()).expect("a valid agent config");
    agent.start().expect("the agent enrolls and connects");
    Lifecycle {
        fx,
        agent_id,
        _agent: AgentGuard(agent),
    }
}

fn wait_for_metrics(life: &Lifecycle) -> Value {
    let mut metrics = None;
    assert!(
        eventually(
            || {
                metrics = find_metrics(&life.fx.client, &life.agent_id);
                metrics.is_some()
            },
            Duration::from_secs(15),
            Duration::from_millis(200)
        ),
        "no metrics arrived"
    );
    metrics.expect("metrics")
}

#[test]
fn given_an_approved_real_agent_when_it_collects_then_the_server_stores_every_metrics_section() {
    let life = approved_running_agent();

    // THEN the server receives collector data
    let metrics = wait_for_metrics(&life);
    for key in [
        "cpu",
        "memory",
        "disks",
        "temperatures",
        "top_processes",
        "networks",
        "os_name",
        "os_version",
        "hostname",
        "platform",
        "uptime_seconds",
    ] {
        assert!(metrics.get(key).is_some(), "{key} is missing from {metrics}");
    }
    assert!(metrics["memory"]["total_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(!metrics["disks"].as_array().expect("disks").is_empty());
}

#[test]
fn given_an_approved_real_agent_when_it_has_delivered_metrics_then_the_server_marks_it_connected() {
    let life = approved_running_agent();
    wait_for_metrics(&life);

    assert!(eventually(
        || find_agent(&life.fx.client, &life.agent_id).is_some_and(|agent| agent["connected"] == true),
        Duration::from_secs(5),
        Duration::from_millis(100)
    ));
}

/// The agent after a DISCONNECT command was queued and it went away.
fn disconnected_agent() -> Lifecycle {
    let life = approved_running_agent();
    wait_for_metrics(&life);
    assert!(eventually(
        || find_agent(&life.fx.client, &life.agent_id).is_some_and(|agent| agent["connected"] == true),
        Duration::from_secs(5),
        Duration::from_millis(100)
    ));
    assert!(post_ok(
        &life.fx.client,
        &format!("/api/agents/{}/disconnect", life.agent_id)
    ));
    life
}

#[test]
fn given_a_connected_real_agent_when_a_disconnect_is_queued_then_the_server_records_the_agent_as_disconnected() {
    // GIVEN a connected real agent
    // WHEN a DISCONNECT is queued for it
    let life = disconnected_agent();

    // THEN the server records it as disconnected once the agent acknowledges it
    assert!(eventually(
        || find_agent(&life.fx.client, &life.agent_id).is_some_and(|agent| agent["connected"] == false),
        DISCONNECT_WAIT,
        Duration::from_millis(100)
    ));
}

#[test]
fn given_a_disconnected_real_agent_when_the_history_is_read_then_every_row_carries_the_required_fields() {
    let life = disconnected_agent();
    let path = format!("/api/agents/{}/history?limit=20", life.agent_id);

    // Status history is recorded as the agent transitions through states
    assert!(eventually(
        || get_json(&life.fx.client, &path)
            .is_some_and(|history| history.as_array().is_some_and(|rows| !rows.is_empty())),
        Duration::from_secs(5),
        Duration::from_millis(200)
    ));
    let history = get_json(&life.fx.client, &path).expect("the history");
    let rows = history.as_array().expect("an array");
    assert!(!rows.is_empty());

    // Each row must carry all required fields
    for row in rows {
        for key in [
            "id",
            "agent_id",
            "indicator",
            "old_status",
            "new_status",
            "message",
            "created_at",
        ] {
            assert!(row.get(key).is_some(), "{key} is missing from {row}");
        }
        assert_eq!(row["agent_id"], life.agent_id.as_str());
        assert!(row["created_at"].as_i64().unwrap_or(0) > 0);
    }
}

#[test]
fn given_a_disconnected_real_agent_when_the_history_is_read_with_limit_1_then_the_limit_is_respected() {
    let life = disconnected_agent();

    // The limit parameter is respected
    let limited = get_json(
        &life.fx.client,
        &format!("/api/agents/{}/history?limit=1", life.agent_id),
    )
    .expect("the history");
    assert!(limited.as_array().expect("an array").len() <= 1);
}
