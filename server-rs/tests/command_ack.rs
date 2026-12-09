//! apply_command_ack: which successful command ACKs change the stored agent.
//! Only DISCONNECT, PAUSE and RESUME confirm a state change; for every other
//! ACK, the agent row (connection and maintenance) must stay as it was. The
//! frame handler's own "inbound traffic means connected" update happens before
//! it and is not under test here. Port of `server_tests/command_ack_test.cpp`.

mod support;

use std::sync::Arc;

use support::engine::memory_store;
use thewatcher::commands::CommandType;
use thewatcher_server::alert_pipeline::AlertPipeline;
use thewatcher_server::command_ack::apply_command_ack;
use thewatcher_server::offline_alerts::OfflineAlerts;
use thewatcher_server::status_engine::StatusEngine;
use thewatcher_server::store::{AgentRecord, Store};

const ACK_TIME: i64 = 50_000;

struct Fixture {
    store: Arc<dyn Store>,
    offline: OfflineAlerts,
    engine: StatusEngine,
}

impl Fixture {
    fn new() -> Self {
        let store = memory_store();
        let pipeline = Arc::new(AlertPipeline::new(Arc::clone(&store)));
        Self {
            offline: OfflineAlerts::new(Arc::clone(&store), Arc::clone(&pipeline), 60)
                .expect("read the operator-disconnected agents"),
            engine: StatusEngine::with_pipeline(Arc::clone(&store), pipeline),
            store,
        }
    }

    fn add_agent(&self, id: &str, maintenance: bool, reason: &str, maintenance_until: i64) {
        self.store
            .upsert_agent(&AgentRecord {
                agent_id: id.to_string(),
                hostname: format!("{id}-host"),
                platform: "linux".to_string(),
                approved: true,
                connected: true,
                maintenance,
                maintenance_reason: reason.to_string(),
                maintenance_until,
                first_seen: 1,
                last_seen: 1000,
                ..AgentRecord::default()
            })
            .expect("insert an agent");
    }

    fn ack(&mut self, agent_id: &str, command_type: CommandType) {
        apply_command_ack(
            self.store.as_ref(),
            &mut self.offline,
            &mut self.engine,
            agent_id,
            command_type,
            ACK_TIME,
        )
        .expect("apply the ACK");
    }

    fn agent(&self, id: &str) -> AgentRecord {
        self.store.get_agent(id).expect("agent").expect("the agent exists")
    }
}

#[test]
fn given_an_agent_in_operator_maintenance_when_an_unrelated_command_is_acknowledged_then_maintenance_is_left_alone() {
    // GIVEN an agent in an operator maintenance window with a reason and an expiry
    for command_type in [
        CommandType::SetInterval,
        CommandType::SetProcessLimit,
        CommandType::RestartCollectors,
        CommandType::GetStatus,
    ] {
        let mut fixture = Fixture::new();
        fixture.add_agent("a1", true, "patching", 900_000);

        // WHEN a successful ACK for that command type is applied
        fixture.ack("a1", command_type);

        // THEN the agent is still in the same maintenance window and still connected
        let agent = fixture.agent("a1");
        assert!(agent.maintenance, "{command_type:?}");
        assert_eq!(agent.maintenance_reason, "patching", "{command_type:?}");
        assert_eq!(agent.maintenance_until, 900_000, "{command_type:?}");
        assert!(agent.connected, "{command_type:?}");
        assert!(!fixture.offline.is_operator_disconnected("a1"), "{command_type:?}");
    }
}

#[test]
fn given_a_connected_agent_not_in_maintenance_when_a_pause_ack_is_applied_then_it_is_in_command_maintenance_without_expiry()
 {
    // GIVEN a connected agent that is not in maintenance
    let mut fixture = Fixture::new();
    fixture.add_agent("a1", false, "", 0);

    // WHEN a successful PAUSE ACK is applied
    fixture.ack("a1", CommandType::Pause);

    // THEN the agent is in maintenance for the command, with no expiry, and still connected
    let agent = fixture.agent("a1");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "command");
    assert_eq!(agent.maintenance_until, 0);
    assert!(agent.connected);
    assert_eq!(agent.last_seen, ACK_TIME);
}

#[test]
fn given_an_agent_the_api_put_into_timed_maintenance_when_its_pause_ack_is_applied_then_the_operators_reason_and_expiry_are_kept()
 {
    // GIVEN a connected agent the API put into timed maintenance before sending PAUSE
    let mut fixture = Fixture::new();
    fixture.add_agent("a1", true, "kernel upgrade", 900_000);

    // WHEN the agent's successful PAUSE ACK is applied
    fixture.ack("a1", CommandType::Pause);

    // THEN the agent is still in maintenance with the operator's reason and expiry, and still connected
    let agent = fixture.agent("a1");
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "kernel upgrade");
    assert_eq!(agent.maintenance_until, 900_000);
    assert!(agent.connected);
    assert_eq!(agent.last_seen, ACK_TIME);
}

#[test]
fn given_a_connected_agent_paused_by_a_command_when_a_resume_ack_is_applied_then_maintenance_ends_and_it_stays_connected()
 {
    // GIVEN a connected agent paused by a command
    let mut fixture = Fixture::new();
    fixture.add_agent("a1", true, "command", 0);

    // WHEN a successful RESUME ACK is applied
    fixture.ack("a1", CommandType::Resume);

    // THEN the agent is out of maintenance and still connected
    let agent = fixture.agent("a1");
    assert!(!agent.maintenance);
    assert!(agent.maintenance_reason.is_empty());
    assert!(agent.connected);
    assert_eq!(agent.last_seen, ACK_TIME);
}

#[test]
fn given_a_connected_agent_in_maintenance_when_a_disconnect_ack_is_applied_then_it_is_disconnected_on_purpose_and_maintenance_is_kept()
 {
    // GIVEN a connected agent in maintenance
    let mut fixture = Fixture::new();
    fixture.add_agent("a1", true, "patching", 900_000);

    // WHEN a successful DISCONNECT ACK is applied
    fixture.ack("a1", CommandType::Disconnect);

    // THEN the agent is disconnected, the offline scan is told it was deliberate, and maintenance is kept
    let agent = fixture.agent("a1");
    assert!(!agent.connected);
    assert_eq!(agent.last_seen, ACK_TIME);
    assert!(fixture.offline.is_operator_disconnected("a1"));
    assert!(agent.maintenance);
    assert_eq!(agent.maintenance_reason, "patching");
}

#[test]
fn given_a_store_without_the_agent_when_a_pause_or_disconnect_ack_is_applied_then_nothing_changes() {
    // GIVEN a store without the agent
    let mut fixture = Fixture::new();

    // WHEN a successful PAUSE or DISCONNECT ACK for it is applied
    fixture.ack("gone", CommandType::Pause);
    fixture.ack("gone", CommandType::Disconnect);

    // THEN no agent is created and it is not marked as disconnected
    assert!(fixture.store.get_agent("gone").expect("agent").is_none());
    assert!(!fixture.offline.is_operator_disconnected("gone"));
}
