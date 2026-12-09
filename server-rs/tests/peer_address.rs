//! The agent's IP address (issue #65; port of the store and server scenarios of
//! `server_tests/peer_address_test.cpp`; the parsing scenario lives with
//! `peer_address` in the library).
//!
//! - The address is stored on the agent record in both backends, survives a
//!   column migration and is not blanked by a later update with no address.
//! - The server records it at enrollment and on every data-plane frame, and the
//!   API exposes it for the Monitoring, Agents and Pending pages.

mod support;

use std::time::Duration;

use serde_json::Value;
use support::agent_peer::AgentPeer;
use support::server_fixture::{ServerFixture, find_agent, find_pending_agent};
use support::store_backend::{db_path, sqlite_store, store_scenarios};
use support::timing::eventually;
use thewatcher::proto::FrameType;
use thewatcher_server::store::{AgentRecord, Store};

fn make_agent(id: &str, approved: bool) -> AgentRecord {
    AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("{id}-host"),
        platform: "linux".to_string(),
        approved,
        first_seen: 1000,
        last_seen: 1000,
        ..AgentRecord::default()
    }
}

/// A pending agent "ip-agent" stored with the address 203.0.113.9.
fn pending_agent_with_address(store: &dyn Store) -> AgentRecord {
    let rec = AgentRecord {
        ip_address: "203.0.113.9".to_string(),
        ..make_agent("ip-agent", false)
    };
    store.upsert_agent(&rec).unwrap();
    rec
}

store_scenarios! {
    given_a_pending_agent_with_an_address_when_it_is_read_back_then_the_address_is_on_the_record_and_in_the_pending_list(store) {
        // GIVEN a store with a pending agent that has an address
        pending_agent_with_address(store);
        // WHEN the agent is read back
        let record = store.get_agent("ip-agent").unwrap().unwrap();
        let pending = store.list_pending_agents().unwrap();
        // THEN the address is on the record and in the pending list
        assert_eq!(record.ip_address, "203.0.113.9");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].ip_address, "203.0.113.9");
    }

    given_a_pending_agent_with_an_address_when_it_connects_from_a_new_address_then_the_new_address_replaces_the_old_one(store) {
        // GIVEN a store with a pending agent that has an address
        let mut rec = pending_agent_with_address(store);
        // WHEN the agent connects from a new address
        rec.ip_address = "198.51.100.2".to_string();
        store.upsert_agent(&rec).unwrap();
        // THEN the new address replaces the old one
        assert_eq!(store.get_agent("ip-agent").unwrap().unwrap().ip_address, "198.51.100.2");
    }

    given_a_pending_agent_with_an_address_when_a_later_update_carries_no_address_then_the_last_known_address_is_kept(store) {
        // GIVEN a store with a pending agent that has an address
        pending_agent_with_address(store);
        // WHEN a later update carries no address
        store.upsert_agent(&make_agent("ip-agent", false)).unwrap();
        // THEN the last known address is kept
        assert_eq!(store.get_agent("ip-agent").unwrap().unwrap().ip_address, "203.0.113.9");
    }

    given_a_pending_agent_with_an_address_when_it_is_approved_then_the_approved_list_still_carries_the_address(store) {
        // GIVEN a store with a pending agent that has an address
        pending_agent_with_address(store);
        // WHEN the agent is approved
        store.approve_agent("ip-agent").unwrap();
        // THEN the approved list still carries the address
        let approved = store.list_approved_agents().unwrap();
        assert_eq!(approved.len(), 1);
        assert_eq!(approved[0].ip_address, "203.0.113.9");
    }
}

#[test]
fn given_a_database_whose_agents_table_has_no_ip_address_column_when_the_store_opens_it_then_existing_agents_survive_with_an_empty_address_and_the_column_accepts_new_values()
 {
    // GIVEN a database file whose agents table has no ip_address column
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), "old.db");
    {
        let store = sqlite_store(&path);
        store.upsert_agent(&make_agent("old-agent", true)).unwrap();
    }
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("ALTER TABLE agents DROP COLUMN ip_address;")
        .unwrap();

    // WHEN the store opens it
    let store = sqlite_store(&path);

    // THEN existing agents survive with an empty address and the column accepts new values
    let mut existing = store.get_agent("old-agent").unwrap().expect("the old agent survives");
    assert!(existing.ip_address.is_empty());
    existing.ip_address = "192.0.2.44".to_string();
    store.upsert_agent(&existing).unwrap();
    assert_eq!(store.get_agent("old-agent").unwrap().unwrap().ip_address, "192.0.2.44");
}

#[test]
fn given_a_running_server_when_an_agent_enrolls_then_the_pending_list_shows_the_address_the_server_saw() {
    // GIVEN a running server and a signed-in admin
    let mut fx = ServerFixture::default();
    fx.start_and_login();

    // WHEN an agent enrolls over the enrollment socket
    assert!(fx.enroll_agent("pending-ip-agent", "enroll-test-host"));

    // THEN the pending list shows the address the server saw
    let entry = find_pending_agent(&fx.client, "pending-ip-agent").expect("the agent is pending");
    assert_eq!(entry["ip_address"], "127.0.0.1");
}

#[test]
fn given_an_approved_agent_with_a_cleared_address_when_it_sends_a_heartbeat_then_the_agent_list_shows_the_address_the_server_saw_and_the_agent_is_connected()
 {
    // GIVEN an approved agent whose stored address has been cleared
    let mut fx = ServerFixture::default();
    fx.start_and_login();
    assert!(fx.enroll_and_approve_default("data-plane-ip-agent"));
    // Enrollment recorded the address; clear it behind the server's back so only
    // a data-plane frame can bring it back.
    let db = rusqlite::Connection::open(&fx.runner.config.db_path).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute("UPDATE agents SET ip_address='';", []).unwrap();
    let entry = find_agent(&fx.client, "data-plane-ip-agent").expect("the agent is listed");
    assert_eq!(entry["ip_address"], "");

    // WHEN the agent sends a heartbeat over the data plane
    let peer = AgentPeer::connect_plain(&fx.runner.config.bind_address, "");
    peer.send("data-plane-ip-agent", FrameType::Heartbeat, Vec::new());

    // THEN the agent list shows the address the server saw and the agent is connected
    let seen = eventually(
        || {
            find_agent(&fx.client, "data-plane-ip-agent")
                .is_some_and(|entry: Value| entry["connected"] == true && entry["ip_address"] == "127.0.0.1")
        },
        Duration::from_secs(10),
        Duration::from_millis(50),
    );
    assert!(seen);
}
