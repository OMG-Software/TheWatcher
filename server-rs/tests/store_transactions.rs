//! Approval and configuration saves are single transactions (#63, #62, #112)
//! (port of the last section of `server_tests/store_test.cpp`).

mod support;

use support::faulty_sqlite::FaultySqlite;
use support::store_backend::{db_path, sqlite_store, store_scenarios};
use thewatcher_server::store::make_store;
use thewatcher_server::store::{AgentConfigUpdate, AgentRecord, Store, ViewRecord};

struct Groups {
    prod: i64,
    dev: i64,
}

fn pending_agent_store(store: &dyn Store) -> Groups {
    let prod = store.create_group("Prod").unwrap();
    let dev = store.create_group("Dev").unwrap();
    let rec = AgentRecord {
        agent_id: "pending-agent".to_string(),
        first_seen: 1,
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
    Groups { prod, dev }
}

/// The modal's edit of "agent-1" (collection 60, heartbeat 7, process limit 9,
/// runbook, cpu_readings 4) with the given group list.
fn update_with(groups: Option<Vec<i64>>) -> AgentConfigUpdate {
    let mut update = AgentConfigUpdate {
        collection_interval: 60,
        heartbeat_interval: 7,
        process_limit: 9,
        runbook_markdown: Some("restart the service".to_string()),
        group_ids: groups,
        ..AgentConfigUpdate::default()
    };
    update.collector_config.cpu_readings = 4;
    update
}

/// An approved, connected agent "agent-1" in groups A and B; returns (a, b).
fn configured_agent_store(store: &dyn Store) -> (i64, i64) {
    let a = store.create_group("A").unwrap();
    let b = store.create_group("B").unwrap();
    let rec = AgentRecord {
        agent_id: "agent-1".to_string(),
        approved: true,
        connected: true,
        last_seen: 1234,
        collection_interval: 30,
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
    store.set_agent_groups("agent-1", &[a, b]).unwrap();
    (a, b)
}

fn reject_fixture(store: &dyn Store) {
    let pending = AgentRecord {
        agent_id: "pending".to_string(),
        ..AgentRecord::default()
    };
    store.upsert_agent(&pending).unwrap();
    let approved = AgentRecord {
        agent_id: "approved".to_string(),
        approved: true,
        ..AgentRecord::default()
    };
    store.upsert_agent(&approved).unwrap();
}

store_scenarios! {
    given_a_pending_agent_when_approved_into_dev_then_it_is_approved_and_belongs_to_dev_only(store) {
        // GIVEN a store with a pending agent and two groups
        let groups = pending_agent_store(store);
        // WHEN it is approved into Dev
        let approved = store.approve_pending_agent("pending-agent", &[groups.dev]).unwrap();
        // THEN it is approved and belongs to Dev only
        assert!(approved);
        assert!(store.get_agent("pending-agent").unwrap().unwrap().approved);
        assert_eq!(store.get_agent_groups("pending-agent").unwrap(), vec![groups.dev]);
    }

    given_a_pending_agent_when_approved_with_an_unknown_group_then_it_fails_and_the_agent_is_still_pending_without_groups(store) {
        // GIVEN a store with a pending agent and two groups
        let groups = pending_agent_store(store);
        // WHEN it is approved with a group that does not exist
        let result = store.approve_pending_agent("pending-agent", &[groups.dev, 9999]);
        // THEN the call fails and the agent is still pending with no groups
        assert!(result.is_err());
        assert!(!store.get_agent("pending-agent").unwrap().unwrap().approved);
        assert!(store.get_agent_groups("pending-agent").unwrap().is_empty());
    }

    given_an_approved_agent_when_approved_again_then_the_second_approval_reports_false_and_leaves_the_groups_alone(store) {
        // GIVEN a pending agent approved once into Dev
        let groups = pending_agent_store(store);
        assert!(store.approve_pending_agent("pending-agent", &[groups.dev]).unwrap());
        // WHEN it is approved twice
        let second = store.approve_pending_agent("pending-agent", &[groups.prod]).unwrap();
        // THEN the second approval reports false and leaves the groups alone
        assert!(!second);
        assert_eq!(store.get_agent_groups("pending-agent").unwrap(), vec![groups.dev]);
    }

    given_a_rejected_agent_when_approved_then_it_reports_false_and_stays_rejected(store) {
        // GIVEN a pending agent that was rejected first
        let groups = pending_agent_store(store);
        store.reject_agent("pending-agent").unwrap();
        // WHEN it is approved
        let approved = store.approve_pending_agent("pending-agent", &[groups.dev]).unwrap();
        // THEN approval reports false and the agent stays rejected
        assert!(!approved);
        let got = store.get_agent("pending-agent").unwrap().unwrap();
        assert!(got.rejected);
        assert!(!got.approved);
    }

    given_a_store_with_groups_when_an_unknown_agent_is_approved_then_it_reports_false(store) {
        // GIVEN a store with a pending agent and two groups
        let groups = pending_agent_store(store);
        // WHEN an unknown agent is approved
        let approved = store.approve_pending_agent("nobody", &[groups.dev]).unwrap();
        // THEN it reports false
        assert!(!approved);
    }

    given_an_approved_agent_in_two_groups_when_saved_without_a_group_list_then_the_edited_fields_are_stored_and_groups_and_liveness_are_untouched(store) {
        // GIVEN an approved agent in two groups
        let (a, b) = configured_agent_store(store);
        // WHEN it is saved without a group list
        assert!(store.save_agent_configuration("agent-1", &update_with(None)).unwrap());
        // THEN the edited fields are stored and the groups and liveness fields are untouched
        let got = store.get_agent("agent-1").unwrap().unwrap();
        assert_eq!(got.collection_interval, 60);
        assert_eq!(got.heartbeat_interval, 7);
        assert_eq!(got.process_limit, 9);
        assert_eq!(got.runbook_markdown, "restart the service");
        assert_eq!(got.collector_config.cpu_readings, 4);
        assert_eq!(got.last_seen, 1234);
        assert!(got.connected);
        assert_eq!(store.get_agent_groups("agent-1").unwrap(), vec![a, b]);
    }

    given_an_approved_agent_in_two_groups_when_saved_with_a_new_group_list_then_both_the_config_and_the_groups_change(store) {
        // GIVEN an approved agent in two groups
        let (_, b) = configured_agent_store(store);
        // WHEN it is saved with a new group list
        assert!(store.save_agent_configuration("agent-1", &update_with(Some(vec![b]))).unwrap());
        // THEN both the config and the groups change
        assert_eq!(store.get_agent("agent-1").unwrap().unwrap().collection_interval, 60);
        assert_eq!(store.get_agent_groups("agent-1").unwrap(), vec![b]);
    }

    given_an_approved_agent_in_two_groups_when_saved_with_an_unknown_group_then_nothing_changes(store) {
        // GIVEN an approved agent in two groups
        let (a, b) = configured_agent_store(store);
        // WHEN it is saved with a group that does not exist
        let result = store.save_agent_configuration("agent-1", &update_with(Some(vec![a, 9999])));
        // THEN nothing changes
        assert!(result.is_err());
        assert_eq!(store.get_agent("agent-1").unwrap().unwrap().collection_interval, 30);
        assert_eq!(store.get_agent_groups("agent-1").unwrap(), vec![a, b]);
    }

    given_a_pending_agent_when_rejected_then_it_returns_true_and_sets_rejected(store) {
        // GIVEN a pending agent and an approved agent
        reject_fixture(store);
        // WHEN the pending agent is rejected
        let rejected = store.reject_agent("pending").unwrap();
        // THEN it returns true and sets rejected
        assert!(rejected);
        assert!(store.get_agent("pending").unwrap().unwrap().rejected);
    }

    given_a_rejected_agent_when_rejected_again_then_it_returns_false(store) {
        // GIVEN a pending agent that was rejected
        reject_fixture(store);
        assert!(store.reject_agent("pending").unwrap());
        // WHEN it is rejected again
        let again = store.reject_agent("pending").unwrap();
        // THEN it returns false
        assert!(!again);
    }

    given_an_approved_agent_when_rejected_then_it_returns_false_and_changes_nothing(store) {
        // GIVEN a pending agent and an approved agent
        reject_fixture(store);
        // WHEN the approved agent is rejected
        let rejected = store.reject_agent("approved").unwrap();
        // THEN it returns false and changes nothing
        assert!(!rejected);
        let got = store.get_agent("approved").unwrap().unwrap();
        assert!(got.approved);
        assert!(!got.rejected);
    }

    given_a_store_when_an_unknown_agent_is_rejected_then_it_returns_false(store) {
        // GIVEN a pending agent and an approved agent
        reject_fixture(store);
        // WHEN an unknown agent is rejected
        let rejected = store.reject_agent("nobody").unwrap();
        // THEN it returns false
        assert!(!rejected);
    }
}

// ── SQLite only: reopening a database file is SQLite-specific ────────────────

/// Writes a view of group A, resets its group_id column to 0 (a row written
/// before group scoping: the group lives only in the config) and closes the
/// store. Returns (path, member id, outsider id).
fn legacy_view_database(dir: &std::path::Path) -> (String, i64, i64) {
    let path = db_path(dir, "legacy-view-group.db");
    let (member_id, outsider_id) = {
        let store = sqlite_store(&path);
        let group_a = store.create_group("A").unwrap();
        let member_id = store.create_user("member", "hash", "group_viewer").unwrap();
        store.set_user_groups(member_id, &[group_a]).unwrap();
        let outsider_id = store.create_user("outsider", "hash", "group_viewer").unwrap();
        let view = ViewRecord {
            name: "legacy".to_string(),
            owner_user_id: 1,
            group_id: group_a,
            created_at: 1,
            ..ViewRecord::default()
        };
        store.create_view(&view).unwrap();
        (member_id, outsider_id)
    };
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("UPDATE views SET group_id=0;", []).unwrap();
    (path, member_id, outsider_id)
}

#[test]
fn given_a_legacy_view_with_its_group_only_in_the_config_when_the_store_is_reopened_then_the_member_sees_it_and_an_outsider_does_not()
 {
    // GIVEN a stored view with group_id 0 in its column and group A in its config
    let dir = tempfile::tempdir().unwrap();
    let (path, member_id, outsider_id) = legacy_view_database(dir.path());
    // WHEN the store is opened again
    let store = sqlite_store(&path);
    // THEN the group member's list includes the view and an outsider's does not
    assert_eq!(store.list_views(member_id).unwrap().len(), 1);
    assert!(store.list_views(outsider_id).unwrap().is_empty());
}

#[test]
fn given_a_legacy_view_with_its_group_only_in_the_config_when_the_store_is_reopened_then_the_column_carries_the_group()
{
    // GIVEN a stored view with group_id 0 in its column and group A in its config
    let dir = tempfile::tempdir().unwrap();
    let (path, member_id, _) = legacy_view_database(dir.path());
    // WHEN the store is opened again
    let store = sqlite_store(&path);
    // THEN the column now carries the group
    assert!(store.list_views(member_id).unwrap()[0].group_id > 0);
}

#[test]
fn given_a_membership_write_that_fails_when_the_default_admin_is_bootstrapped_then_no_admin_is_left_behind() {
    // GIVEN a SQLite database without the default admin, whose next group
    // membership write fails
    let faulty = FaultySqlite::new();
    let raw = faulty.raw();
    raw.execute_batch(
        "DELETE FROM user_groups WHERE user_id IN (SELECT user_id FROM users WHERE username='thewatcher');",
    )
    .expect("remove the default admin's groups");
    raw.execute_batch("DELETE FROM users WHERE username='thewatcher';")
        .expect("remove the default admin");
    faulty.fail("INSERT", "user_groups");
    let path = faulty.path().to_string_lossy().into_owned();

    // WHEN a server opens it (bootstrapping the admin), and opens it again
    // once the database has recovered
    let failed = make_store("sqlite", &path, &crate::support::initial_admin_password).map(|_| ());
    let admins_after_failure: i64 = faulty
        .raw()
        .query_row("SELECT COUNT(*) FROM users WHERE username='thewatcher';", [], |row| {
            row.get(0)
        })
        .expect("count");
    faulty.repair();
    let reopened = make_store("sqlite", &path, &crate::support::initial_admin_password).expect("open the store");

    // THEN the failed bootstrap left no admin behind, and the next one creates
    // it built in and in Admins
    assert!(failed.is_err());
    assert_eq!(admins_after_failure, 0);
    let admin = reopened
        .get_user_by_username("thewatcher")
        .expect("read")
        .expect("the default admin");
    assert!(admin.built_in);
    assert_eq!(reopened.get_user_groups(admin.user_id).expect("groups").len(), 1);
}
