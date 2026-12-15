//! Approval and configuration saves are single transactions (#63, #62, #112)
//! (port of the last section of `server_tests/store_test.cpp`).

mod support;

use support::faulty_sqlite::FaultySqlite;
use support::store_backend::store_scenarios;
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::make_store;
use thewatcher_server::store::{AgentConfigUpdate, AgentRecord, Store};

fn pending_agent_store(store: &dyn Store) {
    let rec = AgentRecord {
        agent_id: "pending-agent".to_string(),
        first_seen: 1,
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
}

/// The modal's edit of "agent-1" (collection 60, heartbeat 7, process limit 9,
/// runbook, cpu_readings 4).
fn update() -> AgentConfigUpdate {
    let mut update = AgentConfigUpdate {
        collection_interval: 60,
        heartbeat_interval: 7,
        process_limit: 9,
        runbook_markdown: Some("restart the service".to_string()),
        ..AgentConfigUpdate::default()
    };
    update.collector_config.cpu_readings = 4;
    update
}

/// An approved, connected agent "agent-1".
fn configured_agent_store(store: &dyn Store) {
    let rec = AgentRecord {
        agent_id: "agent-1".to_string(),
        approved: true,
        connected: true,
        last_seen: 1234,
        collection_interval: 30,
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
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
    given_a_pending_agent_when_approved_then_it_is_approved_and_stays_in_its_tenant(store) {
        // GIVEN a store with a pending agent
        pending_agent_store(store);
        // WHEN it is approved
        let approved = store.approve_pending_agent("pending-agent").unwrap();
        // THEN it is approved and still belongs to the tenant it enrolled in
        assert!(approved);
        let got = store.get_agent("pending-agent").unwrap().unwrap();
        assert!(got.approved);
        assert_eq!(got.tenant_id, GLOBAL_TENANT_ID);
    }

    given_an_approved_agent_when_approved_again_then_the_second_approval_reports_false(store) {
        // GIVEN a pending agent approved once
        pending_agent_store(store);
        assert!(store.approve_pending_agent("pending-agent").unwrap());
        // WHEN it is approved twice
        let second = store.approve_pending_agent("pending-agent").unwrap();
        // THEN the second approval reports false
        assert!(!second);
        assert!(store.get_agent("pending-agent").unwrap().unwrap().approved);
    }

    given_a_rejected_agent_when_approved_then_it_reports_false_and_stays_rejected(store) {
        // GIVEN a pending agent that was rejected first
        pending_agent_store(store);
        store.reject_agent("pending-agent").unwrap();
        // WHEN it is approved
        let approved = store.approve_pending_agent("pending-agent").unwrap();
        // THEN approval reports false and the agent stays rejected
        assert!(!approved);
        let got = store.get_agent("pending-agent").unwrap().unwrap();
        assert!(got.rejected);
        assert!(!got.approved);
    }

    given_a_store_with_a_pending_agent_when_an_unknown_agent_is_approved_then_it_reports_false(store) {
        // GIVEN a store with a pending agent
        pending_agent_store(store);
        // WHEN an unknown agent is approved
        let approved = store.approve_pending_agent("nobody").unwrap();
        // THEN it reports false
        assert!(!approved);
    }

    given_an_approved_agent_when_saved_then_the_edited_fields_are_stored_and_liveness_and_tenant_are_untouched(store) {
        // GIVEN an approved agent
        configured_agent_store(store);
        // WHEN it is saved
        assert!(store.save_agent_configuration("agent-1", &update()).unwrap());
        // THEN the edited fields are stored and the liveness fields and the tenant are untouched
        let got = store.get_agent("agent-1").unwrap().unwrap();
        assert_eq!(got.collection_interval, 60);
        assert_eq!(got.heartbeat_interval, 7);
        assert_eq!(got.process_limit, 9);
        assert_eq!(got.runbook_markdown, "restart the service");
        assert_eq!(got.collector_config.cpu_readings, 4);
        assert_eq!(got.last_seen, 1234);
        assert!(got.connected);
        assert_eq!(got.tenant_id, GLOBAL_TENANT_ID);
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

// ── SQLite only: a failing write is injected through a second connection ─────

#[test]
fn given_a_membership_write_that_fails_when_the_default_admin_is_bootstrapped_then_nothing_is_left_behind() {
    // GIVEN a SQLite database whose bootstrap rows are gone (the tables and
    // the recorded schema version stay, so it is neither an earlier release's
    // nor an earlier build's), and whose next group membership write fails
    let faulty = FaultySqlite::new();
    let raw = faulty.raw();
    raw.execute_batch(
        "DELETE FROM user_groups; DELETE FROM users; DELETE FROM groups; DELETE FROM tenants; \
         DELETE FROM server_settings WHERE key<>'schema_version';",
    )
    .expect("remove the bootstrap rows");
    faulty.fail("INSERT", "user_groups");
    let path = faulty.path().to_string_lossy().into_owned();

    // WHEN a server opens it (bootstrapping the admin), and opens it again
    // once the database has recovered
    let failed = make_store("sqlite", &path, &crate::support::initial_admin_password).map(|_| ());
    let count = |table: &str| -> i64 {
        faulty
            .raw()
            .query_row(&format!("SELECT COUNT(*) FROM {table};"), [], |row| row.get(0))
            .expect("count")
    };
    let (tenants_after_failure, admins_after_failure, groups_after_failure) =
        (count("tenants"), count("users"), count("groups"));
    faulty.repair();
    let reopened = make_store("sqlite", &path, &crate::support::initial_admin_password).expect("open the store");

    // THEN the failed bootstrap left no tenant, group or admin behind, and the
    // next one creates them whole: the admin built in and in the admin group
    assert!(failed.is_err());
    assert_eq!(tenants_after_failure, 0);
    assert_eq!(groups_after_failure, 0);
    assert_eq!(admins_after_failure, 0);
    let admin = reopened
        .get_user_by_login("thewatcher")
        .expect("read")
        .expect("the default admin");
    assert!(admin.built_in);
    assert_eq!(admin.level, Level::Admin);
    assert_eq!(reopened.get_user_groups(admin.user_id).expect("groups").len(), 1);
    assert_eq!(reopened.list_groups(GLOBAL_TENANT_ID).expect("groups").len(), 3);
}
