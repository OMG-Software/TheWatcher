//! Store concurrency, transaction and error behaviour (port of
//! `server_tests/store_concurrency_test.cpp`; issues #73, #72, #78, #79, #51
//! and the store part of #100).
//!
//! The C++ file also tested its hand-written RAII types (`Stmt` move,
//! `step_row`, `Transaction`). rusqlite replaces them, so that intent is carried
//! by store-level tests below: a failing multi-statement call rolls back, and a
//! failing read is an error, not an empty result.

mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use rusqlite::Connection;
use support::store_backend::{TestStore, db_path, sqlite_store, store_scenarios};
use tempfile::TempDir;
use thewatcher::collector_config::CollectorConfig;
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{
    AgentConfigUpdate, AgentRecord, AlertRecord, LockEvent, Store, Synchronized, make_store,
};

fn make_agent(id: &str) -> AgentRecord {
    AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("host-{id}"),
        platform: "linux".to_string(),
        curve_public_key_z85: format!("key-{id}"),
        approved: true,
        first_seen: 1000,
        last_seen: 1000,
        ..AgentRecord::default()
    }
}

fn cpu_alert(created_at: i64) -> AlertRecord {
    AlertRecord {
        agent_id: "a1".to_string(),
        indicator: "cpu".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        created_at,
        ..AlertRecord::default()
    }
}

/// Raw second connection to the same database file, for fault injection.
fn side_connection(path: &str) -> Connection {
    Connection::open(path).unwrap()
}

/// Sets the flag when dropped, so a worker that loops until it is set ends
/// even when an assertion unwinds the scope.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

// ── #100: errors and rollback instead of the RAII helpers ────────────────────

#[test]
fn given_a_failing_statement_part_way_when_the_call_returns_then_the_transaction_is_rolled_back() {
    // GIVEN a file-backed store whose alerts reject an update of the second one
    // (the transaction guard rolls back unless it is committed)
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path(), "store.db");
    let store = sqlite_store(&path);
    store.upsert_agent(&make_agent("a1")).unwrap();
    let first = store.insert_alert(&cpu_alert(100)).unwrap();
    let second = store.insert_alert(&cpu_alert(101)).unwrap();
    side_connection(&path)
        .execute_batch(&format!(
            "CREATE TRIGGER reject_second BEFORE UPDATE ON alerts WHEN NEW.alert_id = {second} \
             BEGIN SELECT RAISE(ABORT, 'rejected'); END;"
        ))
        .unwrap();
    // WHEN a call that writes both alerts fails on the second
    let result = store.bulk_soft_delete_alerts(&[first, second], 500);
    // THEN the error is reported and the first write was rolled back
    let error = result.unwrap_err();
    assert!(error.to_string().contains("rejected"), "{error}");
    assert_eq!(store.get_alert(first).unwrap().unwrap().deleted_at, 0);
}

#[test]
fn given_a_committed_transaction_when_the_call_returns_then_the_change_persists() {
    // GIVEN a store with two alerts
    let backend = TestStore::sqlite_memory();
    let store = backend.store();
    store.upsert_agent(&make_agent("a1")).unwrap();
    let ids = [
        store.insert_alert(&cpu_alert(100)).unwrap(),
        store.insert_alert(&cpu_alert(101)).unwrap(),
    ];
    // WHEN a multi-statement call succeeds
    store.bulk_soft_delete_alerts(&ids, 500).unwrap();
    // THEN the changes persist
    for id in ids {
        assert_eq!(store.get_alert(id).unwrap().unwrap().deleted_at, 500);
    }
}

// ── #51: narrow agent updates ────────────────────────────────────────────────

store_scenarios! {
    given_saved_agent_settings_when_a_heartbeat_touches_the_agent_then_only_last_seen_and_connected_change(store) {
        // GIVEN an approved agent whose operator saved new settings
        store.upsert_agent(&make_agent("a1")).unwrap();
        store.set_agent_heartbeat_interval("a1", 17).unwrap();
        store.set_agent_collection_interval("a1", 45).unwrap();
        store.set_agent_process_limit("a1", 99).unwrap();
        store.set_agent_runbook("a1", "# runbook").unwrap();
        store.set_agent_maintenance("a1", true, "patching", 5000).unwrap();
        let config = CollectorConfig { cpu_readings: 4, ..CollectorConfig::default() };
        store.set_agent_collector_config("a1", &config).unwrap();
        // WHEN a heartbeat touches the agent
        store.touch_agent("a1", 9999, true, "").unwrap();
        // THEN only last_seen and connected change
        let rec = store.get_agent("a1").unwrap().unwrap();
        assert_eq!(rec.last_seen, 9999);
        assert!(rec.connected);
        assert_eq!(rec.heartbeat_interval, 17);
        assert_eq!(rec.collection_interval, 45);
        assert_eq!(rec.process_limit, 99);
        assert_eq!(rec.runbook_markdown, "# runbook");
        assert!(rec.maintenance);
        assert_eq!(rec.maintenance_reason, "patching");
        assert_eq!(rec.collector_config.cpu_readings, 4);
    }

    given_an_agent_sending_heartbeats_when_an_operator_saves_the_interval_then_the_value_persists_and_no_call_fails(store) {
        // GIVEN a shared store and an agent that keeps sending heartbeats
        store.upsert_agent(&make_agent("a1")).unwrap();
        let stop = AtomicBool::new(false);
        let errors = AtomicUsize::new(0);
        // WHEN an operator saves a new heartbeat interval meanwhile
        thread::scope(|scope| {
            let _stop_when_done = StopOnDrop(&stop);
            scope.spawn(|| {
                let mut t = 2000;
                while !stop.load(Ordering::SeqCst) {
                    if store.touch_agent("a1", t, true, "").is_err() {
                        errors.fetch_add(1, Ordering::SeqCst);
                    }
                    t += 1;
                }
            });
            for i in 0..50 {
                store.set_agent_heartbeat_interval("a1", 20 + (i % 5)).unwrap();
            }
            store.set_agent_heartbeat_interval("a1", 33).unwrap();
        });
        // THEN the saved value persists and no call failed
        assert_eq!(errors.load(Ordering::SeqCst), 0);
        assert_eq!(store.get_agent("a1").unwrap().unwrap().heartbeat_interval, 33);
    }
}

// ── #72: atomic membership and configuration saves ───────────────────────────

fn group_id(store: &dyn Store, level: Level) -> i64 {
    store
        .list_groups(GLOBAL_TENANT_ID)
        .unwrap()
        .into_iter()
        .find(|group| group.level == level)
        .expect("every tenant has a group of each level")
        .group_id
}

store_scenarios! {
    given_a_user_in_a_group_when_added_to_a_missing_group_then_nothing_is_found_and_the_user_stays_in_the_group(store) {
        // GIVEN an operator in the operator group
        let operators = group_id(store, Level::Operator);
        let user = store
            .create_user(GLOBAL_TENANT_ID, "alice@example.test", "hash", Level::Operator)
            .unwrap()
            .unwrap();
        // WHEN the user is added to a group that does not exist
        // THEN nothing is found and the user is still in the operator group alone
        assert_eq!(store.add_group_member(GLOBAL_TENANT_ID, 999, user).unwrap(), 0);
        assert_eq!(store.get_user_groups(user).unwrap(), vec![operators]);
    }

    given_a_user_in_a_group_when_a_membership_change_is_refused_then_the_user_keeps_its_groups(store) {
        // GIVEN a viewer in the viewer group alone
        let viewers = group_id(store, Level::Viewer);
        let user = store
            .create_user(GLOBAL_TENANT_ID, "alice@example.test", "hash", Level::Viewer)
            .unwrap()
            .unwrap();
        // WHEN the viewer group is taken away, which a user in no group would need
        let refused = store.remove_group_member(GLOBAL_TENANT_ID, viewers, user).unwrap();
        // THEN the change is refused and the user is still in the viewer group
        assert_eq!(refused, thewatcher_server::store::ONLY_GROUP);
        assert_eq!(store.get_user_groups(user).unwrap(), vec![viewers]);
    }
}

/// An agent with known settings and an update that would change every setting.
fn configuration_fixture(store: &dyn Store) -> AgentConfigUpdate {
    store.upsert_agent(&make_agent("a1")).unwrap();
    AgentConfigUpdate {
        collection_interval: 60,
        heartbeat_interval: 12,
        process_limit: 7,
        collector_config: CollectorConfig {
            cpu_readings: 5,
            ..CollectorConfig::default()
        },
        runbook_markdown: Some("# new".to_string()),
    }
}

store_scenarios! {
    given_a_valid_configuration_when_saved_then_all_parts_are_stored(store) {
        // GIVEN an agent with known settings
        let update = configuration_fixture(store);
        // WHEN every part is valid
        assert!(store.save_agent_configuration("a1", &update).unwrap());
        // THEN all parts are stored
        let rec = store.get_agent("a1").unwrap().unwrap();
        assert_eq!(rec.collection_interval, 60);
        assert_eq!(rec.heartbeat_interval, 12);
        assert_eq!(rec.process_limit, 7);
        assert_eq!(rec.collector_config.cpu_readings, 5);
        assert_eq!(rec.runbook_markdown, "# new");
    }

    given_a_configuration_without_a_runbook_when_saved_then_the_runbook_is_kept(store) {
        // GIVEN an agent with known settings and a runbook
        let mut update = configuration_fixture(store);
        store.set_agent_runbook("a1", "# old").unwrap();
        // WHEN the runbook is omitted
        update.runbook_markdown = None;
        assert!(store.save_agent_configuration("a1", &update).unwrap());
        // THEN the runbook is kept
        let rec = store.get_agent("a1").unwrap().unwrap();
        assert_eq!(rec.process_limit, 7);
        assert_eq!(rec.runbook_markdown, "# old");
    }

    given_no_such_agent_when_a_configuration_is_saved_then_it_reports_false(store) {
        // GIVEN a configuration update
        let update = configuration_fixture(store);
        // WHEN the agent does not exist
        // THEN the save reports false
        assert!(!store.save_agent_configuration("missing", &update).unwrap());
    }
}

#[test]
fn given_a_database_that_rejects_the_agent_update_when_a_configuration_is_saved_then_it_fails_and_no_part_is_stored() {
    // GIVEN a file-backed store with an agent, and a trigger that rejects the update
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path(), "store.db");
    let store = sqlite_store(&path);
    let update = configuration_fixture(store.as_ref());
    side_connection(&path)
        .execute_batch(
            "CREATE TRIGGER reject_config BEFORE UPDATE ON agents WHEN NEW.process_limit = 7 \
             BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
        )
        .unwrap();
    // WHEN the configuration is saved
    // THEN the save fails and no part is stored
    assert!(store.save_agent_configuration("a1", &update).is_err());
    let rec = store.get_agent("a1").unwrap().unwrap();
    assert_eq!(rec.collection_interval, 30);
    assert_eq!(rec.heartbeat_interval, 5);
    assert_eq!(rec.process_limit, 25);
    assert!(rec.runbook_markdown.is_empty());
}

// ── #79: bulk and dead-agent alert operations ────────────────────────────────

/// A file-backed store with three alerts and a trigger that rejects updating
/// the third. The directory must outlive the store.
fn store_rejecting_third_alert() -> (TempDir, Box<dyn Store>, Vec<i64>) {
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path(), "store.db");
    let store = sqlite_store(&path);
    store.upsert_agent(&make_agent("a1")).unwrap();
    let ids: Vec<i64> = (0..3)
        .map(|i| store.insert_alert(&cpu_alert(100 + i)).unwrap())
        .collect();
    side_connection(&path)
        .execute_batch(&format!(
            "CREATE TRIGGER reject_third BEFORE UPDATE ON alerts WHEN NEW.alert_id = {} \
             BEGIN SELECT RAISE(ABORT, 'rejected'); END;",
            ids[2]
        ))
        .unwrap();
    (dir, store, ids)
}

#[test]
fn given_a_trigger_rejecting_the_third_alert_when_acknowledged_in_bulk_then_it_fails_and_none_is_acknowledged() {
    // GIVEN a file-backed store with three alerts and a trigger that rejects the third
    let (_dir, store, ids) = store_rejecting_third_alert();
    // WHEN they are acknowledged in bulk
    // THEN the call fails and none is acknowledged
    assert!(store.bulk_acknowledge_alerts(&ids, "bob", 500, "").is_err());
    for alert in store.list_alerts(true).unwrap() {
        assert_eq!(alert.acknowledged_at, 0);
    }
}

#[test]
fn given_a_trigger_rejecting_the_third_alert_when_soft_deleted_in_bulk_then_it_fails_and_none_is_deleted() {
    // GIVEN a file-backed store with three alerts and a trigger that rejects the third
    let (_dir, store, ids) = store_rejecting_third_alert();
    // WHEN they are soft-deleted in bulk
    // THEN the call fails and none is deleted
    assert!(store.bulk_soft_delete_alerts(&ids, 500).is_err());
    for alert in store.list_alerts(true).unwrap() {
        assert_eq!(alert.deleted_at, 0);
    }
}

fn heartbeat_alert() -> AlertRecord {
    AlertRecord {
        agent_id: "a1".to_string(),
        indicator: "Heartbeat".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        created_at: 2000,
        ..AlertRecord::default()
    }
}

store_scenarios! {
    given_an_offline_agent_when_the_heartbeat_alert_is_inserted_twice_then_only_the_first_creates_a_row(store) {
        // GIVEN an offline approved agent
        store.upsert_agent(&AgentRecord { connected: false, ..make_agent("a1") }).unwrap();
        let alert = heartbeat_alert();
        // WHEN the alert is inserted twice
        let first = store.insert_heartbeat_alert_if_absent(&alert).unwrap() > 0;
        let second = store.insert_heartbeat_alert_if_absent(&alert).unwrap() > 0;
        // THEN only the first insert creates a row
        assert!(first);
        assert!(!second);
        assert_eq!(store.list_alerts(false).unwrap().len(), 1);
    }

    given_an_archived_heartbeat_alert_when_inserted_again_then_a_new_one_is_created(store) {
        // GIVEN an offline approved agent whose heartbeat alert was archived
        store.upsert_agent(&AgentRecord { connected: false, ..make_agent("a1") }).unwrap();
        let alert = heartbeat_alert();
        assert!(store.insert_heartbeat_alert_if_absent(&alert).unwrap() > 0);
        store.archive_heartbeat_alerts_for_agent("a1", 3000).unwrap();
        // WHEN the alert is inserted again
        // THEN a new one can be created
        assert!(store.insert_heartbeat_alert_if_absent(&alert).unwrap() > 0);
    }
}

// ── #78: SQLite errors are not "no rows" ─────────────────────────────────────

store_scenarios! {
    given_an_open_alert_when_checked_then_has_open_alert_sees_it_only_for_the_matching_severity(store) {
        // GIVEN a shared store holding one unacknowledged alert
        store.upsert_agent(&make_agent("a1")).unwrap();
        store.insert_alert(&cpu_alert(1000)).unwrap();
        // WHEN the alert is open
        // THEN has_open_alert sees it only for the matching severity
        assert!(store.has_open_alert("a1", "cpu", "red").unwrap());
        assert!(!store.has_open_alert("a1", "cpu", "amber").unwrap());
    }

    given_an_acknowledged_alert_when_checked_then_it_is_no_longer_open(store) {
        // GIVEN a shared store holding one unacknowledged alert
        store.upsert_agent(&make_agent("a1")).unwrap();
        let id = store.insert_alert(&cpu_alert(1000)).unwrap();
        // WHEN the alert is acknowledged
        store.acknowledge_alert(id, "admin", 2000, "").unwrap();
        // THEN it is no longer open
        assert!(!store.has_open_alert("a1", "cpu", "red").unwrap());
    }
}

#[test]
fn given_a_silences_table_that_errors_when_read_then_is_silenced_fails_instead_of_returning_false() {
    // GIVEN a file-backed store whose silences table now errors when read
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path(), "store.db");
    let store = sqlite_store(&path);
    store.upsert_agent(&make_agent("a1")).unwrap();
    side_connection(&path)
        .execute_batch(
            "DROP TABLE silences; \
             CREATE VIEW silences AS SELECT 1 AS silence_id, 1 AS tenant_id, '*' AS agent_id, '*' AS indicator, '' AS reason, \
             abs(-9223372036854775808) AS until_ms, '' AS created_by, 0 AS created_at;",
        )
        .unwrap();
    // WHEN is_silenced is called
    // THEN it fails instead of returning false
    assert!(store.is_silenced("a1", "cpu", 1000).is_err());
}

#[test]
fn given_an_alerts_table_that_errors_when_read_then_has_open_alert_fails_so_de_duplication_cannot_be_skipped() {
    // GIVEN a file-backed store whose alerts table now errors when read
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path(), "store.db");
    let store = sqlite_store(&path);
    // Comparing agent_id evaluates abs() of the smallest 64-bit integer,
    // which overflows at step time, after a successful prepare.
    side_connection(&path)
        .execute_batch(
            "DROP TABLE alerts; \
             CREATE VIEW alerts AS SELECT abs(-9223372036854775808) AS agent_id, 'cpu' AS indicator, \
             'red' AS new_status, 0 AS deleted_at, 0 AS acknowledged_at;",
        )
        .unwrap();
    // WHEN has_open_alert is called
    // THEN it fails instead of reporting no open alert
    assert!(store.has_open_alert("a1", "cpu", "red").is_err());
}

#[test]
fn given_another_connection_holding_the_write_lock_when_it_is_released_shortly_then_the_write_succeeds() {
    // GIVEN a file-backed store and another connection holding the write lock
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path(), "store.db");
    let store = sqlite_store(&path);
    let side = side_connection(&path);
    side.execute_batch("BEGIN IMMEDIATE;").unwrap();
    // WHEN the lock is released shortly after a setting is written
    let written = thread::scope(|scope| {
        scope.spawn(move || {
            thread::sleep(Duration::from_millis(300));
            side.execute_batch("COMMIT;").unwrap();
        });
        store.set_setting("k", "v")
    });
    // THEN the write succeeds
    written.unwrap();
    assert_eq!(store.get_setting("k", "").unwrap(), "v");
}

// ── #73: concurrent access ───────────────────────────────────────────────────

store_scenarios! {
    given_a_shared_store_when_eight_threads_mix_transactional_and_plain_calls_then_no_call_fails_and_the_state_is_consistent(store) {
        // GIVEN a shared store with an agent and two users
        store.upsert_agent(&make_agent("a1")).unwrap();
        let admins = group_id(store, Level::Admin);
        let operators = group_id(store, Level::Operator);
        let viewers = group_id(store, Level::Viewer);
        let alice = store.create_user(GLOBAL_TENANT_ID, "alice@example.test", "hash", Level::Viewer).unwrap().unwrap();
        let bob = store.create_user(GLOBAL_TENANT_ID, "bob@example.test", "hash", Level::Viewer).unwrap().unwrap();
        let errors = AtomicUsize::new(0);
        // WHEN threads mix transactional and plain calls
        thread::scope(|scope| {
            for t in 0..8_i64 {
                let errors = &errors;
                scope.spawn(move || {
                    for i in 0..100_i64 {
                        let outcome = match (t + i) % 4 {
                            0 => store.add_group_member(GLOBAL_TENANT_ID, admins, alice).map(|code| assert_eq!(code, 1)),
                            1 => store.add_group_member(GLOBAL_TENANT_ID, operators, bob).map(|code| assert_eq!(code, 1)),
                            2 => store.touch_agent("a1", i, true, ""),
                            _ => store.get_agent("a1").and_then(|_| store.list_alerts(false)).map(|_| ()),
                        };
                        if outcome.is_err() {
                            errors.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        // THEN no call fails and the final state is consistent
        assert_eq!(errors.load(Ordering::SeqCst), 0);
        let mut alice_groups = store.get_user_groups(alice).unwrap();
        alice_groups.sort_unstable();
        let mut expected = vec![viewers, admins];
        expected.sort_unstable();
        assert_eq!(alice_groups, expected);
        let mut bob_groups = store.get_user_groups(bob).unwrap();
        bob_groups.sort_unstable();
        let mut expected = vec![viewers, operators];
        expected.sort_unstable();
        assert_eq!(bob_groups, expected);
    }
}

// ── Synchronized lock observer (test seam) ───────────────────────────────────

type Event = (&'static str, LockEvent);

/// What the observer records, and the signal that it changed.
#[derive(Default)]
struct Events {
    list: Mutex<Vec<Event>>,
    changed: Condvar,
}

fn recorded(list: &[Event], method: &str, event: LockEvent) -> bool {
    list.iter().any(|(m, e)| *m == method && *e == event)
}

/// Only a broken lock runs out of it.
const PATIENCE: Duration = Duration::from_secs(10);

/// A synchronized store whose observer records every lock event. While the
/// returned flag is set, a `get_agent` keeps the store's lock until
/// `list_alerts` reports that it waits. The agent is stored, and the events of
/// storing it cleared, before the store is handed out.
fn observed_store() -> (Synchronized<SqliteStore>, Arc<Events>, Arc<AtomicBool>) {
    let events = Arc::new(Events::default());
    let hold_first_call = Arc::new(AtomicBool::new(false));
    let observer_events = Arc::clone(&events);
    let observer_hold = Arc::clone(&hold_first_call);
    let store = Synchronized::with_lock_observer(
        SqliteStore::open(":memory:", &crate::support::initial_admin_password).unwrap(),
        Box::new(move |method, event| {
            let mut list = observer_events.list.lock().unwrap();
            list.push((method, event));
            observer_events.changed.notify_all();
            // Acquired runs with the store's lock held, so waiting here keeps
            // get_agent holding it until list_alerts reports that it waits.
            if observer_hold.load(Ordering::SeqCst) && event == LockEvent::Acquired && method == "get_agent" {
                let _wait = observer_events
                    .changed
                    .wait_timeout_while(list, PATIENCE, |list| {
                        !recorded(list, "list_alerts", LockEvent::Waiting)
                    })
                    .unwrap();
            }
        }),
    );
    store.upsert_agent(&make_agent("a1")).unwrap();
    events.list.lock().unwrap().clear();
    (store, events, hold_first_call)
}

// The observer is how other tests prove that two calls really overlapped, so
// its events must be exact: Acquired alone for a call that found the lock
// free, Waiting and then Acquired for one that found it held.
#[test]
fn given_no_other_call_in_progress_when_one_call_runs_then_the_observer_hears_only_that_it_took_the_lock() {
    // GIVEN a synchronized store whose observer records every lock event
    let (store, events, _hold) = observed_store();
    // WHEN one call runs with no other call in progress
    let agent = store.get_agent("a1").unwrap();
    // THEN the call ran and the observer heard only that it took the lock
    assert!(agent.is_some());
    assert_eq!(*events.list.lock().unwrap(), vec![("get_agent", LockEvent::Acquired)]);
}

#[test]
fn given_a_call_holding_the_lock_when_a_second_call_arrives_then_it_is_reported_waiting_then_taking_the_lock() {
    // GIVEN a synchronized store whose observer records every lock event
    let (store, events, hold) = observed_store();
    // WHEN a second call arrives while the first one holds the lock
    hold.store(true, Ordering::SeqCst);
    thread::scope(|scope| {
        scope.spawn(|| store.get_agent("a1").unwrap());
        {
            let list = events.list.lock().unwrap();
            let (_list, wait) = events
                .changed
                .wait_timeout_while(list, PATIENCE, |list| !recorded(list, "get_agent", LockEvent::Acquired))
                .unwrap();
            assert!(!wait.timed_out());
        }
        scope.spawn(|| store.list_alerts(false).unwrap());
    });
    // THEN the second call is reported waiting, then taking the lock after the first call
    assert_eq!(
        *events.list.lock().unwrap(),
        vec![
            ("get_agent", LockEvent::Acquired),
            ("list_alerts", LockEvent::Waiting),
            ("list_alerts", LockEvent::Acquired),
        ]
    );
}

// `make_store` builds the same synchronized store the server uses.
#[test]
fn given_make_store_when_asked_for_sqlite_then_it_is_a_working_shared_store() {
    // GIVEN a store made the way the server makes it
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();
    // WHEN it is used
    store.upsert_agent(&make_agent("a1")).unwrap();
    // THEN the agent is stored
    assert!(store.get_agent("a1").unwrap().is_some());
}

// port of "make_store wraps every backend in SynchronizedStore": the wrapper is
// what makes the calls run one at a time on the one connection.
#[test]
fn given_a_store_opened_through_make_store_when_it_is_sqlite_then_it_is_synchronized_so_its_calls_run_one_at_a_time() {
    // GIVEN a store opened through make_store
    let store = make_store("sqlite", ":memory:", &crate::support::initial_admin_password).unwrap();

    // WHEN it is asked whether it serializes calls
    // THEN it is a Synchronized store
    assert!(store.is_synchronized());
}

#[cfg(feature = "postgres")]
#[test]
fn given_a_store_opened_through_make_store_when_it_is_postgres_then_it_is_synchronized_so_its_calls_run_one_at_a_time()
{
    // GIVEN a store opened through make_store on a private PostgreSQL schema
    let Some(schema) = support::postgres::TestSchema::create() else {
        return;
    };
    let store = make_store("postgres", &schema.dsn(), &crate::support::initial_admin_password).unwrap();

    // WHEN it is asked whether it serializes calls
    // THEN it is a Synchronized store
    assert!(store.is_synchronized());
}
