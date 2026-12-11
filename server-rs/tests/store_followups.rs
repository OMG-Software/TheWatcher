//! Review follow-ups (port of the "Review follow-ups" section of
//! `server_tests/store_test.cpp`).

mod support;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use support::store_backend::{db_path, sqlite_store, store_scenarios};
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::{
    AgentRecord, AlertCursor, AlertQuery, AlertRecord, OUT_OF_SCOPE, RunbookRecord, SessionRecord, SilenceRecord,
    StatusHistoryRow, Store, StoreError, ViewRecord,
};

fn make_agent(id: &str) -> AgentRecord {
    AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("{id}-host"),
        platform: "linux".to_string(),
        curve_public_key_z85: format!("{id}-key"),
        approved: true,
        ..AgentRecord::default()
    }
}

fn add_agent(store: &dyn Store, id: &str) {
    let rec = AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("host-{id}"),
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
}

fn add_alert(store: &dyn Store, agent: &str, created_at: i64) -> i64 {
    let alert = AlertRecord {
        agent_id: agent.to_string(),
        indicator: "cpu".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        message: "m".to_string(),
        created_at,
        ..AlertRecord::default()
    };
    store.insert_alert(&alert).unwrap()
}

fn view_of(agent_ids: &[&str]) -> ViewRecord {
    ViewRecord {
        tenant_id: GLOBAL_TENANT_ID,
        name: "v".to_string(),
        owner_user_id: 1,
        created_at: 1,
        agent_ids: agent_ids.iter().map(|id| id.to_string()).collect(),
        ..ViewRecord::default()
    }
}

fn set_view_config(path: &str, view_id: i64, config: &str) {
    let raw = rusqlite::Connection::open(path).unwrap();
    raw.execute(
        "UPDATE views SET config_json=? WHERE view_id=?",
        rusqlite::params![config, view_id],
    )
    .unwrap();
}

fn add_runbook(store: &dyn Store, agent: &str, indicator: &str, url: &str) {
    let rb = RunbookRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: agent.to_string(),
        indicator: indicator.to_string(),
        status: "red".to_string(),
        url: url.to_string(),
        created_at: 1000,
        ..RunbookRecord::default()
    };
    store.create_runbook(&rb).unwrap();
}

fn add_status(store: &dyn Store, agent: &str, indicator: &str, to: &str, at: i64) {
    let row = StatusHistoryRow {
        agent_id: agent.to_string(),
        indicator: indicator.to_string(),
        old_status: "grey".to_string(),
        new_status: to.to_string(),
        created_at: at,
        ..StatusHistoryRow::default()
    };
    store.insert_status_history(&row).unwrap();
}

struct ScopeFixture {
    /// The tenant whose admin makes the changes.
    tenant: i64,
    /// The tenant of the user outside it.
    other_tenant: i64,
    inside: i64,
    outside: i64,
}

fn scope_fixture(store: &dyn Store) -> ScopeFixture {
    let own_tenant = store.create_tenant("scope-own", 1).unwrap().unwrap();
    let other_tenant = store.create_tenant("scope-other", 1).unwrap().unwrap();
    let inside = store
        .create_user(own_tenant, "scope-inside@example.test", "hash", Level::Viewer)
        .unwrap()
        .unwrap();
    let outside = store
        .create_user(other_tenant, "scope-outside@example.test", "hash", Level::Viewer)
        .unwrap()
        .unwrap();
    for (user_id, token) in [(inside, "scope-inside-token"), (outside, "scope-outside-token")] {
        let session = SessionRecord {
            token: token.to_string(),
            user_id,
            created_at: 1000,
            expires_at: 999_999_999_999,
            ..SessionRecord::default()
        };
        store.create_session(&session).unwrap();
    }
    ScopeFixture {
        tenant: own_tenant,
        other_tenant,
        inside,
        outside,
    }
}

store_scenarios! {
    given_a_store_with_a_user_when_the_same_login_is_created_in_other_capitals_then_it_is_refused_without_an_error(store) {
        // GIVEN a store with a user
        store.create_user(GLOBAL_TENANT_ID, "alice@example.test", "hash", Level::Viewer).unwrap().unwrap();
        // WHEN the same login is created again, in other capitals
        let result = store.create_user(GLOBAL_TENANT_ID, "Alice@Example.test", "hash", Level::Viewer);
        // THEN it is refused as a taken login, not as a storage failure
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert!(!matches!(result, Err(StoreError::UniqueViolation(_))));
        assert_eq!(store.list_users(GLOBAL_TENANT_ID).unwrap().len(), 2);
    }

    given_a_store_when_a_tenant_is_created_twice_then_the_second_is_refused_and_the_first_is_kept(store) {
        // GIVEN a store
        // WHEN create_tenant is called twice with the same name
        let first = store.create_tenant("ops", 1).unwrap();
        let second = store.create_tenant("ops", 2).unwrap();
        // THEN the second is refused and the first tenant stays as it was
        assert!(first.is_some());
        assert_eq!(second, None);
        assert_eq!(store.get_tenant(first.unwrap()).unwrap().unwrap().created_at, 1);
    }

    given_alerts_with_a_shared_created_at_when_the_cursor_is_the_second_tied_alert_then_the_tied_lower_id_and_the_older_alert_follow(store) {
        // GIVEN alerts with a shared created_at
        store.upsert_agent(&make_agent("a")).unwrap();
        let old_alert = add_alert(store, "a", 100);
        let tie_a = add_alert(store, "a", 200);
        let tie_b = add_alert(store, "a", 200);
        add_alert(store, "a", 300);
        // WHEN the cursor is the second of the tied alerts
        let query = AlertQuery { before: Some(AlertCursor { created_at: 200, alert_id: tie_b }), ..AlertQuery::default() };
        let rows = store.query_alerts(&query).unwrap();
        // THEN the tied lower id and the older alert follow, newest first
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].alert_id, tie_a);
        assert_eq!(rows[1].alert_id, old_alert);
    }

    given_alerts_with_a_shared_created_at_when_the_cursor_is_combined_with_a_limit_then_the_limit_applies_after_the_cursor(store) {
        // GIVEN alerts with a shared created_at
        store.upsert_agent(&make_agent("a")).unwrap();
        add_alert(store, "a", 100);
        add_alert(store, "a", 200);
        let tie_b = add_alert(store, "a", 200);
        let new_alert = add_alert(store, "a", 300);
        // WHEN the cursor is combined with a limit
        let query = AlertQuery {
            before: Some(AlertCursor { created_at: 300, alert_id: new_alert }),
            limit: 1,
            ..AlertQuery::default()
        };
        let rows = store.query_alerts(&query).unwrap();
        // THEN the limit applies after the cursor
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].alert_id, tie_b);
    }

    given_agent_global_kind_exact_and_custom_runbooks_when_candidates_are_requested_then_they_are_ordered_agent_exact_global_kind_global_wildcard(store) {
        // GIVEN agent, global, kind, exact and wildcard runbooks plus a custom 'Auth' runbook
        add_agent(store, "a1");
        add_runbook(store, "", "*", "https://w/global-any");
        add_runbook(store, "", "disk", "https://w/global-disk");
        add_runbook(store, "a1", "disk:/", "https://w/agent-exact");
        add_runbook(store, "", "Auth", "https://w/auth");
        // WHEN the candidates for agent a1 and disk:/ are requested
        let found = store.get_runbook_candidates("a1", "disk:/", "red").unwrap();
        // THEN they are ordered agent exact, global kind, global wildcard
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].url, "https://w/agent-exact");
        assert_eq!(found[1].url, "https://w/global-disk");
        assert_eq!(found[2].url, "https://w/global-any");
        assert_eq!(store.get_runbook("a1", "disk:/", "red").unwrap().unwrap().url, "https://w/agent-exact");
    }

    given_agent_global_kind_exact_and_custom_runbooks_when_candidates_for_a_custom_kind_are_requested_then_the_custom_runbook_is_not_among_them(store) {
        // GIVEN agent, global, kind, exact and wildcard runbooks plus a custom 'Auth' runbook
        add_agent(store, "a1");
        add_runbook(store, "", "*", "https://w/global-any");
        add_runbook(store, "", "disk", "https://w/global-disk");
        add_runbook(store, "a1", "disk:/", "https://w/agent-exact");
        add_runbook(store, "", "Auth", "https://w/auth");
        // WHEN the candidates for the alert indicator Auth:Failure are requested
        let found = store.get_runbook_candidates("a1", "Auth:Failure", "red").unwrap();
        // THEN the custom Auth runbook is not among them
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://w/global-any");
    }

    given_two_agents_with_several_transitions_when_latest_statuses_are_read_then_there_is_one_row_per_agent_and_indicator_in_order(store) {
        // GIVEN two agents with several transitions, one indicator that has not changed for a long time
        add_agent(store, "agent-a");
        add_agent(store, "agent-b");
        add_status(store, "agent-b", "cpu", "green", 10);
        add_status(store, "agent-a", "disk:/", "green", 1);
        add_status(store, "agent-a", "cpu", "yellow", 2000);
        add_status(store, "agent-a", "cpu", "red", 3000);
        // a later insert with an earlier timestamp is still the newest row
        add_status(store, "agent-a", "cpu", "green", 1500);
        // WHEN the latest statuses of all agents are read
        let rows = store.latest_indicator_status_all().unwrap();
        // THEN there is one row per agent and indicator, ordered by agent then indicator
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].agent_id.as_str(), rows[0].indicator.as_str(), rows[0].new_status.as_str()), ("agent-a", "cpu", "green"));
        assert_eq!((rows[1].agent_id.as_str(), rows[1].indicator.as_str(), rows[1].new_status.as_str()), ("agent-a", "disk:/", "green"));
        assert_eq!((rows[2].agent_id.as_str(), rows[2].indicator.as_str()), ("agent-b", "cpu"));
    }

    given_no_status_history_when_latest_statuses_are_read_then_the_result_is_empty(store) {
        // GIVEN no status history
        // WHEN the latest statuses of all agents are read
        let rows = store.latest_indicator_status_all().unwrap();
        // THEN the result is empty
        assert!(rows.is_empty());
    }

    given_a_tenant_admin_when_disabling_a_user_outside_the_scope_then_it_is_refused_and_the_session_is_kept(store) {
        // GIVEN a tenant admin's tenant, a user inside it and a user outside it, each holding a session
        let fixture = scope_fixture(store);
        // WHEN the tenant admin disables the user outside their tenant
        let result = store.disable_user_and_revoke_sessions(fixture.outside, fixture.tenant).unwrap();
        // THEN the change is refused and that user keeps their session
        assert_eq!(result, OUT_OF_SCOPE);
        assert!(store.get_session("scope-outside-token", 2000).unwrap().is_some());
    }

    given_a_tenant_admin_when_disabling_a_user_inside_the_scope_then_the_user_is_disabled_and_the_session_is_gone_even_after_an_enable(store) {
        // GIVEN a tenant admin's tenant, a user inside it and a user outside it, each holding a session
        let fixture = scope_fixture(store);
        // WHEN the tenant admin disables the user inside their tenant
        let result = store.disable_user_and_revoke_sessions(fixture.inside, fixture.tenant).unwrap();
        // THEN the user is disabled and their session is gone, even after an enable
        assert_eq!(result, 1);
        assert!(store.get_user_by_login("scope-inside@example.test").unwrap().unwrap().disabled);
        assert_eq!(store.enable_user(fixture.inside, fixture.tenant).unwrap(), 1);
        assert!(store.get_session("scope-inside-token", 2000).unwrap().is_none());
    }

    given_a_tenant_admin_when_enabling_a_disabled_user_outside_the_scope_then_it_is_out_of_scope_and_the_user_stays_disabled(store) {
        // GIVEN a tenant admin's tenant, a user inside it and a user outside it, each holding a session
        let fixture = scope_fixture(store);
        assert_eq!(store.disable_user_and_revoke_sessions(fixture.outside, fixture.other_tenant).unwrap(), 1);
        // WHEN the tenant admin enables a disabled user outside their tenant
        let result = store.enable_user_and_revoke_sessions(fixture.outside, fixture.tenant).unwrap();
        // THEN the change is reported as out of scope and the user stays disabled
        assert_eq!(result, Some(OUT_OF_SCOPE));
        assert!(store.get_user_by_login("scope-outside@example.test").unwrap().unwrap().disabled);
    }

    given_a_tenant_admin_when_enabling_a_disabled_user_inside_the_scope_and_retrying_then_the_user_is_enabled_and_the_retry_revokes_nothing(store) {
        // GIVEN a tenant admin's tenant, a user inside it and a user outside it, each holding a session
        let fixture = scope_fixture(store);
        assert_eq!(store.disable_user_and_revoke_sessions(fixture.inside, fixture.tenant).unwrap(), 1);
        // WHEN the tenant admin enables a disabled user inside their tenant, and the enable is retried
        let first = store.enable_user_and_revoke_sessions(fixture.inside, fixture.tenant).unwrap();
        let retry = store.enable_user_and_revoke_sessions(fixture.inside, fixture.tenant).unwrap();
        // THEN the user is enabled and the retry revokes nothing
        assert_eq!(first, Some(0)); // disabling already revoked the session, so nothing was left
        assert_eq!(retry, Some(0));
        assert!(!store.get_user_by_login("scope-inside@example.test").unwrap().unwrap().disabled);
    }

    given_a_tenant_admin_when_enabling_an_unknown_user_then_the_store_reports_no_such_user(store) {
        // GIVEN a tenant admin's tenant
        let fixture = scope_fixture(store);
        // WHEN an unknown user is enabled under that tenant
        let result = store.enable_user_and_revoke_sessions(987_654, fixture.tenant).unwrap();
        // THEN the store reports no such user
        assert_eq!(result, None);
    }

    given_an_agent_with_no_known_address_when_seen_from_a_valid_address_then_the_address_is_stored(store) {
        // GIVEN an enrolled agent with no known address
        add_agent(store, "touch-ip");
        // WHEN it is seen from a valid address
        store.touch_agent("touch-ip", 1000, true, "203.0.113.9").unwrap();
        // THEN the address is stored
        assert_eq!(store.get_agent("touch-ip").unwrap().unwrap().ip_address, "203.0.113.9");
    }

    given_an_agent_with_a_known_address_when_seen_again_without_an_address_then_the_address_is_kept_and_last_seen_moves(store) {
        // GIVEN an enrolled agent seen from a valid address
        add_agent(store, "touch-ip");
        store.touch_agent("touch-ip", 1000, true, "203.0.113.9").unwrap();
        // WHEN it is seen again without a readable address
        store.touch_agent("touch-ip", 2000, true, "").unwrap();
        // THEN the last known address is kept and last_seen still moves
        let got = store.get_agent("touch-ip").unwrap().unwrap();
        assert_eq!(got.ip_address, "203.0.113.9");
        assert_eq!(got.last_seen, 2000);
    }
}

// ── SQLite only: reads the SQLite file or the SQLite-specific API directly ───

fn corrupt_view_store(dir: &std::path::Path, name: &str, view: &ViewRecord, config: &str) -> Box<dyn Store> {
    let path = db_path(dir, name);
    let store = sqlite_store(&path);
    store.upsert_agent(&make_agent("gone")).unwrap();
    let view_id = store.create_view(view).unwrap();
    set_view_config(&path, view_id, config);
    store
}

#[test]
fn given_a_view_with_a_corrupt_config_mentioning_the_agent_when_the_agent_is_deleted_then_the_delete_fails_and_rolls_back()
 {
    // GIVEN a file store with a view whose stored config is corrupt and mentions the agent
    let dir = tempfile::tempdir().unwrap();
    let store = corrupt_view_store(
        dir.path(),
        "corrupt-view.db",
        &view_of(&["gone"]),
        "{\"agent_ids\":[\"gone\"",
    );
    // WHEN the agent is deleted
    let result = store.delete_agent("gone");
    // THEN the delete fails and rolls back, so the agent still exists
    assert!(result.is_err());
    assert!(store.get_agent("gone").unwrap().is_some());
}

#[test]
fn given_a_corrupt_view_not_mentioning_the_agent_when_the_agent_is_deleted_then_it_is_deleted_normally() {
    // GIVEN a corrupt view that does not mention the agent
    let dir = tempfile::tempdir().unwrap();
    let store = corrupt_view_store(dir.path(), "corrupt-view-other.db", &view_of(&[]), "not json");
    // WHEN the agent is deleted
    store.delete_agent("gone").unwrap();
    // THEN the agent is deleted normally
    assert!(store.get_agent("gone").unwrap().is_none());
}

#[test]
fn given_a_view_with_other_agents_when_an_agent_is_deleted_then_only_that_id_is_removed() {
    // GIVEN a view whose config keeps other keys next to agent_ids
    let backend = support::store_backend::TestStore::sqlite_memory();
    let store = backend.store();
    store.upsert_agent(&make_agent("gone")).unwrap();
    let view_id = store.create_view(&view_of(&["gone", "stays"])).unwrap();
    // WHEN the agent is deleted
    store.delete_agent("gone").unwrap();
    // THEN only that id is removed
    assert_eq!(
        store.get_view(view_id).unwrap().unwrap().agent_ids,
        vec!["stays".to_string()]
    );
}

/// A file store whose `views` relation raises "integer overflow" when a row is
/// stepped, with an agent and a silence in place.
fn failing_views_store(dir: &std::path::Path) -> Box<dyn Store> {
    let path = db_path(dir, "failing-views.db");
    // One store stays open for the whole scenario, so its schema set-up never
    // runs against the replaced relation.
    let store = sqlite_store(&path);
    store.upsert_agent(&make_agent("gone")).unwrap();
    let silence = SilenceRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: "gone".to_string(),
        indicator: "*".to_string(),
        until_ms: 9_000_000_000_000,
        created_at: 1,
        ..SilenceRecord::default()
    };
    store.create_silence(&silence).unwrap();
    // Through a second connection, replace the views table by a SQL view whose
    // config_json raises an error when a row is stepped. Unlike a corrupt page,
    // this does not make SQLite roll the transaction back by itself, so only the
    // store's own error handling can.
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute_batch(
        "DROP TABLE views;\
         CREATE VIEW views AS SELECT 1 AS view_id, 'v' AS name, 1 AS owner_user_id, 0 AS is_public,\
         0 AS group_id, abs(-9223372036854775807-1) AS config_json, 1 AS created_at;",
    )
    .unwrap();
    store
}

#[test]
fn given_a_failing_views_relation_when_the_agent_is_deleted_then_the_delete_fails() {
    // GIVEN a file store whose views relation fails when it is read
    let dir = tempfile::tempdir().unwrap();
    let store = failing_views_store(dir.path());
    // WHEN the agent is deleted
    let result = store.delete_agent("gone");
    // THEN the delete fails instead of committing with the id left in the views
    assert!(result.is_err());
}

#[test]
fn given_a_failing_views_relation_when_the_agent_delete_fails_then_nothing_was_deleted() {
    // GIVEN a file store whose views relation fails when it is read
    let dir = tempfile::tempdir().unwrap();
    let store = failing_views_store(dir.path());
    // WHEN the agent is deleted
    let _ = store.delete_agent("gone");
    // THEN the agent and its silence are still there
    assert!(store.get_agent("gone").unwrap().is_some());
    assert_eq!(store.list_silences(GLOBAL_TENANT_ID).unwrap().len(), 1);
}

#[test]
fn given_one_store_shared_by_threads_when_each_creates_tenants_and_retries_an_existing_name_then_every_new_tenant_got_its_own_id_and_every_retry_was_refused()
 {
    // GIVEN one store shared by several threads and a tenant that already exists
    const THREADS: usize = 4;
    const ITERATIONS: usize = 100;
    let dir = tempfile::tempdir().unwrap();
    let store = sqlite_store(&db_path(dir.path(), "race.db"));
    assert!(store.create_tenant("existing", 1).unwrap().is_some());
    let retry_wrong = AtomicUsize::new(0);
    // WHEN each thread creates its own tenants and retries the existing name
    let created: Vec<Vec<(String, Option<i64>)>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|t| {
                let (store, retry_wrong) = (&store, &retry_wrong);
                scope.spawn(move || {
                    let mut mine = Vec::new();
                    for i in 0..ITERATIONS {
                        let name = format!("t-{t}-{i}");
                        let id = store.create_tenant(&name, 1).unwrap();
                        mine.push((name, id));
                        if store.create_tenant("existing", 1).unwrap().is_some() {
                            retry_wrong.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    mine
                })
            })
            .collect();
        workers.into_iter().map(|worker| worker.join().unwrap()).collect()
    });
    // THEN every new tenant got its own id with its three groups and every retry was refused
    assert_eq!(retry_wrong.load(Ordering::SeqCst), 0);
    let names: HashMap<i64, String> = store
        .list_tenants()
        .unwrap()
        .into_iter()
        .map(|tenant| (tenant.tenant_id, tenant.name))
        .collect();
    assert_eq!(names.len(), 2 + THREADS * ITERATIONS);
    for (name, id) in created.iter().flatten() {
        let id = id.expect("a new tenant is created");
        assert_eq!(names.get(&id), Some(name));
        assert_eq!(store.list_groups(id).unwrap().len(), 3);
    }
}
