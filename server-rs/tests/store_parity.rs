//! Behaviour that used to differ between SQLite and PostgreSQL: limits,
//! ordering, tie-breaks and pruning (port of the "Backend parity (#74 #75 #77
//! #80)" section of `server_tests/store_test.cpp`).

mod support;

use support::store_backend::{db_path, store_scenarios};
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::sqlite::SqliteStore;
use thewatcher_server::store::{
    AgentRecord, LogMatchRecord, METRICS_WINDOW_LIMIT, MaintenanceWindowRecord, MetricsRow, PRUNE_BATCH_ROWS,
    SessionRecord, StatusHistoryRow, Store,
};

fn add_agent(store: &dyn Store, id: &str) {
    let rec = AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("host-{id}"),
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
}

fn add_metric(store: &dyn Store, agent_id: &str, timestamp_ms: i64, marker: u8) {
    let row = MetricsRow {
        agent_id: agent_id.to_string(),
        timestamp_ms,
        metrics_cbor: vec![marker],
    };
    store.insert_metrics(&row).unwrap();
}

/// An agent "win-limit" with 3000 metric rows at timestamps 1..=3000.
fn agent_with_3000_rows(store: &dyn Store) {
    add_agent(store, "win-limit");
    for ts in 1..=3000 {
        add_metric(store, "win-limit", ts, 0);
    }
}

store_scenarios! {
    given_3000_rows_when_the_window_is_read_with_the_default_limit_then_it_holds_the_newest_rows_ascending(store) {
        // GIVEN an agent with 3000 metric rows at timestamps 1..3000
        agent_with_3000_rows(store);
        // WHEN the window is read with the default limit
        let rows = store.get_metrics_in_window("win-limit", 0, 10000, METRICS_WINDOW_LIMIT).unwrap();
        // THEN it holds the newest 2880 rows in ascending order
        assert_eq!(rows.len(), METRICS_WINDOW_LIMIT as usize);
        assert_eq!(rows.first().unwrap().timestamp_ms, 3000 - i64::from(METRICS_WINDOW_LIMIT) + 1);
        assert_eq!(rows.last().unwrap().timestamp_ms, 3000);
        assert!(rows.windows(2).all(|pair| pair[0].timestamp_ms < pair[1].timestamp_ms));
    }

    given_3000_rows_when_the_window_is_read_with_a_limit_of_3_then_it_holds_the_three_newest_oldest_first(store) {
        // GIVEN an agent with 3000 metric rows at timestamps 1..3000
        agent_with_3000_rows(store);
        // WHEN the window is read with an explicit limit of 3
        let rows = store.get_metrics_in_window("win-limit", 0, 10000, 3).unwrap();
        // THEN it holds the three newest rows, oldest first
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].timestamp_ms, 2998);
        assert_eq!(rows[2].timestamp_ms, 3000);
    }

    given_rows_with_gaps_and_ties_when_sampled_then_the_first_row_of_every_step_is_returned_oldest_first(store) {
        // GIVEN rows with a gap from 25 to 71, two at 40, and another agent's row
        add_agent(store, "sampled");
        add_agent(store, "other");
        for (ts, marker) in [(9, 1), (10, 2), (19, 3), (20, 4), (25, 5), (40, 6), (40, 7), (71, 8), (80, 9), (99, 10)] {
            add_metric(store, "sampled", ts, marker);
        }
        add_metric(store, "other", 30, 99);
        let sample = |since, until, step| -> Vec<(i64, u8)> {
            let rows = store.sample_metrics("sampled", since, until, step).unwrap();
            assert!(rows.iter().all(|row| row.agent_id == "sampled"));
            rows.iter().map(|row| (row.timestamp_ms, row.metrics_cbor[0])).collect()
        };

        // WHEN sampled every 10 ms, every ms, and with steps that select little or nothing
        // THEN each step gives its first row, the later insert winning the tie
        assert_eq!(sample(10, 80, 10), [(10, 2), (20, 4), (40, 7), (71, 8), (80, 9)]);
        // AND the window's own ends count: a step cut by the start gives its first row inside
        assert_eq!(sample(12, 70, 10), [(19, 3), (20, 4), (40, 7)]);
        assert_eq!(sample(9, 25, 1), [(9, 1), (10, 2), (19, 3), (20, 4), (25, 5)]);
        assert_eq!(sample(0, 1000, 1000), [(9, 1)]);
        assert!(sample(41, 70, 10).is_empty());
        assert!(sample(80, 10, 10).is_empty());
        assert!(sample(0, 1000, 0).is_empty());
        assert!(sample(0, 1000, -1).is_empty());
    }

    given_3000_rows_when_the_window_is_read_with_a_zero_or_negative_limit_then_nothing_is_returned(store) {
        // GIVEN an agent with 3000 metric rows at timestamps 1..3000
        agent_with_3000_rows(store);
        // WHEN the window is read with a zero or negative limit
        let zero = store.get_metrics_in_window("win-limit", 0, 10000, 0).unwrap();
        let negative = store.get_metrics_in_window("win-limit", 0, 10000, -1).unwrap();
        // THEN nothing is returned
        assert!(zero.is_empty());
        assert!(negative.is_empty());
    }

    given_metrics_history_and_log_matches_when_each_is_read_with_a_non_positive_limit_then_none_returns_rows(store) {
        // GIVEN an agent with metrics, status history and log matches
        add_agent(store, "neg-limit");
        add_metric(store, "neg-limit", 1, 0);
        store.insert_status_history(&StatusHistoryRow {
            agent_id: "neg-limit".into(),
            indicator: "cpu".into(),
            old_status: "green".into(),
            new_status: "red".into(),
            created_at: 1,
            ..StatusHistoryRow::default()
        }).unwrap();
        store.insert_log_match(&LogMatchRecord {
            agent_id: "neg-limit".into(),
            indicator_name: "log".into(),
            created_at: 1,
            ..LogMatchRecord::default()
        }).unwrap();
        // WHEN each is read with limit -1 or 0
        // THEN none returns rows, rather than SQLite returning all and PostgreSQL failing
        assert!(store.get_metrics("neg-limit", -1).unwrap().is_empty());
        assert!(store.get_metrics("neg-limit", 0).unwrap().is_empty());
        assert!(store.list_status_history("neg-limit", -1).unwrap().is_empty());
        assert!(store.list_log_matches("neg-limit", -1).unwrap().is_empty());
        assert_eq!(store.get_metrics("neg-limit", 1).unwrap().len(), 1);
    }

    given_two_transitions_with_the_same_created_at_when_read_then_the_one_inserted_last_wins_and_is_listed_first(store) {
        // GIVEN two transitions for one indicator with the same created_at
        add_agent(store, "tie-agent");
        let first = StatusHistoryRow {
            agent_id: "tie-agent".into(),
            indicator: "cpu".into(),
            old_status: "green".into(),
            new_status: "yellow".into(),
            created_at: 5000,
            ..StatusHistoryRow::default()
        };
        store.insert_status_history(&first).unwrap();
        let second = StatusHistoryRow {
            old_status: "yellow".into(),
            new_status: "red".into(),
            ..first.clone()
        };
        store.insert_status_history(&second).unwrap();
        // WHEN the latest status and the history are read
        let latest = store.latest_status_for_indicator("tie-agent", "cpu").unwrap();
        let history = store.list_status_history("tie-agent", 10).unwrap();
        // THEN the transition inserted last wins and is listed first
        assert_eq!(latest.unwrap().new_status, "red");
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].new_status, "red");
        assert_eq!(history[1].new_status, "yellow");
    }

    given_statuses_of_two_agents_when_the_first_per_indicator_is_read_then_each_has_its_oldest_time_sorted_by_name(store) {
        // GIVEN an agent with two indicators, one of them with two rows, and another agent's older row
        add_agent(store, "firsts");
        add_agent(store, "firsts-other");
        for (agent, indicator, created_at) in [
            ("firsts", "process:nginx", 300),
            ("firsts", "cpu", 200),
            ("firsts", "process:nginx", 100),
            ("firsts-other", "cpu", 1),
        ] {
            store.insert_status_history(&StatusHistoryRow {
                agent_id: agent.into(),
                indicator: indicator.into(),
                old_status: "grey".into(),
                new_status: "green".into(),
                created_at,
                ..StatusHistoryRow::default()
            }).unwrap();
        }
        // WHEN the first status per indicator is read
        let firsts = store.first_status_per_indicator("firsts").unwrap();
        // THEN each of its indicators is there once, with its oldest time
        assert_eq!(firsts, [("cpu".to_string(), 200), ("process:nginx".to_string(), 100)]);
        assert!(store.first_status_per_indicator("nobody").unwrap().is_empty());
    }

    given_agents_with_tied_newest_timestamps_when_latest_metrics_are_read_then_each_agent_appears_once_sorted_by_id(store) {
        // GIVEN two agents, one with two rows at the same newest timestamp
        add_agent(store, "lm-b");
        add_agent(store, "lm-a");
        add_metric(store, "lm-a", 100, 1);
        add_metric(store, "lm-a", 200, 2);
        add_metric(store, "lm-a", 200, 3);
        add_metric(store, "lm-b", 50, 9);
        // WHEN latest_metrics is read
        let rows = store.latest_metrics().unwrap();
        // THEN each agent appears once, the later insert wins a tie, and agents are sorted by id
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].agent_id, "lm-a");
        assert_eq!(rows[0].metrics_cbor, vec![3]);
        assert_eq!(rows[1].agent_id, "lm-b");
    }

    given_logins_differing_in_case_when_users_are_listed_then_they_are_in_lower_case_order(store) {
        // GIVEN users whose logins differ in case
        for login in ["Zed@example.test", "amy@example.test", "Bob@example.test"] {
            store.create_user(GLOBAL_TENANT_ID, login, "hash", Level::Viewer).unwrap().unwrap();
        }
        // WHEN they are listed
        let users = store.list_users(GLOBAL_TENANT_ID).unwrap();
        // THEN they are ordered by the lower-cased login, regardless of the database collation
        let logins: Vec<String> = users.into_iter().map(|u| u.login).collect();
        assert_eq!(
            logins,
            ["amy@example.test", "Bob@example.test", "thewatcher", "Zed@example.test"]
        );
    }

    given_three_overlapping_windows_when_the_active_windows_are_read_then_the_newest_start_is_first(store) {
        // GIVEN three overlapping windows
        let mut window = MaintenanceWindowRecord {
            tenant_id: GLOBAL_TENANT_ID,
            agent_id: "*".into(),
            end_ms: 10000,
            start_ms: 100,
            ..MaintenanceWindowRecord::default()
        };
        store.create_maintenance_window(&window).unwrap();
        window.start_ms = 300;
        store.create_maintenance_window(&window).unwrap();
        window.start_ms = 200;
        store.create_maintenance_window(&window).unwrap();
        // WHEN the active windows are read
        let windows = store.active_maintenance_windows(500).unwrap();
        // THEN they are ordered by start time, newest first
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].start_ms, 300);
        assert_eq!(windows[1].start_ms, 200);
        assert_eq!(windows[2].start_ms, 100);
    }

    given_a_stored_session_when_another_is_created_with_the_same_token_then_the_new_expiry_applies(store) {
        // GIVEN a stored session
        let admin = store.get_user_by_login("thewatcher").unwrap().unwrap();
        let mut session = SessionRecord {
            token: "dup-token".into(),
            user_id: admin.user_id,
            created_at: 1000,
            expires_at: 5000,
            ..SessionRecord::default()
        };
        store.create_session(&session).unwrap();
        // WHEN another session is created with the same token and a later expiry
        session.expires_at = 9000;
        store.create_session(&session).unwrap();
        // THEN the new expiry is the one that applies
        let got = store.get_session("dup-token", 6000).unwrap().unwrap();
        assert_eq!(got.expires_at, 9000);
    }

    given_more_old_rows_than_one_batch_when_metrics_are_pruned_then_only_rows_at_or_after_the_cutoff_remain(store) {
        // GIVEN more old rows than one prune batch, plus newer rows for two agents
        add_agent(store, "prune-a");
        add_agent(store, "prune-b");
        let old_rows = i64::from(PRUNE_BATCH_ROWS) + 500;
        for i in 1..=old_rows {
            add_metric(store, if i % 2 == 1 { "prune-a" } else { "prune-b" }, i, 0);
        }
        add_metric(store, "prune-a", 1_000_000, 0);
        add_metric(store, "prune-b", 1_000_000, 0);
        // WHEN metrics before the cutoff are pruned
        store.prune_metrics_before(500_000).unwrap();
        // THEN only the rows at or after the cutoff remain
        assert_eq!(store.count_metrics_in_window("prune-a", 0, 2_000_000).unwrap(), 1);
        assert_eq!(store.count_metrics_in_window("prune-b", 0, 2_000_000).unwrap(), 1);
    }

    given_three_agents_seen_at_the_same_instant_when_listed_then_ties_are_broken_by_agent_id(store) {
        // GIVEN three agents seen at the same instant
        for id in ["stable-c", "stable-a", "stable-b"] {
            let rec = AgentRecord {
                agent_id: id.to_string(),
                last_seen: 777,
                ..AgentRecord::default()
            };
            store.upsert_agent(&rec).unwrap();
        }
        // WHEN agents are listed
        let agents = store.list_agents().unwrap();
        // THEN ties are broken by agent id
        assert_eq!(agents.len(), 3);
        assert_eq!(agents[0].agent_id, "stable-a");
        assert_eq!(agents[1].agent_id, "stable-b");
        assert_eq!(agents[2].agent_id, "stable-c");
    }
}

// SQLite only: reads the database catalogue directly.
#[test]
fn given_a_file_backed_store_when_the_catalogue_is_read_then_the_hot_path_indexes_exist() {
    // GIVEN a file-backed store
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), "indexes.db");
    drop(SqliteStore::open(&path, &crate::support::initial_admin_password).unwrap());

    // WHEN the database catalogue is read
    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='index';")
        .unwrap();
    let names: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();

    // THEN the indexes for pruning, alert lookups, group cascades, tenant scopes and sessions exist
    for index in [
        "idx_metrics_ts",
        "idx_alerts_agent_indicator",
        "idx_users_tenant",
        "idx_agents_tenant",
        "idx_user_groups_group",
        "idx_sessions_expires",
        "idx_sessions_user",
    ] {
        assert!(names.iter().any(|name| name == index), "missing index {index}");
    }
}
