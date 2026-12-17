//! Metrics pruning, log matches, views, metrics windows, session expiry, agent
//! deletion cascade, silences and runbooks (port of the middle part of
//! `server_tests/store_test.cpp`, "Metrics pruning" to "Runbook CRUD").

mod support;

use support::store_backend::store_scenarios;
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::{
    AgentRecord, AlertRecord, LogMatchRecord, MetricsRow, RunbookRecord, SessionRecord, SilenceRecord,
    StatusHistoryRow, Store, ViewRecord,
};

fn approved_agent(store: &dyn Store, id: &str) {
    let agent = AgentRecord {
        agent_id: id.to_string(),
        hostname: "host".to_string(),
        approved: true,
        ..AgentRecord::default()
    };
    store.upsert_agent(&agent).unwrap();
}

fn metric(store: &dyn Store, agent_id: &str, timestamp_ms: i64, cbor: u8) {
    let row = MetricsRow {
        agent_id: agent_id.to_string(),
        timestamp_ms,
        metrics_cbor: vec![cbor],
    };
    store.insert_metrics(&row).unwrap();
}

fn prune_fixture(store: &dyn Store) {
    approved_agent(store, "agent-prune");
    metric(store, "agent-prune", 1000, 1);
    metric(store, "agent-prune", 2000, 2);
    metric(store, "agent-prune", 3000, 3);
}

fn log_match(agent_id: &str, created_at: i64, line: &str) -> LogMatchRecord {
    LogMatchRecord {
        agent_id: agent_id.to_string(),
        indicator_name: "log:error".to_string(),
        path: "/var/log/app.log".to_string(),
        matched_line: line.to_string(),
        severity: "red".to_string(),
        created_at,
        ..LogMatchRecord::default()
    }
}

fn view(owner: i64, name: &str, is_public: bool, created_at: i64) -> ViewRecord {
    ViewRecord {
        tenant_id: GLOBAL_TENANT_ID,
        owner_user_id: owner,
        name: name.to_string(),
        is_public,
        created_at,
        ..ViewRecord::default()
    }
}

fn alert(agent_id: &str, indicator: &str, old: &str, new: &str, created_at: i64) -> AlertRecord {
    AlertRecord {
        agent_id: agent_id.to_string(),
        indicator: indicator.to_string(),
        old_status: old.to_string(),
        new_status: new.to_string(),
        created_at,
        ..AlertRecord::default()
    }
}

fn ids(views: &[ViewRecord]) -> Vec<&str> {
    views.iter().map(|v| v.name.as_str()).collect()
}

// ── Metrics pruning ──────────────────────────────────────────────────────────

store_scenarios! {
    given_three_metrics_rows_when_pruned_with_cutoff_2500_then_only_the_newest_remains(store) {
        // GIVEN three metrics rows at different timestamps
        prune_fixture(store);
        // WHEN pruning with cutoff=2500
        store.prune_metrics_before(2500).unwrap();
        // THEN only the row at timestamp 3000 remains
        let rows = store.get_metrics("agent-prune", 100).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].timestamp_ms, 3000);
    }

    given_three_metrics_rows_when_pruned_with_cutoff_0_then_all_remain(store) {
        // GIVEN three metrics rows at different timestamps
        prune_fixture(store);
        // WHEN pruning with cutoff=0
        store.prune_metrics_before(0).unwrap();
        // THEN all three rows remain
        assert_eq!(store.get_metrics("agent-prune", 100).unwrap().len(), 3);
    }

    given_three_metrics_rows_when_pruned_with_cutoff_4000_then_no_rows_remain(store) {
        // GIVEN three metrics rows at different timestamps
        prune_fixture(store);
        // WHEN pruning with cutoff=4000
        store.prune_metrics_before(4000).unwrap();
        // THEN no rows remain
        assert!(store.get_metrics("agent-prune", 100).unwrap().is_empty());
    }

    // ── Alert acknowledgment prevents escalation ─────────────────────────────

    given_an_acknowledged_and_an_unacknowledged_old_alert_when_escalated_then_only_the_unacknowledged_one_is_escalated(store) {
        // GIVEN one acknowledged and one unacknowledged alert both older than the cutoff
        let agent = AgentRecord {
            agent_id: "agent-esc-ack".to_string(),
            approved: true,
            first_seen: 1,
            last_seen: 1,
            ..AgentRecord::default()
        };
        store.upsert_agent(&agent).unwrap();
        let acked_id = store.insert_alert(&alert("agent-esc-ack", "cpu", "green", "red", 1000)).unwrap();
        store.acknowledge_alert(acked_id, "operator1", 1500, "acknowledged").unwrap();
        store.insert_alert(&alert("agent-esc-ack", "memory", "green", "amber", 1000)).unwrap();
        // WHEN escalate_old_alerts is called with a cutoff that covers both alerts
        store.escalate_old_alerts(GLOBAL_TENANT_ID, 5000, 9000).unwrap();
        // THEN only the unacknowledged alert is escalated
        let alerts = store.list_alerts(false).unwrap();
        let cpu = alerts.iter().find(|a| a.indicator == "cpu").unwrap();
        let mem = alerts.iter().find(|a| a.indicator == "memory").unwrap();
        assert_eq!(cpu.escalated_at, 0);
        assert_eq!(mem.escalated_at, 9000);
    }

    // ── Log match CRUD ───────────────────────────────────────────────────────

    given_an_agent_when_a_log_match_is_inserted_then_list_log_matches_returns_it(store) {
        // GIVEN an agent
        approved_agent(store, "log-agent");
        // WHEN a log match is inserted for that agent
        let rec = LogMatchRecord { created_at: 5000, matched_line: "ERROR: connection refused".to_string(), ..log_match("log-agent", 5000, "") };
        store.insert_log_match(&rec).unwrap();
        // THEN list_log_matches returns it
        let matches = store.list_log_matches("log-agent", 10).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].agent_id, "log-agent");
        assert_eq!(matches[0].indicator_name, "log:error");
        assert_eq!(matches[0].path, "/var/log/app.log");
        assert_eq!(matches[0].matched_line, "ERROR: connection refused");
        assert_eq!(matches[0].severity, "red");
        assert_eq!(matches[0].created_at, 5000);
    }

    given_several_log_matches_when_listed_with_a_limit_then_the_limit_is_respected_newest_first(store) {
        // GIVEN an agent with five log matches
        approved_agent(store, "log-agent");
        for i in 0..5 {
            let rec = LogMatchRecord {
                indicator_name: "log:warn".to_string(),
                severity: "yellow".to_string(),
                ..log_match("log-agent", 1000 + i, &format!("WARN line {i}"))
            };
            store.insert_log_match(&rec).unwrap();
        }
        // WHEN a limit of 3 is applied
        let matches = store.list_log_matches("log-agent", 3).unwrap();
        // THEN the limit is respected and newest entries come first
        assert_eq!(matches.len(), 3);
        assert!(matches[0].created_at >= matches[1].created_at);
        assert!(matches[1].created_at >= matches[2].created_at);
    }

    given_an_agent_without_log_matches_when_listed_then_an_empty_vector_is_returned(store) {
        // GIVEN an agent with no log matches
        approved_agent(store, "log-agent");
        // WHEN list_log_matches is called
        // THEN an empty vector is returned
        assert!(store.list_log_matches("log-agent", 10).unwrap().is_empty());
    }

    given_two_agents_with_log_matches_when_listing_agent_a_then_only_its_match_is_returned(store) {
        // GIVEN a store with two agents each with a log match
        for id in ["agent-A", "agent-B"] {
            approved_agent(store, id);
            store.insert_log_match(&log_match(id, 1000, &format!("line from {id}"))).unwrap();
        }
        // WHEN list_log_matches is called for agent-A
        let matches = store.list_log_matches("agent-A", 10).unwrap();
        // THEN only agent-A's match is returned
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].agent_id, "agent-A");
        assert_eq!(matches[0].matched_line, "line from agent-A");
    }

    // ── Custom views CRUD ────────────────────────────────────────────────────

    given_a_private_view_when_it_is_read_then_get_view_returns_the_record(store) {
        // GIVEN a user and a private view with two agents
        let uid = store.create_user(GLOBAL_TENANT_ID, "view-owner@example.test", "hash", Level::Operator).unwrap().unwrap();
        let v = ViewRecord { agent_ids: vec!["agent-1".into(), "agent-2".into()], ..view(uid, "My Servers", false, 1000) };
        // WHEN the view is created
        let view_id = store.create_view(&v).unwrap();
        // THEN get_view returns the record
        let got = store.get_view(view_id).unwrap().unwrap();
        assert_eq!(got.view_id, view_id);
        assert_eq!(got.name, "My Servers");
        assert_eq!(got.owner_user_id, uid);
        assert_eq!(got.owner_login, "view-owner@example.test");
        assert!(!got.is_public);
        assert_eq!(got.agent_ids.len(), 2);
    }

    given_a_users_views_when_the_user_is_deleted_then_the_private_ones_go_and_the_public_ones_stay(store) {
        // GIVEN a user with a private and a public view
        let uid = store.create_user(GLOBAL_TENANT_ID, "leaver@example.test", "hash", Level::Operator).unwrap().unwrap();
        let private_id = store.create_view(&view(uid, "Mine", false, 1000)).unwrap();
        let public_id = store.create_view(&view(uid, "Shared", true, 1000)).unwrap();
        // WHEN the user is deleted
        assert_eq!(store.delete_user(uid, GLOBAL_TENANT_ID).unwrap(), 1);
        // THEN the private view, which nobody else could reach, is gone; the public one stays with the tenant
        assert!(store.get_view(private_id).unwrap().is_none());
        assert!(store.get_view(public_id).unwrap().is_some());
    }

    given_a_private_view_when_the_owner_lists_views_then_it_is_included(store) {
        // GIVEN a user and a private view
        let uid = store.create_user(GLOBAL_TENANT_ID, "view-owner@example.test", "hash", Level::Operator).unwrap().unwrap();
        let view_id = store.create_view(&view(uid, "My Servers", false, 1000)).unwrap();
        // WHEN list_views is called for the owner
        let views = store.list_views(GLOBAL_TENANT_ID, uid).unwrap();
        // THEN it includes the view
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].view_id, view_id);
    }

    given_a_private_view_when_it_is_updated_then_get_view_reflects_the_changes(store) {
        // GIVEN a user and a private view
        let uid = store.create_user(GLOBAL_TENANT_ID, "view-owner@example.test", "hash", Level::Operator).unwrap().unwrap();
        let v = ViewRecord { agent_ids: vec!["agent-1".into(), "agent-2".into()], ..view(uid, "My Servers", false, 1000) };
        let view_id = store.create_view(&v).unwrap();
        // WHEN it is updated with new name and agents
        let mut rec = store.get_view(view_id).unwrap().unwrap();
        rec.name = "Renamed View".to_string();
        rec.agent_ids = vec!["agent-3".to_string()];
        rec.is_public = true;
        store.update_view(&rec).unwrap();
        // THEN get_view reflects the changes
        let updated = store.get_view(view_id).unwrap().unwrap();
        assert_eq!(updated.name, "Renamed View");
        assert!(updated.is_public);
        assert_eq!(updated.agent_ids, vec!["agent-3".to_string()]);
    }

    given_a_private_view_when_it_is_deleted_then_get_view_returns_none(store) {
        // GIVEN a user and a private view
        let uid = store.create_user(GLOBAL_TENANT_ID, "view-owner@example.test", "hash", Level::Operator).unwrap().unwrap();
        let view_id = store.create_view(&view(uid, "My Servers", false, 1000)).unwrap();
        // WHEN the view is deleted
        store.delete_view(view_id).unwrap();
        // THEN get_view returns none
        assert!(store.get_view(view_id).unwrap().is_none());
    }

    given_a_private_view_when_it_is_deleted_then_list_views_for_the_owner_is_empty(store) {
        // GIVEN a user and a private view
        let uid = store.create_user(GLOBAL_TENANT_ID, "view-owner@example.test", "hash", Level::Operator).unwrap().unwrap();
        let view_id = store.create_view(&view(uid, "My Servers", false, 1000)).unwrap();
        // WHEN the view is deleted
        store.delete_view(view_id).unwrap();
        // THEN list_views for the owner is empty
        assert!(store.list_views(GLOBAL_TENANT_ID, uid).unwrap().is_empty());
    }

    given_private_and_public_views_when_user_a_lists_views_then_own_private_and_public_ones_are_returned(store) {
        // GIVEN two users each with a private view, and one public view of user-b
        let (uid_a, _uid_b) = three_views(store);
        // WHEN list_views is called for user-a
        let views = store.list_views(GLOBAL_TENANT_ID, uid_a).unwrap();
        // THEN user-a sees their own private view and user-b's public view
        assert_eq!(views.len(), 2);
        assert!(ids(&views).contains(&"Private A"));
        assert!(ids(&views).contains(&"Public B"));
    }

    given_private_and_public_views_when_user_a_lists_views_then_user_bs_private_view_is_hidden(store) {
        // GIVEN two users each with a private view, and one public view of user-b
        let (uid_a, _uid_b) = three_views(store);
        // WHEN list_views is called for user-a
        let views = store.list_views(GLOBAL_TENANT_ID, uid_a).unwrap();
        // THEN user-a does not see user-b's private view
        assert!(!ids(&views).contains(&"Private B"));
    }

    given_private_and_public_views_when_user_b_lists_views_then_user_as_private_view_is_hidden(store) {
        // GIVEN two users each with a private view, and one public view of user-b
        let (_uid_a, uid_b) = three_views(store);
        // WHEN list_views is called for user-b
        let views = store.list_views(GLOBAL_TENANT_ID, uid_b).unwrap();
        // THEN user-b sees both their own views but not user-a's private view
        assert_eq!(views.len(), 2);
        assert!(!ids(&views).contains(&"Private A"));
    }

    given_an_empty_store_when_an_unknown_view_is_read_then_none_is_returned(store) {
        // GIVEN an empty store
        // WHEN get_view is called with a non-existent id
        let result = store.get_view(9999).unwrap();
        // THEN none is returned
        assert!(result.is_none());
    }

    // ── get_metrics_in_window boundaries ─────────────────────────────────────

    given_four_metrics_rows_when_the_window_covers_the_middle_two_then_both_boundary_rows_are_included(store) {
        // GIVEN a store with four metrics rows at distinct timestamps
        window_fixture(store);
        // WHEN the window exactly covers [2000, 3000]
        let rows = store.get_metrics_in_window("win-agent", 2000, 3000, 2880).unwrap();
        // THEN both boundary rows are included (>= and <=)
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| r.timestamp_ms == 2000));
        assert!(rows.iter().any(|r| r.timestamp_ms == 3000));
    }

    given_four_metrics_rows_when_the_window_covers_a_single_timestamp_then_exactly_one_row_is_returned(store) {
        // GIVEN a store with four metrics rows at distinct timestamps
        window_fixture(store);
        // WHEN the window covers only [2000, 2000]
        let rows = store.get_metrics_in_window("win-agent", 2000, 2000, 2880).unwrap();
        // THEN exactly one row is returned
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].timestamp_ms, 2000);
    }

    given_four_metrics_rows_when_since_is_after_until_then_no_rows_are_returned(store) {
        // GIVEN a store with four metrics rows at distinct timestamps
        window_fixture(store);
        // WHEN the window is empty (since > until)
        let rows = store.get_metrics_in_window("win-agent", 3000, 2000, 2880).unwrap();
        // THEN no rows are returned
        assert!(rows.is_empty());
    }

    given_an_agent_without_metrics_when_the_window_is_queried_then_an_empty_vector_is_returned(store) {
        // GIVEN a store with an agent but no metrics
        approved_agent(store, "no-rows");
        // WHEN the window is queried
        let rows = store.get_metrics_in_window("no-rows", 0, 9_999_999, 2880).unwrap();
        // THEN an empty vector is returned
        assert!(rows.is_empty());
    }

    // ── Re-acknowledging an alert ────────────────────────────────────────────

    given_an_acknowledged_alert_when_acknowledged_again_then_the_latest_ack_metadata_replaces_the_previous_one(store) {
        // GIVEN a store with an acknowledged alert
        let agent = AgentRecord { agent_id: "agent-reack".to_string(), approved: true, first_seen: 1, last_seen: 1, ..AgentRecord::default() };
        store.upsert_agent(&agent).unwrap();
        let id = store.insert_alert(&alert("agent-reack", "cpu", "green", "red", 100)).unwrap();
        store.acknowledge_alert(id, "alice", 200, "first ack").unwrap();
        // WHEN the same alert is acknowledged again by a different operator
        store.acknowledge_alert(id, "bob", 500, "second ack").unwrap();
        // THEN the latest ack metadata replaces the previous one
        let alerts = store.list_alerts(false).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].acknowledged_by, "bob");
        assert_eq!(alerts[0].acknowledged_at, 500);
        assert_eq!(alerts[0].note, "second ack");
    }

    // ── Session expiry ───────────────────────────────────────────────────────

    given_a_session_expiring_at_5000_when_read_before_expiry_then_the_session_is_returned(store) {
        // GIVEN the built-in admin with a session expiring at t=5000
        let admin = expiring_session(store);
        // WHEN get_session is called before expiry (now_ms=4999)
        let result = store.get_session("tok-expiry", 4999).unwrap();
        // THEN the session record is returned
        assert_eq!(result.unwrap().login, admin);
    }

    given_a_session_expiring_at_5000_when_read_exactly_at_expiry_then_none_is_returned(store) {
        // GIVEN the built-in admin with a session expiring at t=5000
        expiring_session(store);
        // WHEN get_session is called exactly at expiry (expires_at > now_ms is false)
        let result = store.get_session("tok-expiry", 5000).unwrap();
        // THEN the session is expired and none is returned
        assert!(result.is_none());
    }

    given_a_session_expiring_at_5000_when_read_after_expiry_then_none_is_returned(store) {
        // GIVEN the built-in admin with a session expiring at t=5000
        expiring_session(store);
        // WHEN get_session is called after expiry (now_ms=6000)
        let result = store.get_session("tok-expiry", 6000).unwrap();
        // THEN none is returned
        assert!(result.is_none());
    }

    given_a_disabled_user_with_an_active_session_when_the_session_is_read_then_none_is_returned(store) {
        // GIVEN a disabled user who has an active session
        let uid = store.create_user(GLOBAL_TENANT_ID, "locked-user@example.test", "hash", Level::Operator).unwrap().unwrap();
        let session = SessionRecord {
            token: "tok-disabled".to_string(),
            user_id: uid,
            created_at: 1000,
            expires_at: 9_999_999,
            ..SessionRecord::default()
        };
        store.create_session(&session).unwrap();
        store.disable_user(uid, GLOBAL_TENANT_ID).unwrap();
        // WHEN get_session is called with the valid token
        let result = store.get_session("tok-disabled", 5000).unwrap();
        // THEN none is returned because the user is disabled
        assert!(result.is_none());
    }

    // ── Agent deletion cascade ───────────────────────────────────────────────

    given_an_agent_with_data_when_it_is_deleted_then_the_agent_is_gone(store) {
        // GIVEN an agent with metrics, an alert and status history
        cascade_fixture(store);
        // WHEN the agent is deleted
        store.delete_agent("cascade-agent").unwrap();
        // THEN the agent is gone
        assert!(store.get_agent("cascade-agent").unwrap().is_none());
    }

    given_an_agent_with_data_when_it_is_deleted_then_its_metrics_are_removed(store) {
        // GIVEN an agent with metrics, an alert and status history
        cascade_fixture(store);
        // WHEN the agent is deleted
        store.delete_agent("cascade-agent").unwrap();
        // THEN its metrics are removed by cascade
        assert!(store.get_metrics("cascade-agent", 100).unwrap().is_empty());
    }

    given_an_agent_with_data_when_it_is_deleted_then_its_alerts_are_removed(store) {
        // GIVEN an agent with metrics, an alert and status history
        cascade_fixture(store);
        // WHEN the agent is deleted
        store.delete_agent("cascade-agent").unwrap();
        // THEN its alerts are removed by cascade
        assert!(store.list_alerts(true).unwrap().iter().all(|a| a.agent_id != "cascade-agent"));
    }

    given_an_agent_with_data_when_it_is_deleted_then_its_status_history_is_removed(store) {
        // GIVEN an agent with metrics, an alert and status history
        cascade_fixture(store);
        // WHEN the agent is deleted
        store.delete_agent("cascade-agent").unwrap();
        // THEN its status history is removed by cascade
        assert!(store.list_status_history("cascade-agent", 100).unwrap().is_empty());
    }

    // ── mark_agents_offline_before with no matches ───────────────────────────

    given_a_recently_seen_connected_agent_when_marking_offline_before_an_earlier_cutoff_then_it_stays_connected(store) {
        // GIVEN an agent whose last_seen is recent
        let agent = AgentRecord {
            agent_id: "fresh-agent".to_string(),
            approved: true,
            connected: true,
            last_seen: 9000,
            first_seen: 1,
            ..AgentRecord::default()
        };
        store.upsert_agent(&agent).unwrap();
        // WHEN mark_agents_offline_before is called with a cutoff before last_seen
        store.mark_agents_offline_before(8000).unwrap();
        // THEN the agent remains connected
        assert!(store.get_agent("fresh-agent").unwrap().unwrap().connected);
    }

    // ── View with empty agent list ───────────────────────────────────────────

    given_a_view_with_no_agent_ids_when_it_is_read_then_the_agent_list_is_empty(store) {
        // GIVEN a user
        let uid = store.create_user(GLOBAL_TENANT_ID, "empty-view-owner@example.test", "hash", Level::Operator).unwrap().unwrap();
        // WHEN a view is created with no agent ids
        let view_id = store.create_view(&view(uid, "Empty View", false, 1000)).unwrap();
        // THEN get_view returns the record with an empty agent list
        let got = store.get_view(view_id).unwrap().unwrap();
        assert!(got.agent_ids.is_empty());
        assert_eq!(got.name, "Empty View");
    }

    // ── Silence rule expiry boundary ─────────────────────────────────────────

    given_a_silence_expiring_at_10000_when_checked_at_9999_then_it_is_silenced(store) {
        // GIVEN a silence rule expiring at t=10000
        expiring_silence(store);
        approved_agent(store, "any-agent");
        // THEN is_silenced returns true just before expiry
        assert!(store.is_silenced("any-agent", "cpu", 9999).unwrap());
    }

    given_a_silence_expiring_at_10000_when_checked_at_10000_then_it_is_not_silenced(store) {
        // GIVEN a silence rule expiring at t=10000
        expiring_silence(store);
        approved_agent(store, "any-agent");
        // THEN is_silenced returns false exactly at until_ms (until_ms > now_ms)
        assert!(!store.is_silenced("any-agent", "cpu", 10_000).unwrap());
    }

    given_a_silence_expiring_at_10000_when_checked_at_10001_then_it_is_not_silenced(store) {
        // GIVEN a silence rule expiring at t=10000
        expiring_silence(store);
        approved_agent(store, "any-agent");
        // THEN is_silenced returns false after expiry
        assert!(!store.is_silenced("any-agent", "cpu", 10_001).unwrap());
    }

    // ── approve_agent overrides a previous rejection ─────────────────────────

    given_a_rejected_agent_when_approved_then_it_is_approved_and_no_longer_rejected(store) {
        // GIVEN a store with a rejected agent
        let agent = AgentRecord {
            agent_id: "rejected-agent".to_string(),
            hostname: "bad-host".to_string(),
            first_seen: 1,
            last_seen: 1,
            ..AgentRecord::default()
        };
        store.upsert_agent(&agent).unwrap();
        store.reject_agent("rejected-agent").unwrap();
        assert!(store.get_agent("rejected-agent").unwrap().unwrap().rejected);
        // WHEN approve_agent is called on the rejected agent
        store.approve_agent("rejected-agent").unwrap();
        // THEN the agent is approved and the rejected flag is cleared
        let got = store.get_agent("rejected-agent").unwrap().unwrap();
        assert!(got.approved);
        assert!(!got.rejected);
    }

    // ── list_views for user with no views ────────────────────────────────────

    given_only_another_users_private_view_when_listing_for_a_user_without_views_then_the_list_is_empty(store) {
        // GIVEN two users, only user-b with a private view
        let uid_a = store.create_user(GLOBAL_TENANT_ID, "user-no-views-a@example.test", "ha", Level::Operator).unwrap().unwrap();
        let uid_b = store.create_user(GLOBAL_TENANT_ID, "user-no-views-b@example.test", "hb", Level::Operator).unwrap().unwrap();
        store.create_view(&view(uid_b, "B Private", false, 1000)).unwrap();
        // WHEN list_views is called for user-a
        let views = store.list_views(GLOBAL_TENANT_ID, uid_a).unwrap();
        // THEN an empty list is returned (no public views exist)
        assert!(views.is_empty());
    }

    // ── Runbook CRUD ─────────────────────────────────────────────────────────

    given_an_empty_store_when_runbooks_are_listed_then_none_are_returned(store) {
        // GIVEN an empty store
        // WHEN no runbooks have been created
        // THEN list_runbooks returns an empty list
        assert!(store.list_runbooks(GLOBAL_TENANT_ID).unwrap().is_empty());
    }

    given_a_created_runbook_when_runbooks_are_listed_then_it_is_returned(store) {
        // GIVEN an empty store
        // WHEN a runbook is created for indicator=cpu status=red
        let id = store.create_runbook(&cpu_runbook()).unwrap();
        // THEN list_runbooks returns it
        let list = store.list_runbooks(GLOBAL_TENANT_ID).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].runbook_id, id);
        assert_eq!(list[0].indicator, "cpu");
        assert_eq!(list[0].status, "red");
        assert_eq!(list[0].url, "https://wiki.example.com/cpu-runbook");
        assert_eq!(list[0].notes, "Check top processes");
        assert_eq!(list[0].created_by, "admin");
    }

    given_a_created_runbook_when_it_is_deleted_then_list_runbooks_is_empty_again(store) {
        // GIVEN a created runbook
        let id = store.create_runbook(&cpu_runbook()).unwrap();
        // WHEN it is deleted
        store.delete_runbook(id).unwrap();
        // THEN list_runbooks is empty again
        assert!(store.list_runbooks(GLOBAL_TENANT_ID).unwrap().is_empty());
    }

    given_a_wildcard_and_an_exact_runbook_when_cpu_red_is_looked_up_then_the_exact_match_is_returned(store) {
        // GIVEN a wildcard runbook and an exact runbook for the same status
        approved_agent(store, "agent-1");
        wildcard_and_exact(store);
        // THEN get_runbook for cpu/red returns the exact match
        let result = store.get_runbook("agent-1", "cpu", "red").unwrap().unwrap();
        assert_eq!(result.url, "https://wiki.example.com/cpu-red");
    }

    given_a_wildcard_and_an_exact_runbook_when_memory_red_is_looked_up_then_the_wildcard_is_returned(store) {
        // GIVEN a wildcard runbook and an exact runbook for the same status
        approved_agent(store, "agent-1");
        wildcard_and_exact(store);
        // THEN get_runbook for memory/red (no exact) returns the wildcard
        let result = store.get_runbook("agent-1", "memory", "red").unwrap().unwrap();
        assert_eq!(result.url, "https://wiki.example.com/generic-red");
    }

    given_a_wildcard_and_an_exact_runbook_when_cpu_yellow_is_looked_up_then_none_is_returned(store) {
        // GIVEN a wildcard runbook and an exact runbook for the same status
        approved_agent(store, "agent-1");
        wildcard_and_exact(store);
        // THEN get_runbook for cpu/yellow (no match at all) returns none
        assert!(store.get_runbook("agent-1", "cpu", "yellow").unwrap().is_none());
    }

    given_a_runbook_for_cpu_red_when_an_alert_with_its_url_is_inserted_then_list_alerts_returns_the_runbook_url(store) {
        // GIVEN a store with a runbook for cpu/red
        let agent = AgentRecord {
            agent_id: "agent-rb".to_string(),
            hostname: "host".to_string(),
            platform: "linux".to_string(),
            curve_public_key_z85: "key".to_string(),
            approved: true,
            connected: true,
            ..AgentRecord::default()
        };
        store.upsert_agent(&agent).unwrap();
        let rb = RunbookRecord {
            tenant_id: GLOBAL_TENANT_ID,
            indicator: "cpu".to_string(),
            status: "red".to_string(),
            url: "https://wiki.example.com/cpu-runbook".to_string(),
            created_at: 1000,
            ..RunbookRecord::default()
        };
        store.create_runbook(&rb).unwrap();
        // WHEN an alert is inserted with the runbook URL already populated
        let a = AlertRecord {
            message: "cpu went red".to_string(),
            runbook_url: rb.url.clone(),
            ..alert("agent-rb", "cpu", "green", "red", 5000)
        };
        let id = store.insert_alert(&a).unwrap();
        // THEN list_alerts returns it with the runbook_url set
        let list = store.list_alerts(false).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].alert_id, id);
        assert_eq!(list[0].runbook_url, "https://wiki.example.com/cpu-runbook");
    }

    given_an_agent_scoped_and_a_generic_runbook_when_agent_a_is_looked_up_then_its_own_runbook_is_returned(store) {
        // GIVEN a runbook scoped to agent-a and a generic runbook
        approved_agent(store, "agent-a");
        approved_agent(store, "agent-b");
        scoped_and_generic(store);
        // THEN an alert on agent-a gets its own runbook
        let result = store.get_runbook("agent-a", "cpu", "red").unwrap().unwrap();
        assert_eq!(result.url, "https://wiki.example.com/agent-a-cpu-red");
    }

    given_an_agent_scoped_and_a_generic_runbook_when_agent_b_is_looked_up_then_the_generic_runbook_is_returned(store) {
        // GIVEN a runbook scoped to agent-a and a generic runbook
        approved_agent(store, "agent-a");
        approved_agent(store, "agent-b");
        scoped_and_generic(store);
        // THEN an alert on agent-b gets the generic runbook, not agent-a's
        let result = store.get_runbook("agent-b", "cpu", "red").unwrap().unwrap();
        assert_eq!(result.url, "https://wiki.example.com/generic-cpu-red");
    }

    given_only_an_agent_a_runbook_when_agent_b_is_looked_up_then_no_runbook_is_returned(store) {
        // GIVEN a store with only a runbook scoped to agent-a
        approved_agent(store, "agent-a");
        approved_agent(store, "agent-b");
        let scoped = RunbookRecord {
            tenant_id: GLOBAL_TENANT_ID,
            agent_id: "agent-a".to_string(),
            indicator: "*".to_string(),
            status: "red".to_string(),
            url: "https://wiki.example.com/agent-a-any-red".to_string(),
            ..RunbookRecord::default()
        };
        store.create_runbook(&scoped).unwrap();
        // THEN an alert on agent-b gets no runbook
        assert!(store.get_runbook("agent-b", "cpu", "red").unwrap().is_none());
    }
}

// ── Fixtures shared by several scenarios ─────────────────────────────────────

/// Two users: user-a with "Private A", user-b with "Private B" and "Public B".
fn three_views(store: &dyn Store) -> (i64, i64) {
    let uid_a = store
        .create_user(GLOBAL_TENANT_ID, "user-a@example.test", "ha", Level::Operator)
        .unwrap()
        .unwrap();
    let uid_b = store
        .create_user(GLOBAL_TENANT_ID, "user-b@example.test", "hb", Level::Operator)
        .unwrap()
        .unwrap();
    store.create_view(&view(uid_a, "Private A", false, 1000)).unwrap();
    store.create_view(&view(uid_b, "Private B", false, 2000)).unwrap();
    store.create_view(&view(uid_b, "Public B", true, 3000)).unwrap();
    (uid_a, uid_b)
}

fn window_fixture(store: &dyn Store) {
    approved_agent(store, "win-agent");
    for ts in [1000, 2000, 3000, 4000] {
        metric(store, "win-agent", ts, 0xA0);
    }
}

/// The built-in admin with session "tok-expiry" expiring at t=5000; returns its name.
fn expiring_session(store: &dyn Store) -> String {
    let admin = store
        .list_users(GLOBAL_TENANT_ID)
        .unwrap()
        .into_iter()
        .find(|u| u.built_in)
        .unwrap();
    let session = SessionRecord {
        token: "tok-expiry".to_string(),
        user_id: admin.user_id,
        created_at: 1000,
        expires_at: 5000,
        ..SessionRecord::default()
    };
    store.create_session(&session).unwrap();
    admin.login
}

fn cascade_fixture(store: &dyn Store) {
    let agent = AgentRecord {
        agent_id: "cascade-agent".to_string(),
        hostname: "cascade-host".to_string(),
        approved: true,
        first_seen: 1,
        last_seen: 1,
        ..AgentRecord::default()
    };
    store.upsert_agent(&agent).unwrap();
    metric(store, "cascade-agent", 1000, 0xA0);
    store
        .insert_alert(&alert("cascade-agent", "cpu", "green", "red", 2000))
        .unwrap();
    let history = StatusHistoryRow {
        agent_id: "cascade-agent".to_string(),
        indicator: "cpu".to_string(),
        old_status: "green".to_string(),
        new_status: "red".to_string(),
        created_at: 2000,
        ..StatusHistoryRow::default()
    };
    store.insert_status_history(&history).unwrap();
}

fn expiring_silence(store: &dyn Store) {
    let rec = SilenceRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: "*".to_string(),
        indicator: "*".to_string(),
        reason: "test".to_string(),
        until_ms: 10_000,
        created_by: "admin".to_string(),
        created_at: 0,
        ..SilenceRecord::default()
    };
    store.create_silence(&rec).unwrap();
}

fn cpu_runbook() -> RunbookRecord {
    RunbookRecord {
        tenant_id: GLOBAL_TENANT_ID,
        indicator: "cpu".to_string(),
        status: "red".to_string(),
        url: "https://wiki.example.com/cpu-runbook".to_string(),
        notes: "Check top processes".to_string(),
        created_by: "admin".to_string(),
        created_at: 1000,
        ..RunbookRecord::default()
    }
}

fn wildcard_and_exact(store: &dyn Store) {
    let wildcard = RunbookRecord {
        tenant_id: GLOBAL_TENANT_ID,
        indicator: "*".to_string(),
        status: "red".to_string(),
        url: "https://wiki.example.com/generic-red".to_string(),
        created_at: 1000,
        ..RunbookRecord::default()
    };
    store.create_runbook(&wildcard).unwrap();
    let exact = RunbookRecord {
        tenant_id: GLOBAL_TENANT_ID,
        indicator: "cpu".to_string(),
        status: "red".to_string(),
        url: "https://wiki.example.com/cpu-red".to_string(),
        created_at: 2000,
        ..RunbookRecord::default()
    };
    store.create_runbook(&exact).unwrap();
}

fn scoped_and_generic(store: &dyn Store) {
    let scoped = RunbookRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: "agent-a".to_string(),
        indicator: "cpu".to_string(),
        status: "red".to_string(),
        url: "https://wiki.example.com/agent-a-cpu-red".to_string(),
        created_at: 2000,
        ..RunbookRecord::default()
    };
    store.create_runbook(&scoped).unwrap();
    let generic = RunbookRecord {
        tenant_id: GLOBAL_TENANT_ID,
        indicator: "cpu".to_string(),
        status: "red".to_string(),
        url: "https://wiki.example.com/generic-cpu-red".to_string(),
        created_at: 1000,
        ..RunbookRecord::default()
    };
    store.create_runbook(&generic).unwrap();
}
