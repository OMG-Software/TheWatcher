//! Dead-agent alert helpers, user/session/settings/group/status-history basics
//! and silence rules (port of `server_tests/store_test.cpp`, the "Dead-agent
//! alert helpers" through "Silence rules" sections).

mod support;

use support::store_backend::store_scenarios;
use thewatcher_server::store::{
    AgentRecord, AlertRecord, MaintenanceWindowRecord, SessionRecord, SilenceRecord, StatusHistoryRow, Store, UserScope,
};

fn approved_agent(store: &dyn Store, id: &str) {
    let rec = AgentRecord {
        agent_id: id.into(),
        hostname: format!("host-{id}"),
        approved: true,
        ..AgentRecord::default()
    };
    store.upsert_agent(&rec).unwrap();
}

fn heartbeat_alert(agent_id: &str) -> AlertRecord {
    AlertRecord {
        agent_id: agent_id.into(),
        indicator: "Heartbeat".into(),
        old_status: "green".into(),
        new_status: "red".into(),
        message: "offline".into(),
        created_at: 100,
        ..AlertRecord::default()
    }
}

fn two_agents_with_heartbeat_alerts(store: &dyn Store) {
    for id in ["agent-A", "agent-B"] {
        let rec = AgentRecord {
            agent_id: id.into(),
            approved: true,
            first_seen: 1,
            last_seen: 1,
            ..AgentRecord::default()
        };
        store.upsert_agent(&rec).unwrap();
        store.insert_alert(&heartbeat_alert(id)).unwrap();
    }
}

fn agent_description(store: &dyn Store, id: &str) -> String {
    store
        .list_agents()
        .unwrap()
        .into_iter()
        .find(|r| r.agent_id == id)
        .expect("agent is listed")
        .description
}

fn user_by_name(store: &dyn Store, name: &str) -> Option<thewatcher_server::store::UserRecord> {
    store.list_users().unwrap().into_iter().find(|u| u.username == name)
}

fn session(token: &str, created_at: i64, expires_at: i64) -> SessionRecord {
    SessionRecord {
        token: token.into(),
        user_id: 1,
        username: "thewatcher".into(),
        role: "global_admin".into(),
        created_at,
        expires_at,
    }
}

fn status_row(indicator: &str, old: &str, new: &str, message: &str, created_at: i64) -> StatusHistoryRow {
    StatusHistoryRow {
        agent_id: "hist-agent".into(),
        indicator: indicator.into(),
        old_status: old.into(),
        new_status: new.into(),
        message: message.into(),
        created_at,
        ..StatusHistoryRow::default()
    }
}

fn clear_scenario_store(store: &dyn Store) {
    approved_agent(store, "agent-one");
    approved_agent(store, "agent-two");
    for (agent, indicator, new_status, created_at) in [
        ("agent-one", "cpu", "red", 1000),
        ("agent-two", "memory", "amber", 2000),
    ] {
        let alert = AlertRecord {
            agent_id: agent.into(),
            indicator: indicator.into(),
            old_status: "green".into(),
            new_status: new_status.into(),
            created_at,
            ..AlertRecord::default()
        };
        store.insert_alert(&alert).unwrap();
    }
    store.clear_active_alerts_for_agent("agent-one", 5000).unwrap();
}

const NOW: i64 = 1_000_000;

fn global_silence(store: &dyn Store) -> i64 {
    let rec = SilenceRecord {
        agent_id: "*".into(),
        indicator: "*".into(),
        reason: "planned maintenance".into(),
        until_ms: NOW + 3_600_000,
        created_by: "admin".into(),
        created_at: NOW,
        ..SilenceRecord::default()
    };
    store.create_silence(&rec).unwrap()
}

fn silence(store: &dyn Store, agent: &str, indicator: &str, reason: &str) {
    let now = 2_000_000;
    let rec = SilenceRecord {
        agent_id: agent.into(),
        indicator: indicator.into(),
        reason: reason.into(),
        until_ms: now + 3_600_000,
        created_by: "op".into(),
        created_at: now,
        ..SilenceRecord::default()
    };
    store.create_silence(&rec).unwrap();
}

store_scenarios! {
    given_agents_in_several_states_when_offline_unalerted_ids_are_read_then_only_the_unalerted_offline_approved_agent_is_returned(store) {
        // GIVEN several agents in different states, one with an active Heartbeat alert
        let make_agent = |id: &str, approved: bool, connected: bool, maintenance: bool| {
            let rec = AgentRecord {
                agent_id: id.into(),
                approved,
                connected,
                maintenance,
                first_seen: 1,
                last_seen: if connected { 9999 } else { 1 },
                ..AgentRecord::default()
            };
            store.upsert_agent(&rec).unwrap();
        };
        make_agent("agent-online", true, true, false);
        make_agent("agent-offline-ok", true, false, false);
        make_agent("agent-offline-alerted", true, false, false);
        make_agent("agent-pending", false, false, false);
        make_agent("agent-maintenance", true, false, true);
        store.insert_alert(&heartbeat_alert("agent-offline-alerted")).unwrap();

        // WHEN get_offline_unalerted_agent_ids is called
        let ids = store.get_offline_unalerted_agent_ids().unwrap();

        // THEN only the unalerted offline approved non-maintenance agent is returned
        assert_eq!(ids, vec!["agent-offline-ok".to_string()]);
    }

    given_two_agents_with_heartbeat_alerts_when_one_is_archived_then_it_has_no_active_alerts(store) {
        // GIVEN two agents each with an active Heartbeat alert
        two_agents_with_heartbeat_alerts(store);
        // WHEN archive_heartbeat_alerts_for_agent is called for agent-A
        store.archive_heartbeat_alerts_for_agent("agent-A", 500).unwrap();
        // THEN agent-A has no active alerts
        let active = store.list_alerts(false).unwrap();
        assert!(active.iter().all(|a| a.agent_id != "agent-A"));
    }

    given_two_agents_with_heartbeat_alerts_when_one_is_archived_then_the_other_keeps_its_active_alert(store) {
        // GIVEN two agents each with an active Heartbeat alert
        two_agents_with_heartbeat_alerts(store);
        // WHEN archive_heartbeat_alerts_for_agent is called for agent-A
        store.archive_heartbeat_alerts_for_agent("agent-A", 500).unwrap();
        // THEN agent-B still has its active alert
        let active = store.list_alerts(false).unwrap();
        assert!(active.iter().any(|a| a.agent_id == "agent-B"));
    }

    given_two_agents_with_heartbeat_alerts_when_one_is_archived_then_the_archived_alert_is_in_the_historical_view(store) {
        // GIVEN two agents each with an active Heartbeat alert
        two_agents_with_heartbeat_alerts(store);
        // WHEN archive_heartbeat_alerts_for_agent is called for agent-A
        store.archive_heartbeat_alerts_for_agent("agent-A", 500).unwrap();
        // THEN the archived alert for agent-A is visible in the historical view
        let all = store.list_alerts(true).unwrap();
        assert!(all.iter().any(|a| a.agent_id == "agent-A" && a.deleted_at == 500));
    }

    given_windows_in_the_past_present_and_future_when_active_windows_are_queried_then_only_the_current_one_is_returned(store) {
        // GIVEN windows in the past, present, and future
        for (agent, start, end, created) in [("*", 100, 500, 50), ("agent-x", 900, 2000, 800), ("*", 5000, 9000, 800)] {
            let rec = MaintenanceWindowRecord {
                agent_id: agent.into(),
                start_ms: start,
                end_ms: end,
                created_at: created,
                ..MaintenanceWindowRecord::default()
            };
            store.create_maintenance_window(&rec).unwrap();
        }
        // WHEN active_maintenance_windows is queried at time 1000
        let windows = store.active_maintenance_windows(1000).unwrap();
        // THEN only the currently active window is returned
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].agent_id, "agent-x");
    }

    given_an_approved_agent_when_a_description_is_set_then_it_is_listed(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "desc-agent");
        // WHEN set_agent_description is called with a non-empty string
        store.set_agent_description("desc-agent", "Primary database server").unwrap();
        // THEN the description is returned when the agent is listed
        assert_eq!(agent_description(store, "desc-agent"), "Primary database server");
    }

    given_an_approved_agent_when_a_description_is_set_twice_then_the_latest_value_is_stored(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "desc-agent");
        // WHEN set_agent_description is called twice
        store.set_agent_description("desc-agent", "first").unwrap();
        store.set_agent_description("desc-agent", "second").unwrap();
        // THEN the latest value is stored
        assert_eq!(agent_description(store, "desc-agent"), "second");
    }

    given_a_non_built_in_user_when_disabled_then_list_users_shows_it_disabled(store) {
        // GIVEN a store with a non-built-in user
        let uid = store.create_user("operator1", "hash", "operator").unwrap();
        // WHEN the user is disabled
        store.disable_user(uid, &UserScope::default()).unwrap();
        // THEN list_users shows the user as disabled
        assert!(user_by_name(store, "operator1").expect("user is listed").disabled);
    }

    given_a_disabled_user_when_re_enabled_then_list_users_shows_it_active(store) {
        // GIVEN a store with a non-built-in user
        let uid = store.create_user("operator1", "hash", "operator").unwrap();
        // WHEN a disabled user is re-enabled
        store.disable_user(uid, &UserScope::default()).unwrap();
        store.enable_user(uid, &UserScope::default()).unwrap();
        // THEN list_users shows the user as active again
        assert!(!user_by_name(store, "operator1").expect("user is listed").disabled);
    }

    given_two_users_when_one_is_deleted_then_only_the_other_remains_listed(store) {
        // GIVEN a store with two users
        let del_uid = store.create_user("to-delete", "h1", "viewer").unwrap();
        store.create_user("to-keep", "h2", "viewer").unwrap();
        // WHEN delete_user is called for the first user
        store.delete_user(del_uid, &UserScope::default()).unwrap();
        // THEN the user no longer appears in list_users and the other does
        assert!(user_by_name(store, "to-delete").is_none());
        assert!(user_by_name(store, "to-keep").is_some());
    }

    given_a_user_when_the_password_is_updated_then_the_new_hash_is_stored(store) {
        // GIVEN a store with a user
        let uid = store.create_user("pwuser", "old-hash", "viewer").unwrap();
        // WHEN update_user_password is called with a new hash
        store.update_user_password(uid, "new-hash").unwrap();
        // THEN the stored password_hash reflects the new value
        let user = user_by_name(store, "pwuser").expect("user is listed");
        assert_eq!(user.password_hash, "new-hash");
        assert_ne!(user.password_hash, "old-hash");
    }

    given_approved_pending_and_rejected_agents_when_approved_are_listed_then_only_the_approved_one_is_returned(store) {
        // GIVEN a store with approved, pending, and rejected agents
        enrollment_states(store);
        // WHEN list_approved_agents is called
        let approved = store.list_approved_agents().unwrap();
        // THEN only the approved agent is returned
        assert_eq!(approved.len(), 1);
        assert_eq!(approved[0].agent_id, "approved-1");
    }

    given_approved_pending_and_rejected_agents_when_pending_are_listed_then_only_the_unapproved_unrejected_one_is_returned(store) {
        // GIVEN a store with approved, pending, and rejected agents
        enrollment_states(store);
        // WHEN list_pending_agents is called
        let pending = store.list_pending_agents().unwrap();
        // THEN only the unapproved, unrejected agent is returned
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].agent_id, "pending-1");
    }

    given_a_session_when_retrieved_before_expiry_then_the_record_has_the_correct_fields(store) {
        // GIVEN an empty store
        // WHEN a session is created and retrieved before expiry
        store.create_session(&session("tok-abc", 1000, 9999)).unwrap();
        let result = store.get_session("tok-abc", 5000).unwrap();
        // THEN the session record is returned with correct fields
        let result = result.expect("session is found");
        assert_eq!(result.username, "thewatcher");
        assert_eq!(result.role, "global_admin");
        assert_eq!(result.expires_at, 9999);
    }

    given_a_session_when_retrieved_after_expiry_then_no_session_is_returned(store) {
        // GIVEN an empty store
        // WHEN a session is retrieved after its expiry time
        store.create_session(&session("tok-expired", 1000, 2000)).unwrap();
        let result = store.get_session("tok-expired", 5000).unwrap();
        // THEN no session is returned
        assert!(result.is_none());
    }

    given_a_session_when_deleted_then_lookup_returns_no_session(store) {
        // GIVEN an empty store
        // WHEN a session is deleted and then looked up
        store.create_session(&session("tok-delete", 1000, 99999)).unwrap();
        store.delete_session("tok-delete").unwrap();
        let result = store.get_session("tok-delete", 5000).unwrap();
        // THEN no session is returned
        assert!(result.is_none());
    }

    given_an_empty_store_when_an_unknown_token_is_looked_up_then_no_session_is_returned(store) {
        // GIVEN an empty store
        // WHEN an unknown token is looked up
        let result = store.get_session("nonexistent-token", 1000).unwrap();
        // THEN no session is returned
        assert!(result.is_none());
    }

    given_an_empty_store_when_a_missing_setting_is_fetched_without_fallback_then_an_empty_string_is_returned(store) {
        // GIVEN an empty store
        // WHEN a missing key is fetched without a fallback
        let value = store.get_setting("no_such_key", "").unwrap();
        // THEN an empty string is returned
        assert!(value.is_empty());
    }

    given_an_empty_store_when_a_missing_setting_is_fetched_with_a_fallback_then_the_fallback_is_returned(store) {
        // GIVEN an empty store
        // WHEN a missing key is fetched with an explicit fallback
        let value = store.get_setting("no_such_key", "default-value").unwrap();
        // THEN the fallback is returned
        assert_eq!(value, "default-value");
    }

    given_an_empty_store_when_a_setting_is_set_then_the_stored_value_is_returned(store) {
        // GIVEN an empty store
        // WHEN a key is set and then retrieved
        store.set_setting("notifications.webhook_url", "https://hooks.example.com/alert").unwrap();
        let value = store.get_setting("notifications.webhook_url", "").unwrap();
        // THEN the stored value is returned
        assert_eq!(value, "https://hooks.example.com/alert");
    }

    given_an_empty_store_when_a_setting_is_overwritten_then_the_latest_value_is_returned(store) {
        // GIVEN an empty store
        // WHEN a key is overwritten
        store.set_setting("offline_after_seconds", "120").unwrap();
        store.set_setting("offline_after_seconds", "300").unwrap();
        // THEN the latest value is returned
        assert_eq!(store.get_setting("offline_after_seconds", "").unwrap(), "300");
    }

    given_a_fresh_store_when_a_group_is_created_then_it_is_listed_with_a_positive_id(store) {
        // GIVEN a fresh store with only the built-in Admins group
        let initial = store.list_groups().unwrap();
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].name, "Admins");
        assert!(initial[0].built_in);
        // WHEN a new group is created
        let new_id = store.create_group("Production").unwrap();
        // THEN it appears in list_groups and the returned id is positive
        assert!(new_id > 0);
        let groups = store.list_groups().unwrap();
        assert_eq!(groups.len(), 2);
        assert!(groups.iter().any(|g| g.name == "Production" && !g.built_in));
    }

    given_a_fresh_store_when_multiple_groups_are_created_then_list_groups_returns_all_of_them(store) {
        // GIVEN a fresh store with only the built-in Admins group
        assert_eq!(store.list_groups().unwrap().len(), 1);
        // WHEN multiple groups are created
        store.create_group("Group A").unwrap();
        store.create_group("Group B").unwrap();
        // THEN list_groups returns all of them (Admins + A + B)
        assert_eq!(store.list_groups().unwrap().len(), 3);
    }

    given_an_agent_and_two_groups_when_assigned_to_both_then_both_ids_are_returned(store) {
        // GIVEN a store with an agent and two groups
        let (gid1, gid2) = agent_with_two_groups(store);
        // WHEN the agent is assigned to both groups
        store.set_agent_groups("grp-agent", &[gid1, gid2]).unwrap();
        let groups = store.get_agent_groups("grp-agent").unwrap();
        // THEN both group ids are returned
        assert_eq!(groups.len(), 2);
        assert!(groups.contains(&gid1));
        assert!(groups.contains(&gid2));
    }

    given_an_agent_in_two_groups_when_the_assignment_is_replaced_then_only_the_new_group_is_retained(store) {
        // GIVEN a store with an agent and two groups
        let (gid1, gid2) = agent_with_two_groups(store);
        // WHEN the agent's group assignment is replaced
        store.set_agent_groups("grp-agent", &[gid1, gid2]).unwrap();
        store.set_agent_groups("grp-agent", &[gid2]).unwrap();
        let groups = store.get_agent_groups("grp-agent").unwrap();
        // THEN only the new group is retained
        assert_eq!(groups, vec![gid2]);
    }

    given_an_agent_in_a_group_when_assigned_to_no_groups_then_get_agent_groups_is_empty(store) {
        // GIVEN a store with an agent and two groups
        let (gid1, _) = agent_with_two_groups(store);
        // WHEN the agent is assigned to no groups
        store.set_agent_groups("grp-agent", &[gid1]).unwrap();
        store.set_agent_groups("grp-agent", &[]).unwrap();
        // THEN get_agent_groups returns an empty list
        assert!(store.get_agent_groups("grp-agent").unwrap().is_empty());
    }

    given_a_user_and_two_groups_when_assigned_to_a_group_then_that_group_is_returned(store) {
        // GIVEN a store with a user and two groups
        let uid = store.create_user("viewer1", "hash", "viewer").unwrap();
        let gid1 = store.create_group("TeamA").unwrap();
        // WHEN the user is assigned to a group
        store.set_user_groups(uid, &[gid1]).unwrap();
        let groups = store.get_user_groups(uid).unwrap();
        // THEN that group is returned
        assert_eq!(groups, vec![gid1]);
    }

    given_a_user_in_a_group_when_the_assignment_is_replaced_then_only_the_new_group_is_retained(store) {
        // GIVEN a store with a user and two groups
        let uid = store.create_user("viewer1", "hash", "viewer").unwrap();
        let gid1 = store.create_group("TeamA").unwrap();
        let gid2 = store.create_group("TeamB").unwrap();
        // WHEN the user's group assignment is replaced
        store.set_user_groups(uid, &[gid1]).unwrap();
        store.set_user_groups(uid, &[gid2]).unwrap();
        let groups = store.get_user_groups(uid).unwrap();
        // THEN only the new group is retained
        assert_eq!(groups, vec![gid2]);
    }

    given_two_cpu_transitions_when_the_latest_is_queried_then_the_most_recent_row_is_returned(store) {
        // GIVEN a store with an approved agent and two status transitions for cpu
        two_cpu_transitions(store);
        // WHEN latest_status_for_indicator is called
        let latest = store.latest_status_for_indicator("hist-agent", "cpu").unwrap();
        // THEN it returns the most recent row
        let latest = latest.expect("a row exists");
        assert_eq!(latest.new_status, "red");
        assert_eq!(latest.old_status, "yellow");
        assert_eq!(latest.created_at, 2000);
    }

    given_two_cpu_transitions_when_the_history_is_listed_then_both_rows_are_returned_most_recent_first(store) {
        // GIVEN a store with an approved agent and two status transitions for cpu
        two_cpu_transitions(store);
        // WHEN list_status_history is called
        let history = store.list_status_history("hist-agent", 10).unwrap();
        // THEN it returns both rows with the most recent first
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].new_status, "red");
        assert_eq!(history[1].new_status, "yellow");
    }

    given_transitions_for_two_indicators_when_the_latest_is_queried_then_each_indicator_is_independent(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "hist-agent");
        // WHEN a transition is inserted for a different indicator
        store.insert_status_history(&status_row("cpu", "green", "amber", "", 1000)).unwrap();
        store.insert_status_history(&status_row("memory", "green", "yellow", "", 2000)).unwrap();
        // THEN latest_status_for_indicator is independent per indicator
        let cpu = store.latest_status_for_indicator("hist-agent", "cpu").unwrap().expect("cpu row");
        assert_eq!(cpu.new_status, "amber");
        let mem = store.latest_status_for_indicator("hist-agent", "memory").unwrap().expect("memory row");
        assert_eq!(mem.new_status, "yellow");
    }

    given_an_approved_agent_when_the_latest_status_of_an_unknown_indicator_is_read_then_none_is_returned(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "hist-agent");
        // WHEN latest_status_for_indicator is called for an unknown indicator
        let latest = store.latest_status_for_indicator("hist-agent", "unknown").unwrap();
        // THEN nullopt is returned
        assert!(latest.is_none());
    }

    given_an_approved_agent_when_a_pending_status_is_set_then_the_stored_record_is_returned(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "pending-agent");
        // WHEN a pending status is set for the first reading
        store.set_pending_status("pending-agent", "cpu", "red", 1).unwrap();
        // THEN get_pending_status returns the stored record
        let pending = store.get_pending_status("pending-agent", "cpu").unwrap().expect("record exists");
        assert_eq!(pending.target_status, "red");
        assert_eq!(pending.count, 1);
    }

    given_a_pending_status_when_the_count_is_incremented_then_the_latest_value_is_stored(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "pending-agent");
        // WHEN the pending count is incremented across two calls
        store.set_pending_status("pending-agent", "cpu", "red", 1).unwrap();
        store.set_pending_status("pending-agent", "cpu", "red", 2).unwrap();
        // THEN the count is updated to the latest value
        let pending = store.get_pending_status("pending-agent", "cpu").unwrap().expect("record exists");
        assert_eq!(pending.count, 2);
    }

    given_a_pending_status_when_cleared_then_none_is_returned(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "pending-agent");
        // WHEN the pending status is cleared
        store.set_pending_status("pending-agent", "cpu", "red", 1).unwrap();
        store.clear_pending_status("pending-agent", "cpu").unwrap();
        // THEN get_pending_status returns nullopt
        assert!(store.get_pending_status("pending-agent", "cpu").unwrap().is_none());
    }

    given_an_approved_agent_when_no_pending_record_exists_then_none_is_returned(store) {
        // GIVEN a store with an approved agent
        approved_agent(store, "pending-agent");
        // WHEN get_pending_status is called when no record exists
        let pending = store.get_pending_status("pending-agent", "cpu").unwrap();
        // THEN nullopt is returned
        assert!(pending.is_none());
    }

    given_alerts_for_two_agents_when_one_agents_alerts_are_cleared_then_only_the_other_stays_unacknowledged(store) {
        // GIVEN a store with active alerts for two different agents
        // WHEN clear_active_alerts_for_agent is called for agent-one
        clear_scenario_store(store);
        // THEN agent-one's alert is cleared but agent-two's alert remains active
        let unacked = store.list_unacknowledged_alerts().unwrap();
        assert_eq!(unacked.len(), 1);
        assert_eq!(unacked[0].agent_id, "agent-two");
    }

    given_alerts_for_two_agents_when_one_agents_alerts_are_cleared_then_the_cleared_alert_shows_as_acknowledged(store) {
        // GIVEN a store with active alerts for two different agents
        // WHEN clear_active_alerts_for_agent is called for agent-one
        clear_scenario_store(store);
        // THEN the cleared alert is still retrievable and shows as acknowledged
        let all = store.list_alerts(false).unwrap();
        assert!(all.iter().any(|a| a.agent_id == "agent-one" && a.acknowledged_at > 0));
    }

    given_an_empty_silences_table_when_listed_then_it_is_empty(store) {
        // GIVEN an empty silences table
        // WHEN list_silences is called
        let list = store.list_silences().unwrap();
        // THEN list_silences returns empty
        assert!(list.is_empty());
    }

    given_a_global_silence_when_listed_then_the_rule_is_returned_with_its_fields(store) {
        // GIVEN an empty silences table
        // WHEN a global silence rule is created
        let id = global_silence(store);
        // THEN the rule is returned by list_silences
        let list = store.list_silences().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].silence_id, id);
        assert_eq!(list[0].agent_id, "*");
        assert_eq!(list[0].indicator, "*");
        assert_eq!(list[0].reason, "planned maintenance");
        assert_eq!(list[0].until_ms, NOW + 3_600_000);
        assert_eq!(list[0].created_by, "admin");
    }

    given_a_global_silence_when_checked_during_the_window_then_any_agent_and_indicator_is_silenced(store) {
        // GIVEN a global silence rule
        global_silence(store);
        // WHEN is_silenced is checked during the window
        // THEN it returns true for any agent/indicator
        assert!(store.is_silenced("agent-x", "cpu", NOW + 1000).unwrap());
        assert!(store.is_silenced("agent-y", "memory", NOW + 1000).unwrap());
    }

    given_a_global_silence_when_checked_after_the_window_then_nothing_is_silenced(store) {
        // GIVEN a global silence rule
        global_silence(store);
        // WHEN is_silenced is checked after the window expires
        let silenced = store.is_silenced("agent-x", "cpu", NOW + 3_600_001).unwrap();
        // THEN it returns false
        assert!(!silenced);
    }

    given_a_global_silence_when_deleted_then_it_is_removed_and_no_longer_silences(store) {
        // GIVEN a global silence rule
        let id = global_silence(store);
        // WHEN the rule is deleted
        store.delete_silence(id).unwrap();
        // THEN it is removed
        assert!(store.list_silences().unwrap().is_empty());
        assert!(!store.is_silenced("agent-x", "cpu", NOW + 1000).unwrap());
    }

    given_an_agent_scoped_silence_when_checked_for_that_agent_then_it_is_silenced(store) {
        // GIVEN a silence rule scoped to a specific agent
        silence(store, "agent-alpha", "*", "agent-specific");
        // WHEN is_silenced is checked for that agent
        // THEN it is true
        assert!(store.is_silenced("agent-alpha", "cpu", 2_000_000 + 1000).unwrap());
    }

    given_an_agent_scoped_silence_when_checked_for_another_agent_then_it_is_not_silenced(store) {
        // GIVEN a silence rule scoped to a specific agent
        silence(store, "agent-alpha", "*", "agent-specific");
        // WHEN is_silenced is checked for a different agent
        // THEN it is false
        assert!(!store.is_silenced("agent-beta", "cpu", 2_000_000 + 1000).unwrap());
    }

    given_an_indicator_scoped_silence_when_checked_on_any_agent_then_that_indicator_is_silenced(store) {
        // GIVEN a silence rule scoped to a specific indicator
        silence(store, "*", "memory", "memory spike expected");
        // WHEN is_silenced is checked for that indicator on any agent
        // THEN it is true
        assert!(store.is_silenced("agent-x", "memory", 2_000_000 + 1000).unwrap());
    }

    given_an_indicator_scoped_silence_when_checked_for_another_indicator_then_it_is_not_silenced(store) {
        // GIVEN a silence rule scoped to a specific indicator
        silence(store, "*", "memory", "memory spike expected");
        // WHEN is_silenced is checked for a different indicator
        // THEN it is false
        assert!(!store.is_silenced("agent-x", "cpu", 2_000_000 + 1000).unwrap());
    }
}

fn enrollment_states(store: &dyn Store) {
    let make = |id: &str, host: &str| AgentRecord {
        agent_id: id.into(),
        hostname: host.into(),
        ..AgentRecord::default()
    };
    store.upsert_agent(&make("pending-1", "pending-host")).unwrap();
    store.upsert_agent(&make("approved-1", "approved-host")).unwrap();
    store.approve_agent("approved-1").unwrap();
    store.upsert_agent(&make("rejected-1", "rejected-host")).unwrap();
    store.reject_agent("rejected-1").unwrap();
}

fn agent_with_two_groups(store: &dyn Store) -> (i64, i64) {
    let agent = AgentRecord {
        agent_id: "grp-agent".into(),
        hostname: "grp-host".into(),
        approved: true,
        ..AgentRecord::default()
    };
    store.upsert_agent(&agent).unwrap();
    (
        store.create_group("Production").unwrap(),
        store.create_group("Databases").unwrap(),
    )
}

fn two_cpu_transitions(store: &dyn Store) {
    approved_agent(store, "hist-agent");
    store
        .insert_status_history(&status_row("cpu", "green", "yellow", "cpu changed", 1000))
        .unwrap();
    store
        .insert_status_history(&status_row("cpu", "yellow", "red", "cpu worsened", 2000))
        .unwrap();
}
