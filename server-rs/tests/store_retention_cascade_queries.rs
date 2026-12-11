//! Latest status per indicator, per-agent offline, the agent delete cascade
//! (#146) and filtered alert queries (#68) (port of the "Retention and
//! per-agent offline (#76, #46)", "Agent delete cascade (#146)" and "Filtered
//! alert queries (#68)" sections of `server_tests/store_test.cpp`).

mod support;

use support::store_backend::store_scenarios;
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::store::{
    AgentRecord, AlertQuery, AlertRecord, MaintenanceWindowRecord, RunbookRecord, SilenceRecord, StatusHistoryRow,
    Store, ViewRecord,
};

fn make_agent(id: &str) -> AgentRecord {
    AgentRecord {
        agent_id: id.to_string(),
        hostname: format!("{id}-host"),
        platform: "linux".into(),
        curve_public_key_z85: format!("{id}-key"),
        approved: true,
        ..AgentRecord::default()
    }
}

fn status(agent: &str, indicator: &str, old: &str, new: &str, created_at: i64) -> StatusHistoryRow {
    StatusHistoryRow {
        id: 0,
        agent_id: agent.into(),
        indicator: indicator.into(),
        old_status: old.into(),
        new_status: new.into(),
        message: String::new(),
        created_at,
    }
}

fn add_alert(store: &dyn Store, agent: &str, created_at: i64, acknowledged_at: i64, deleted_at: i64) -> i64 {
    store
        .insert_alert(&AlertRecord {
            agent_id: agent.into(),
            indicator: "cpu".into(),
            old_status: "green".into(),
            new_status: "red".into(),
            message: "m".into(),
            created_at,
            acknowledged_at,
            deleted_at,
            ..AlertRecord::default()
        })
        .unwrap()
}

/// Two agents that each have a silence, a maintenance window and a runbook,
/// plus a global silence, a generic runbook and a view of both agents. Returns
/// the view id.
fn two_agents_with_scoped_rows(store: &dyn Store) -> i64 {
    store.upsert_agent(&make_agent("gone")).unwrap();
    store.upsert_agent(&make_agent("stays")).unwrap();
    for id in ["gone", "stays"] {
        store
            .create_silence(&SilenceRecord {
                tenant_id: GLOBAL_TENANT_ID,
                agent_id: id.into(),
                indicator: "*".into(),
                until_ms: 9_000_000_000_000,
                created_at: 1,
                ..SilenceRecord::default()
            })
            .unwrap();
        store
            .create_maintenance_window(&MaintenanceWindowRecord {
                tenant_id: GLOBAL_TENANT_ID,
                agent_id: id.into(),
                start_ms: 1,
                end_ms: 9_000_000_000_000,
                created_at: 1,
                ..MaintenanceWindowRecord::default()
            })
            .unwrap();
        store
            .create_runbook(&RunbookRecord {
                tenant_id: GLOBAL_TENANT_ID,
                agent_id: id.into(),
                indicator: "cpu".into(),
                status: "red".into(),
                url: "https://wiki.example.com/cpu".into(),
                created_at: 1,
                ..RunbookRecord::default()
            })
            .unwrap();
    }
    // Rows that are not tied to one agent must survive.
    store
        .create_silence(&SilenceRecord {
            tenant_id: GLOBAL_TENANT_ID,
            agent_id: "*".into(),
            indicator: "*".into(),
            until_ms: 9_000_000_000_000,
            created_at: 1,
            ..SilenceRecord::default()
        })
        .unwrap();
    store
        .create_runbook(&RunbookRecord {
            tenant_id: GLOBAL_TENANT_ID,
            indicator: "*".into(),
            status: "red".into(),
            url: "https://wiki.example.com/generic".into(),
            created_at: 1,
            ..RunbookRecord::default()
        })
        .unwrap();
    store
        .create_view(&ViewRecord {
            tenant_id: GLOBAL_TENANT_ID,
            name: "both".into(),
            owner_user_id: 1,
            created_at: 1,
            agent_ids: vec!["gone".into(), "stays".into()],
            ..ViewRecord::default()
        })
        .unwrap()
}

/// Alerts on agents in two tenants.
struct AlertFixture {
    /// The tenant of the agent "mine".
    tenant_id: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    b1: i64,
    a4: i64,
}

fn alerts_in_two_tenants(store: &dyn Store) -> AlertFixture {
    let tenant_a = store.create_tenant("A", 1).unwrap().unwrap();
    let tenant_b = store.create_tenant("B", 1).unwrap().unwrap();
    let mut mine = make_agent("mine");
    mine.tenant_id = tenant_a;
    mine.runbook_markdown = "# mine runbook".into();
    store.upsert_agent(&mine).unwrap();
    let mut theirs = make_agent("theirs");
    theirs.tenant_id = tenant_b;
    store.upsert_agent(&theirs).unwrap();
    AlertFixture {
        tenant_id: tenant_a,
        a1: add_alert(store, "mine", 100, 0, 0),
        a2: add_alert(store, "mine", 200, 250, 0), // acknowledged
        a3: add_alert(store, "mine", 300, 0, 350), // archived
        b1: add_alert(store, "theirs", 400, 0, 0),
        a4: add_alert(store, "mine", 500, 0, 0),
    }
}

store_scenarios! {
    given_two_indicators_when_the_latest_rows_are_listed_then_there_is_one_newest_row_per_indicator(store) {
        // GIVEN an agent with two indicators and two rows for one of them
        let agent = AgentRecord {
            agent_id: "agent-latest".into(),
            hostname: "host".into(),
            approved: true,
            ..AgentRecord::default()
        };
        store.upsert_agent(&agent).unwrap();
        store.insert_status_history(&status("agent-latest", "cpu", "green", "red", 1000)).unwrap();
        store.insert_status_history(&status("agent-latest", "cpu", "red", "green", 2000)).unwrap();
        store.insert_status_history(&status("agent-latest", "memory", "green", "yellow", 1500)).unwrap();
        // WHEN the latest rows are listed
        let rows = store.latest_status_per_indicator("agent-latest").unwrap();
        // THEN there is one row per indicator and it is the newest
        assert_eq!(rows.len(), 2);
        for row in &rows {
            if row.indicator == "cpu" {
                assert_eq!(row.new_status, "green");
            } else {
                assert_eq!(row.new_status, "yellow");
            }
        }
    }

    given_an_unknown_agent_when_the_latest_rows_are_listed_then_nothing_is_returned(store) {
        // GIVEN an agent with status history
        store.upsert_agent(&make_agent("agent-latest")).unwrap();
        store.insert_status_history(&status("agent-latest", "cpu", "green", "red", 1000)).unwrap();
        // WHEN another agent is queried
        let rows = store.latest_status_per_indicator("nobody").unwrap();
        // THEN nothing is returned
        assert!(rows.is_empty());
    }

    given_two_connected_agents_when_one_is_marked_offline_then_only_that_one_is_disconnected(store) {
        // GIVEN two connected agents
        for id in ["agent-a", "agent-b"] {
            let agent = AgentRecord {
                agent_id: id.into(),
                hostname: "host".into(),
                approved: true,
                connected: true,
                last_seen: 1000,
                ..AgentRecord::default()
            };
            store.upsert_agent(&agent).unwrap();
        }
        // WHEN one is marked offline
        store.mark_agent_offline("agent-a").unwrap();
        // THEN only that one is disconnected
        assert!(!store.get_agent("agent-a").unwrap().unwrap().connected);
        assert!(store.get_agent("agent-b").unwrap().unwrap().connected);
    }

    given_scoped_rows_when_one_agent_is_deleted_then_its_silence_window_and_runbook_are_gone(store) {
        // GIVEN two agents that each have a silence, a maintenance window, a runbook and a shared view
        two_agents_with_scoped_rows(store);
        // WHEN one agent is deleted
        store.delete_agent("gone").unwrap();
        // THEN its agent-scoped silence, window and runbook are gone
        assert!(store.list_silences(GLOBAL_TENANT_ID).unwrap().iter().all(|s| s.agent_id != "gone"));
        assert!(store.list_maintenance_windows(GLOBAL_TENANT_ID).unwrap().iter().all(|w| w.agent_id != "gone"));
        assert!(store.list_runbooks(GLOBAL_TENANT_ID).unwrap().iter().all(|r| r.agent_id != "gone"));
    }

    given_a_deleted_agent_when_it_is_re_enrolled_with_the_same_id_then_it_inherits_nothing(store) {
        // GIVEN two agents with scoped rows, one of them deleted
        two_agents_with_scoped_rows(store);
        store.delete_agent("gone").unwrap();
        // WHEN a re-enrolled agent with the same id appears
        store.upsert_agent(&make_agent("gone")).unwrap();
        // THEN only the generic runbook may match; the old agent runbook is gone
        let runbook = store.get_runbook("gone", "cpu", "red").unwrap();
        assert!(runbook.is_none_or(|r| r.agent_id.is_empty()));
        assert_eq!(store.active_maintenance_windows(2).unwrap().len(), 1);
    }

    given_scoped_rows_when_one_agent_is_deleted_then_the_other_agents_and_generic_rows_are_untouched(store) {
        // GIVEN two agents that each have a silence, a maintenance window, a runbook and a shared view
        two_agents_with_scoped_rows(store);
        // WHEN one agent is deleted
        store.delete_agent("gone").unwrap();
        // THEN the other agent's rows and the generic rows are untouched
        assert!(store.is_silenced("stays", "cpu", 2).unwrap());
        assert_eq!(store.list_silences(GLOBAL_TENANT_ID).unwrap().len(), 2);
        assert_eq!(store.list_maintenance_windows(GLOBAL_TENANT_ID).unwrap().len(), 1);
        assert_eq!(store.list_runbooks(GLOBAL_TENANT_ID).unwrap().len(), 2);
    }

    given_a_shared_view_when_one_agent_is_deleted_then_its_id_is_removed_from_the_view_but_the_others_stay(store) {
        // GIVEN a view of both agents
        let view_id = two_agents_with_scoped_rows(store);
        // WHEN one agent is deleted
        store.delete_agent("gone").unwrap();
        // THEN the deleted id is removed from views but the others stay
        let updated = store.get_view(view_id).unwrap().unwrap();
        assert_eq!(updated.agent_ids, vec!["stays".to_string()]);
    }

    given_alerts_in_two_tenants_when_a_tenants_alerts_are_queried_then_only_its_agents_alerts_come_back_newest_first_with_the_runbook(store) {
        // GIVEN alerts on agents in two tenants
        let f = alerts_in_two_tenants(store);
        // WHEN the tenant's non-archived alerts are queried
        let rows = store
            .query_alerts(&AlertQuery { tenant_id: f.tenant_id, ..AlertQuery::default() })
            .unwrap();
        // THEN only alerts of the tenant's agents come back, newest first, with the agent runbook
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].alert_id, f.a4);
        assert_eq!(rows[1].alert_id, f.a2);
        assert_eq!(rows[2].alert_id, f.a1);
        assert_eq!(rows[0].runbook_markdown, "# mine runbook");
    }

    given_alerts_in_two_tenants_when_archived_alerts_are_included_then_the_archived_alert_is_returned_too(store) {
        // GIVEN alerts on agents in two tenants
        let f = alerts_in_two_tenants(store);
        // WHEN archived alerts are included
        let query = AlertQuery { tenant_id: f.tenant_id, include_deleted: true, ..AlertQuery::default() };
        // THEN the archived alert is returned too
        assert_eq!(store.query_alerts(&query).unwrap().len(), 4);
    }

    given_alerts_in_two_tenants_when_only_unacknowledged_alerts_are_requested_then_acknowledged_and_archived_are_left_out(store) {
        // GIVEN alerts on agents in two tenants
        let f = alerts_in_two_tenants(store);
        // WHEN only unacknowledged alerts are requested for everyone
        let rows = store
            .query_alerts(&AlertQuery { unacknowledged_only: true, ..AlertQuery::default() })
            .unwrap();
        // THEN acknowledged and archived alerts are left out, and both tenants' open alerts come back, newest first
        let ids: Vec<i64> = rows.iter().map(|row| row.alert_id).collect();
        assert_eq!(ids, vec![f.a4, f.b1, f.a1]);
    }

    given_alerts_in_two_tenants_when_a_tenants_unacknowledged_alerts_are_requested_then_the_other_tenants_are_left_out(store) {
        // GIVEN alerts on agents in two tenants, the other tenant's unacknowledged
        let f = alerts_in_two_tenants(store);
        // WHEN the tenant's unacknowledged alerts are requested, as GET /api/alerts/unacknowledged does
        let query = AlertQuery { tenant_id: f.tenant_id, unacknowledged_only: true, ..AlertQuery::default() };
        let rows = store.query_alerts(&query).unwrap();
        // THEN only its own open alerts come back, newest first: not the acknowledged, archived or other tenant's
        let ids: Vec<i64> = rows.iter().map(|row| row.alert_id).collect();
        assert_eq!(ids, vec![f.a4, f.a1]);
    }

    given_alerts_in_two_tenants_when_a_page_is_requested_then_limit_and_offset_apply_after_ordering(store) {
        // GIVEN alerts on agents in two tenants
        let f = alerts_in_two_tenants(store);
        // WHEN a page is requested
        let rows = store
            .query_alerts(&AlertQuery { limit: 2, offset: 1, ..AlertQuery::default() })
            .unwrap();
        // THEN limit and offset apply after ordering
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].alert_id, f.b1);
        assert_eq!(rows[1].alert_id, f.a2);
    }

    given_alerts_in_two_tenants_when_specific_ids_are_requested_then_unknown_and_other_tenants_ids_are_not_returned(store) {
        // GIVEN alerts on agents in two tenants
        let f = alerts_in_two_tenants(store);
        // WHEN specific ids are requested
        let rows = store
            .query_alerts(&AlertQuery {
                tenant_id: f.tenant_id,
                alert_ids: vec![f.a1, f.b1, 99999],
                ..AlertQuery::default()
            })
            .unwrap();
        // THEN unknown ids and ids of another tenant's agents are not returned
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].alert_id, f.a1);
    }

    given_an_archived_alert_when_get_alert_is_called_then_it_returns_the_alert_or_nothing(store) {
        // GIVEN alerts including an archived one
        let f = alerts_in_two_tenants(store);
        // WHEN get_alert is called
        // THEN it returns one alert, including archived ones, or nothing
        assert!(store.get_alert(f.a3).unwrap().is_some());
        assert_eq!(store.get_alert(f.a3).unwrap().unwrap().deleted_at, 350);
        assert!(store.get_alert(99999).unwrap().is_none());
    }
}
