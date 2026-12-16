//! Agents, approval, deletion, metrics, alert notes/escalation/bulk, metrics
//! window counts and maintenance windows (port of the first part of
//! `server_tests/store_test.cpp`).

mod support;

use support::store_backend::{db_path, sqlite_store, store_scenarios};
use thewatcher::collector_config::{CollectorConfig, DiskMonitorConfig, NetworkInterfaceConfig, ProcessWatchConfig};
use thewatcher_server::access::{GLOBAL_TENANT_ID, Level};
use thewatcher_server::store::{AgentRecord, AlertRecord, MaintenanceWindowRecord, MetricsRow, Store};

fn agent(id: &str, approved: bool, first_seen: i64, last_seen: i64) -> AgentRecord {
    AgentRecord {
        agent_id: id.to_string(),
        approved,
        first_seen,
        last_seen,
        ..AgentRecord::default()
    }
}

fn metrics_row(agent_id: &str, timestamp_ms: i64, cbor: &[u8]) -> MetricsRow {
    MetricsRow {
        agent_id: agent_id.to_string(),
        timestamp_ms,
        metrics_cbor: cbor.to_vec(),
    }
}

fn alert(agent_id: &str, indicator: &str, new_status: &str, created_at: i64) -> AlertRecord {
    AlertRecord {
        agent_id: agent_id.to_string(),
        indicator: indicator.to_string(),
        old_status: "green".to_string(),
        new_status: new_status.to_string(),
        created_at,
        ..AlertRecord::default()
    }
}

/// An approved agent with `n` alerts (created_at base, base+1, ...); returns their ids.
fn store_with_alerts(store: &dyn Store, agent_id: &str, indicator: &str, status: &str, base: i64, n: i64) -> Vec<i64> {
    store.upsert_agent(&agent(agent_id, true, 1, 1)).unwrap();
    (0..n)
        .map(|i| {
            let mut a = alert(agent_id, indicator, status, base + i);
            a.message = "alert".to_string();
            store.insert_alert(&a).unwrap()
        })
        .collect()
}

fn thresholds_agent() -> AgentRecord {
    AgentRecord {
        cpu_warning_pct_of_avg: 110.0,
        cpu_degraded_pct_of_avg: 140.0,
        cpu_critical_pct_of_avg: 180.0,
        memory_warning_pct_of_avg: 115.0,
        memory_degraded_pct_of_avg: 145.0,
        memory_critical_pct_of_avg: 185.0,
        disk_warning_pct_of_avg: 120.0,
        disk_degraded_pct_of_avg: 150.0,
        disk_critical_pct_of_avg: 190.0,
        network_warning_pct_of_avg: 130.0,
        network_degraded_pct_of_avg: 160.0,
        network_critical_pct_of_avg: 210.0,
        ..agent("agent-thresholds", true, 1, 1)
    }
}

fn window() -> MaintenanceWindowRecord {
    MaintenanceWindowRecord {
        tenant_id: GLOBAL_TENANT_ID,
        agent_id: "*".to_string(),
        start_ms: 1000,
        end_ms: 5000,
        reason: "patching".to_string(),
        created_by: "admin".to_string(),
        created_at: 500,
        ..MaintenanceWindowRecord::default()
    }
}

store_scenarios! {
    // ── Empty store ──
    given_an_empty_store_when_agents_are_listed_then_none_are_returned(store) {
        // GIVEN an empty store
        // WHEN list_agents is called
        let agents = store.list_agents().unwrap();
        // THEN it returns an empty vector
        assert!(agents.is_empty());
    }

    given_an_empty_store_when_latest_metrics_are_read_then_none_are_returned(store) {
        // GIVEN an empty store
        // WHEN latest_metrics is called
        let rows = store.latest_metrics().unwrap();
        // THEN it returns an empty vector
        assert!(rows.is_empty());
    }

    // ── Agent upsert and retrieval ──
    given_a_populated_agent_record_when_upserted_then_get_agent_returns_the_stored_record(store) {
        // GIVEN an in-memory store and a populated AgentRecord
        let rec = AgentRecord {
            agent_id: "agent-001".to_string(),
            hostname: "test-host".to_string(),
            platform: "linux".to_string(),
            curve_public_key_z85: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            approved: false,
            first_seen: 1000,
            last_seen: 2000,
            ..AgentRecord::default()
        };
        // WHEN the record is upserted
        store.upsert_agent(&rec).unwrap();
        // THEN get_agent returns the stored record
        let got = store.get_agent("agent-001").unwrap().unwrap();
        assert_eq!(got.agent_id, "agent-001");
        assert_eq!(got.hostname, "test-host");
        assert_eq!(got.platform, "linux");
        assert_eq!(got.curve_public_key_z85, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        assert!(!got.approved);
        assert_eq!(got.first_seen, 1000);
        assert_eq!(got.last_seen, 2000);
    }

    given_an_empty_store_when_get_agent_is_called_with_an_unknown_id_then_none_is_returned(store) {
        // GIVEN an empty store
        // WHEN get_agent is called with an id that was never inserted
        let result = store.get_agent("does-not-exist").unwrap();
        // THEN None is returned
        assert!(result.is_none());
    }

    given_an_existing_agent_when_upserted_with_new_hostname_and_last_seen_then_they_are_updated(store) {
        // GIVEN a store with an existing agent
        let mut rec = agent("agent-004", false, 500, 600);
        rec.hostname = "original-host".to_string();
        store.upsert_agent(&rec).unwrap();
        // WHEN the same agent is upserted with an updated hostname and last_seen
        rec.hostname = "updated-host".to_string();
        rec.last_seen = 700;
        store.upsert_agent(&rec).unwrap();
        // THEN hostname and last_seen are updated
        let got = store.get_agent("agent-004").unwrap().unwrap();
        assert_eq!(got.hostname, "updated-host");
        assert_eq!(got.last_seen, 700);
    }

    given_an_existing_agent_when_upserted_again_then_first_seen_is_preserved(store) {
        // GIVEN a store with an existing agent
        let mut rec = agent("agent-004", false, 500, 600);
        rec.hostname = "original-host".to_string();
        store.upsert_agent(&rec).unwrap();
        // WHEN the same agent is upserted with an updated hostname and last_seen
        rec.hostname = "updated-host".to_string();
        rec.last_seen = 700;
        store.upsert_agent(&rec).unwrap();
        // THEN first_seen is preserved from the original insert
        let got = store.get_agent("agent-004").unwrap().unwrap();
        assert_eq!(got.first_seen, 500);
    }

    // ── Agent list ──
    given_two_agents_when_list_agents_is_called_then_exactly_two_records_are_returned(store) {
        // GIVEN a store with two agents inserted
        for id in ["agent-A", "agent-B"] {
            store.upsert_agent(&agent(id, false, 1, 1)).unwrap();
        }
        // WHEN list_agents is called
        let agents = store.list_agents().unwrap();
        // THEN exactly two records are returned
        assert_eq!(agents.len(), 2);
    }

    // ── Approval ──
    given_an_unapproved_agent_when_approve_agent_is_called_then_get_agent_shows_approved(store) {
        // GIVEN a store with an unapproved agent
        store.upsert_agent(&agent("agent-002", false, 1, 1)).unwrap();
        // WHEN approve_agent is called
        store.approve_agent("agent-002").unwrap();
        // THEN get_agent shows approved = true
        let got = store.get_agent("agent-002").unwrap().unwrap();
        assert!(got.approved);
    }

    given_a_pending_agent_when_reject_agent_is_called_then_get_agent_shows_rejected_and_not_approved(store) {
        // GIVEN a store with a pending agent
        store.upsert_agent(&agent("agent-reject", false, 1, 1)).unwrap();
        // WHEN reject_agent is called
        store.reject_agent("agent-reject").unwrap();
        // THEN get_agent shows rejected = true and approved = false
        let got = store.get_agent("agent-reject").unwrap().unwrap();
        assert!(got.rejected);
        assert!(!got.approved);
    }

    given_an_approved_agent_when_upserted_in_maintenance_then_get_agent_shows_maintenance(store) {
        // GIVEN a store with an approved agent
        let mut rec = agent("agent-maintenance", true, 1, 1);
        rec.maintenance = false;
        store.upsert_agent(&rec).unwrap();
        // WHEN the agent is upserted after entering maintenance mode
        rec.maintenance = true;
        rec.last_seen = 2;
        store.upsert_agent(&rec).unwrap();
        // THEN get_agent shows maintenance = true
        let got = store.get_agent("agent-maintenance").unwrap().unwrap();
        assert!(got.maintenance);
    }

    given_an_approved_agent_when_upserted_with_new_runtime_settings_then_get_agent_returns_them(store) {
        // GIVEN a store with an approved agent
        let mut rec = agent("agent-settings", true, 1, 1);
        rec.collection_interval = 30;
        rec.process_limit = 25;
        store.upsert_agent(&rec).unwrap();
        // WHEN the agent is upserted with updated runtime settings
        rec.collection_interval = 12;
        rec.process_limit = 7;
        rec.last_seen = 2;
        store.upsert_agent(&rec).unwrap();
        // THEN get_agent returns the updated settings
        let got = store.get_agent("agent-settings").unwrap().unwrap();
        assert_eq!(got.collection_interval, 12);
        assert_eq!(got.process_limit, 7);
    }

    given_an_approved_agent_when_thresholds_are_saved_then_get_agent_returns_the_stored_values(store) {
        // GIVEN a store with an approved agent
        store.upsert_agent(&agent("agent-thresholds", true, 1, 1)).unwrap();
        // WHEN per-agent indicator thresholds are saved
        store.set_agent_thresholds(&thresholds_agent()).unwrap();
        // THEN get_agent returns the stored threshold values
        let got = store.get_agent("agent-thresholds").unwrap().unwrap();
        assert_eq!(got.cpu_warning_pct_of_avg, 110.0);
        assert_eq!(got.cpu_degraded_pct_of_avg, 140.0);
        assert_eq!(got.cpu_critical_pct_of_avg, 180.0);
        assert_eq!(got.memory_warning_pct_of_avg, 115.0);
        assert_eq!(got.memory_degraded_pct_of_avg, 145.0);
        assert_eq!(got.memory_critical_pct_of_avg, 185.0);
        assert_eq!(got.disk_warning_pct_of_avg, 120.0);
        assert_eq!(got.disk_degraded_pct_of_avg, 150.0);
        assert_eq!(got.disk_critical_pct_of_avg, 190.0);
        assert_eq!(got.network_warning_pct_of_avg, 130.0);
        assert_eq!(got.network_degraded_pct_of_avg, 160.0);
        assert_eq!(got.network_critical_pct_of_avg, 210.0);
    }

    given_an_approved_agent_when_a_collector_config_is_saved_then_get_agent_returns_it(store) {
        // GIVEN a store with an approved agent
        store.upsert_agent(&agent("agent-collector-config", true, 1, 1)).unwrap();
        // WHEN collector configuration is saved
        let mut config = CollectorConfig::default();
        config.cpu.warning_percent = 80.0;
        config.cpu.degraded_percent = 90.0;
        config.cpu.critical_percent = 95.0;
        config.cpu_readings = 2;
        config.disk_readings = 3;
        let mut disk = DiskMonitorConfig {
            mount_point: "/".to_string(),
            device: "/dev/sda1".to_string(),
            enabled: true,
            ..DiskMonitorConfig::default()
        };
        disk.thresholds.warning_percent = 81.0;
        config.disks.push(disk);
        let mut network = NetworkInterfaceConfig {
            interface_name: "eth0".to_string(),
            enabled: false,
            ..NetworkInterfaceConfig::default()
        };
        network.thresholds.warning_mbps = 100.0;
        config.networks.push(network);
        let process = ProcessWatchConfig {
            name: "TheWatcherAgent.exe".to_string(),
            expected_count: 2,
            ..ProcessWatchConfig::default()
        };
        config.processes.push(process);
        store.set_agent_collector_config("agent-collector-config", &config).unwrap();
        // THEN get_agent returns the stored collector config
        let got = store.get_agent("agent-collector-config").unwrap().unwrap();
        assert_eq!(got.collector_config.cpu.warning_percent, 80.0);
        assert_eq!(got.collector_config.cpu_readings, 2);
        assert_eq!(got.collector_config.disk_readings, 3);
        assert_eq!(got.collector_config.disks.len(), 1);
        assert_eq!(got.collector_config.disks[0].mount_point, "/");
        assert_eq!(got.collector_config.networks.len(), 1);
        assert!(!got.collector_config.networks[0].enabled);
        assert_eq!(got.collector_config.processes.len(), 1);
        assert_eq!(got.collector_config.processes[0].expected_count, 2);
    }

    given_a_stored_pending_status_when_read_then_it_is_returned(store) {
        // GIVEN a store with an approved agent
        store.upsert_agent(&agent("agent-pending-status", true, 1, 1)).unwrap();
        // WHEN a pending indicator status is stored
        store.set_pending_status("agent-pending-status", "cpu", "red", 2).unwrap();
        // THEN the pending status can be read back
        let pending = store.get_pending_status("agent-pending-status", "cpu").unwrap().unwrap();
        assert_eq!(pending.agent_id, "agent-pending-status");
        assert_eq!(pending.indicator, "cpu");
        assert_eq!(pending.target_status, "red");
        assert_eq!(pending.count, 2);
    }

    given_a_stored_pending_status_when_cleared_then_it_is_removed(store) {
        // GIVEN a store with an approved agent and a pending status
        store.upsert_agent(&agent("agent-pending-status", true, 1, 1)).unwrap();
        store.set_pending_status("agent-pending-status", "cpu", "red", 2).unwrap();
        // WHEN the pending status is cleared
        store.clear_pending_status("agent-pending-status", "cpu").unwrap();
        // THEN the pending status is removed
        assert!(store.get_pending_status("agent-pending-status", "cpu").unwrap().is_none());
    }

    given_a_new_store_when_the_default_admin_is_read_then_it_exists_without_the_plaintext_password(store) {
        // GIVEN an empty in-memory store
        // WHEN users and groups are listed
        let user = store.get_user_by_login("thewatcher").unwrap();
        // THEN the default admin user exists without storing the plaintext password
        let user = user.unwrap();
        assert_eq!(user.level, Level::Admin);
        assert_eq!(user.tenant_id, GLOBAL_TENANT_ID);
        assert!(user.built_in);
        assert_ne!(user.password_hash, thewatcher_server::store::DEFAULT_ADMIN_PASSWORD);
    }

    given_a_new_store_when_groups_are_listed_then_the_global_tenant_has_its_three_groups(store) {
        // GIVEN an empty in-memory store
        // WHEN the global tenant's groups are listed
        let groups = store.list_groups(GLOBAL_TENANT_ID).unwrap();
        // THEN the viewer, operator and admin groups exist
        let names: Vec<&str> = groups.iter().map(|group| group.name()).collect();
        assert_eq!(names, ["viewer", "operator", "admin"]);
    }

    given_a_soft_deleted_alert_when_active_queries_run_then_it_is_hidden(store) {
        // GIVEN a store with an agent and an alert
        store.upsert_agent(&agent("agent-alert", true, 1, 1)).unwrap();
        let mut a = alert("agent-alert", "cpu", "red", 100);
        a.message = "cpu changed from green to red".to_string();
        let alert_id = store.insert_alert(&a).unwrap();
        // WHEN the alert is soft-deleted
        store.soft_delete_alert(alert_id, 200).unwrap();
        // THEN active alert queries hide it
        assert!(store.list_alerts(false).unwrap().is_empty());
        assert!(store.list_unacknowledged_alerts().unwrap().is_empty());
    }

    given_a_soft_deleted_alert_when_historical_queries_run_then_it_is_still_included(store) {
        // GIVEN a store with an agent and an alert
        store.upsert_agent(&agent("agent-alert", true, 1, 1)).unwrap();
        let mut a = alert("agent-alert", "cpu", "red", 100);
        a.message = "cpu changed from green to red".to_string();
        let alert_id = store.insert_alert(&a).unwrap();
        // WHEN the alert is soft-deleted
        store.soft_delete_alert(alert_id, 200).unwrap();
        // THEN historical queries can still include it
        let all = store.list_alerts(true).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].deleted_at, 200);
    }

    given_a_connected_agent_last_seen_before_the_cutoff_when_marked_offline_then_it_is_disconnected(store) {
        // GIVEN a store with a connected approved agent last seen before the cutoff
        let mut rec = agent("agent-offline", true, 1, 1000);
        rec.connected = true;
        store.upsert_agent(&rec).unwrap();
        // WHEN mark_agents_offline_before is called with a newer cutoff
        store.mark_agents_offline_before(2000).unwrap();
        // THEN the agent is no longer connected
        let got = store.get_agent("agent-offline").unwrap().unwrap();
        assert!(!got.connected);
    }

    // ── Deletion ──
    given_a_known_agent_when_deleted_then_get_agent_returns_none(store) {
        // GIVEN a store with a known agent
        store.upsert_agent(&agent("agent-003", false, 1, 1)).unwrap();
        // WHEN delete_agent is called
        store.delete_agent("agent-003").unwrap();
        // THEN get_agent returns None
        assert!(store.get_agent("agent-003").unwrap().is_none());
    }

    given_a_known_agent_when_deleted_then_list_agents_no_longer_includes_it(store) {
        // GIVEN a store with a known agent
        store.upsert_agent(&agent("agent-003", false, 1, 1)).unwrap();
        // WHEN delete_agent is called
        store.delete_agent("agent-003").unwrap();
        // THEN list_agents no longer includes that agent
        for a in store.list_agents().unwrap() {
            assert_ne!(a.agent_id, "agent-003");
        }
    }

    // ── Metrics insertion and retrieval ──
    given_one_metrics_row_when_get_metrics_is_called_then_the_row_is_returned_with_its_fields(store) {
        // GIVEN a store with an agent and one metrics row
        store.upsert_agent(&agent("agent-m1", false, 1, 1)).unwrap();
        // arbitrary fixture bytes (CBOR map with one entry)
        let row = metrics_row("agent-m1", 5000, &[0xA1, 0x63, b'c', b'p', b'u', 0x00]);
        store.insert_metrics(&row).unwrap();
        // WHEN get_metrics is called
        let rows = store.get_metrics("agent-m1", 10).unwrap();
        // THEN one row is returned with the correct fields
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].agent_id, "agent-m1");
        assert_eq!(rows[0].timestamp_ms, 5000);
        assert_eq!(rows[0].metrics_cbor, row.metrics_cbor);
    }

    given_five_metrics_rows_when_get_metrics_is_called_with_limit_two_then_exactly_two_rows_are_returned(store) {
        // GIVEN a store with 5 metrics rows for one agent
        store.upsert_agent(&agent("agent-m2", false, 1, 1)).unwrap();
        for i in 1..=5 {
            store.insert_metrics(&metrics_row("agent-m2", i * 1000, &[0xA0])).unwrap();
        }
        // WHEN get_metrics is called with limit=2
        let rows = store.get_metrics("agent-m2", 2).unwrap();
        // THEN exactly 2 rows are returned
        assert_eq!(rows.len(), 2);
    }

    given_five_metrics_rows_when_get_metrics_is_called_with_a_limit_then_rows_are_newest_first(store) {
        // GIVEN a store with 5 metrics rows for one agent
        store.upsert_agent(&agent("agent-m2", false, 1, 1)).unwrap();
        for i in 1..=5 {
            store.insert_metrics(&metrics_row("agent-m2", i * 1000, &[0xA0])).unwrap();
        }
        // WHEN get_metrics is called with limit=2
        let rows = store.get_metrics("agent-m2", 2).unwrap();
        // THEN the rows are ordered newest first
        assert_eq!(rows[0].timestamp_ms, 5000);
        assert_eq!(rows[1].timestamp_ms, 4000);
    }

    given_two_agents_with_three_rows_each_when_latest_metrics_is_called_then_one_row_per_agent_is_returned(store) {
        // GIVEN two agents each with three metrics rows at different timestamps
        for id in ["alpha", "beta"] {
            store.upsert_agent(&agent(id, false, 1, 1)).unwrap();
            for t in [1000, 2000, 3000] {
                store.insert_metrics(&metrics_row(id, t, &[0xA0])).unwrap();
            }
        }
        // WHEN latest_metrics is called
        let latest = store.latest_metrics().unwrap();
        // THEN exactly one row is returned per agent
        assert_eq!(latest.len(), 2);
    }

    given_two_agents_with_three_rows_each_when_latest_metrics_is_called_then_each_row_is_the_most_recent(store) {
        // GIVEN two agents each with three metrics rows at different timestamps
        for id in ["alpha", "beta"] {
            store.upsert_agent(&agent(id, false, 1, 1)).unwrap();
            for t in [1000, 2000, 3000] {
                store.insert_metrics(&metrics_row(id, t, &[0xA0])).unwrap();
            }
        }
        // WHEN latest_metrics is called
        let latest = store.latest_metrics().unwrap();
        // THEN each row has the most recent timestamp
        for r in &latest {
            assert_eq!(r.timestamp_ms, 3000);
        }
    }

    // ── Alert note field ──
    given_an_active_alert_when_acknowledged_with_a_note_then_list_alerts_returns_note_and_ack_metadata(store) {
        // GIVEN a store with an agent and an active alert
        store.upsert_agent(&agent("agent-note", true, 1, 1)).unwrap();
        let mut a = alert("agent-note", "cpu", "red", 100);
        a.message = "cpu changed".to_string();
        let alert_id = store.insert_alert(&a).unwrap();
        // WHEN the alert is acknowledged with a note
        store
            .acknowledge_alert(alert_id, "operator1", 200, "Investigated \u{2014} transient spike, no action needed")
            .unwrap();
        // THEN list_alerts returns the stored note and ack metadata
        let alerts = store.list_alerts(false).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].acknowledged_by, "operator1");
        assert_eq!(alerts[0].acknowledged_at, 200);
        assert_eq!(alerts[0].note, "Investigated \u{2014} transient spike, no action needed");
    }

    given_an_active_alert_when_acknowledged_without_a_note_then_the_note_is_empty_and_ack_metadata_recorded(store) {
        // GIVEN a store with an agent and an active alert
        store.upsert_agent(&agent("agent-note", true, 1, 1)).unwrap();
        let mut a = alert("agent-note", "cpu", "red", 100);
        a.message = "cpu changed".to_string();
        let alert_id = store.insert_alert(&a).unwrap();
        // WHEN the alert is acknowledged without a note
        store.acknowledge_alert(alert_id, "operator2", 300, "").unwrap();
        // THEN the note is empty and ack metadata is still recorded
        let alerts = store.list_alerts(false).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].acknowledged_by, "operator2");
        assert_eq!(alerts[0].note, "");
    }

    // ── Alert escalation ──
    given_two_unacknowledged_alerts_of_different_ages_when_escalated_then_only_the_old_one_has_escalated_at(store) {
        // GIVEN a store with two unacknowledged alerts at different ages
        store.upsert_agent(&agent("agent-esc", true, 1, 1)).unwrap();
        store.insert_alert(&alert("agent-esc", "cpu", "red", 1000)).unwrap();
        store.insert_alert(&alert("agent-esc", "memory", "yellow", 9000)).unwrap();
        // WHEN escalate_old_alerts is called with a cutoff that only covers the older alert
        store.escalate_old_alerts(GLOBAL_TENANT_ID, 5000, 10000).unwrap();
        // THEN the old alert has a non-zero escalated_at
        let alerts = store.list_alerts(false).unwrap();
        assert_eq!(alerts.len(), 2);
        let old = alerts.iter().find(|a| a.indicator == "cpu").unwrap();
        let recent = alerts.iter().find(|a| a.indicator == "memory").unwrap();
        assert_eq!(old.escalated_at, 10000);
        assert_eq!(recent.escalated_at, 0);
    }

    // ── Bulk alert operations ──
    given_three_active_alerts_when_the_first_two_are_bulk_acknowledged_then_they_carry_the_ack_and_note(store) {
        // GIVEN a store with an agent and three active alerts
        let ids = store_with_alerts(store, "agent-bulk", "cpu", "red", 100, 3);
        // WHEN bulk_acknowledge_alerts is called on the first two
        store.bulk_acknowledge_alerts(&[ids[0], ids[1]], "ops-team", 500, "bulk ack").unwrap();
        // THEN the first two are acknowledged with the note
        let mut acked = 0;
        for a in store.list_alerts(false).unwrap() {
            if a.acknowledged_at > 0 {
                assert_eq!(a.acknowledged_by, "ops-team");
                assert_eq!(a.note, "bulk ack");
                acked += 1;
            }
        }
        assert_eq!(acked, 2);
    }

    given_three_active_alerts_when_the_first_two_are_bulk_acknowledged_then_the_third_stays_unacknowledged(store) {
        // GIVEN a store with an agent and three active alerts
        let ids = store_with_alerts(store, "agent-bulk", "cpu", "red", 100, 3);
        // WHEN bulk_acknowledge_alerts is called on the first two
        store.bulk_acknowledge_alerts(&[ids[0], ids[1]], "ops-team", 500, "bulk ack").unwrap();
        // THEN the third alert remains unacknowledged
        assert_eq!(store.list_unacknowledged_alerts().unwrap().len(), 1);
    }

    // ── Metrics window count ──
    given_five_metrics_rows_when_counting_the_middle_window_then_exactly_three_are_counted(store) {
        // GIVEN a store with 5 metrics rows for an agent spread over time
        store.upsert_agent(&agent("agent-cnt", false, 1, 1)).unwrap();
        for t in [1000, 2000, 3000, 4000, 5000] {
            store.insert_metrics(&metrics_row("agent-cnt", t, &[0xA0])).unwrap();
        }
        // WHEN count_metrics_in_window is called for the middle three timestamps
        let count = store.count_metrics_in_window("agent-cnt", 2000, 4000).unwrap();
        // THEN exactly 3 rows are counted
        assert_eq!(count, 3);
    }

    // ── Maintenance windows ──
    given_an_empty_store_when_a_maintenance_window_is_created_then_it_is_listed(store) {
        // GIVEN an empty store
        // WHEN a maintenance window is created
        let window_id = store.create_maintenance_window(&window()).unwrap();
        // THEN list_maintenance_windows includes it
        let windows = store.list_maintenance_windows(GLOBAL_TENANT_ID).unwrap();
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].window_id, window_id);
        assert_eq!(windows[0].agent_id, "*");
        assert_eq!(windows[0].reason, "patching");
    }

    given_a_maintenance_window_when_deleted_then_the_list_is_empty(store) {
        // GIVEN a store with a maintenance window
        let window_id = store.create_maintenance_window(&window()).unwrap();
        // WHEN it is deleted
        store.delete_maintenance_window(window_id).unwrap();
        // THEN the list is empty
        assert!(store.list_maintenance_windows(GLOBAL_TENANT_ID).unwrap().is_empty());
    }

    given_four_alerts_when_three_are_bulk_soft_deleted_then_only_one_active_alert_remains(store) {
        // GIVEN a store with an agent and four alerts
        let ids = store_with_alerts(store, "agent-bulk-del", "disk", "amber", 200, 4);
        // WHEN bulk_soft_delete_alerts archives three of the four
        store.bulk_soft_delete_alerts(&[ids[0], ids[1], ids[2]], 999).unwrap();
        // THEN only one active alert remains
        assert_eq!(store.list_alerts(false).unwrap().len(), 1);
    }

    given_four_alerts_when_three_are_bulk_soft_deleted_then_the_historical_view_includes_all_four(store) {
        // GIVEN a store with an agent and four alerts
        let ids = store_with_alerts(store, "agent-bulk-del", "disk", "amber", 200, 4);
        // WHEN bulk_soft_delete_alerts archives three of the four
        store.bulk_soft_delete_alerts(&[ids[0], ids[1], ids[2]], 999).unwrap();
        // THEN the historical view includes all four
        assert_eq!(store.list_alerts(true).unwrap().len(), 4);
    }
}

// ── SQLite only: reopening a database file ──

/// Creates the file-backed fixture and returns the tenant and the user's id.
fn create_tenant_maintained_agent(path: &str) -> (i64, i64) {
    let store = sqlite_store(path);
    let tenant = store.create_tenant("Engineering", 1).unwrap().unwrap();
    let mut rec = agent("agent-tenant", true, 1, 2);
    rec.tenant_id = tenant;
    rec.hostname = "tenant-host".to_string();
    rec.maintenance = true;
    rec.maintenance_reason = "patch window".to_string();
    rec.maintenance_until = 123456;
    store.upsert_agent(&rec).unwrap();
    let user = store
        .create_user(tenant, "eve@example.test", "hash", Level::Operator)
        .unwrap()
        .unwrap();
    (tenant, user)
}

#[test]
fn given_a_file_store_with_a_maintained_agent_when_reopened_then_the_maintenance_metadata_is_retained() {
    // GIVEN a file-backed store with a maintained approved agent of a tenant
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), "agent-tenant-maintenance.db");
    create_tenant_maintained_agent(&path);
    // WHEN the store is reopened
    let reopened = sqlite_store(&path);
    // THEN the agent maintenance metadata is retained
    let got = reopened.get_agent("agent-tenant").unwrap().unwrap();
    assert!(got.maintenance);
    assert_eq!(got.maintenance_reason, "patch window");
    assert_eq!(got.maintenance_until, 123456);
}

#[test]
fn given_a_file_store_with_a_tenant_agent_and_user_when_reopened_then_the_tenant_and_membership_are_retained() {
    // GIVEN a file-backed store with a tenant, its agent and an operator
    let dir = tempfile::tempdir().unwrap();
    let path = db_path(dir.path(), "agent-tenant-maintenance.db");
    let (tenant, user) = create_tenant_maintained_agent(&path);
    // WHEN the store is reopened
    let reopened = sqlite_store(&path);
    // THEN the agent's tenant and the user's group membership are retained
    assert_eq!(reopened.get_agent("agent-tenant").unwrap().unwrap().tenant_id, tenant);
    let operators = reopened
        .list_groups(tenant)
        .unwrap()
        .into_iter()
        .find(|group| group.level == Level::Operator)
        .unwrap()
        .group_id;
    assert_eq!(reopened.get_user_groups(user).unwrap(), vec![operators]);
    // AND the reopen did not bootstrap a second global tenant
    assert_eq!(reopened.list_tenants().unwrap().len(), 2);
}
