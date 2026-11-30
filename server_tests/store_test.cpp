#include "../server/session_token.hpp"
#include "../server/store_sqlite.hpp"
#include "store_test_backend.hpp"
#include "test_support/temp_dir.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <sqlite3.h>

using namespace thewatcher;
using namespace thewatcher::server;

#ifndef THEWATCHER_STORE_TEST_POSTGRES
namespace
{
std::filesystem::path unique_store_path(const char* name)
{
    auto dir = thewatcher::test::process_temp_dir().path() / "store";
    std::filesystem::create_directories(dir);
    auto path = dir / name;
    std::filesystem::remove(path);
    std::filesystem::remove(path.string() + "-wal");
    std::filesystem::remove(path.string() + "-shm");
    return path;
}
} // namespace
#endif

// Every SCENARIO opens its own TestStore (store_test_backend.hpp): an in-memory
// SQLite database, or, when built with THEWATCHER_STORE_TEST_POSTGRES, a
// private PostgreSQL schema. The same scenarios therefore run against both
// backends, which is the parity contract of the Store interface.

// ── Empty store ───────────────────────────────────────────────────────────────

SCENARIO("A freshly created store has no agents or metrics")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        THEN("list_agents returns an empty vector")
        {
            REQUIRE(store.list_agents().empty());
        }

        AND_THEN("latest_metrics returns an empty vector")
        {
            REQUIRE(store.latest_metrics().empty());
        }
    }
}

// ── Agent upsert and retrieval ────────────────────────────────────────────────

SCENARIO("An agent can be upserted and retrieved by id")
{
    GIVEN("an in-memory store and a populated AgentRecord")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-001";
        rec.hostname = "test-host";
        rec.platform = "linux";
        rec.curve_public_key_z85 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        rec.approved = false;
        rec.first_seen = 1000;
        rec.last_seen = 2000;

        WHEN("the record is upserted")
        {
            store.upsert_agent(rec);

            THEN("get_agent returns the stored record")
            {
                auto got = store.get_agent("agent-001");
                REQUIRE(got.has_value());
                REQUIRE(got->agent_id == "agent-001");
                REQUIRE(got->hostname == "test-host");
                REQUIRE(got->platform == "linux");
                REQUIRE(got->curve_public_key_z85 == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
                REQUIRE(got->approved == false);
                REQUIRE(got->first_seen == 1000);
                REQUIRE(got->last_seen == 2000);
            }
        }
    }
}

SCENARIO("get_agent returns nullopt for an unknown id")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("get_agent is called with an id that was never inserted")
        {
            auto result = store.get_agent("does-not-exist");

            THEN("nullopt is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }
    }
}

SCENARIO("Upserting an existing agent updates mutable fields but preserves first_seen")
{
    GIVEN("a store with an existing agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-004";
        rec.hostname = "original-host";
        rec.first_seen = 500;
        rec.last_seen = 600;
        store.upsert_agent(rec);

        WHEN("the same agent is upserted with an updated hostname and last_seen")
        {
            rec.hostname = "updated-host";
            rec.last_seen = 700;
            store.upsert_agent(rec);

            THEN("hostname and last_seen are updated")
            {
                auto got = store.get_agent("agent-004");
                REQUIRE(got.has_value());
                REQUIRE(got->hostname == "updated-host");
                REQUIRE(got->last_seen == 700);
            }

            AND_THEN("first_seen is preserved from the original insert")
            {
                auto got = store.get_agent("agent-004");
                REQUIRE(got.has_value());
                REQUIRE(got->first_seen == 500);
            }
        }
    }
}

// ── Agent list ────────────────────────────────────────────────────────────────

SCENARIO("list_agents returns all stored agents")
{
    GIVEN("a store with two agents inserted")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        for (auto id : {"agent-A", "agent-B"})
        {
            AgentRecord r;
            r.agent_id = id;
            r.first_seen = 1;
            r.last_seen = 1;
            store.upsert_agent(r);
        }

        WHEN("list_agents is called")
        {
            auto agents = store.list_agents();

            THEN("exactly two records are returned")
            {
                REQUIRE(agents.size() == 2);
            }
        }
    }
}

// ── Approval ──────────────────────────────────────────────────────────────────

SCENARIO("Approving an agent sets the approved flag to true")
{
    GIVEN("a store with an unapproved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-002";
        rec.approved = false;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("approve_agent is called")
        {
            store.approve_agent("agent-002");

            THEN("get_agent shows approved = true")
            {
                auto got = store.get_agent("agent-002");
                REQUIRE(got.has_value());
                REQUIRE(got->approved == true);
            }
        }
    }
}

SCENARIO("Rejecting an agent prevents later enrollment approval")
{
    GIVEN("a store with a pending agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-reject";
        rec.approved = false;
        rec.rejected = false;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("reject_agent is called")
        {
            store.reject_agent("agent-reject");

            THEN("get_agent shows rejected = true and approved = false")
            {
                auto got = store.get_agent("agent-reject");
                REQUIRE(got.has_value());
                REQUIRE(got->rejected == true);
                REQUIRE(got->approved == false);
            }
        }
    }
}

SCENARIO("Agent maintenance state is persisted across upserts")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-maintenance";
        rec.approved = true;
        rec.maintenance = false;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("the agent is upserted after entering maintenance mode")
        {
            rec.maintenance = true;
            rec.last_seen = 2;
            store.upsert_agent(rec);

            THEN("get_agent shows maintenance = true")
            {
                auto got = store.get_agent("agent-maintenance");
                REQUIRE(got.has_value());
                REQUIRE(got->maintenance == true);
            }
        }
    }
}

SCENARIO("Agent runtime settings are persisted across upserts")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-settings";
        rec.approved = true;
        rec.collection_interval = 30;
        rec.process_limit = 25;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("the agent is upserted with updated runtime settings")
        {
            rec.collection_interval = 12;
            rec.process_limit = 7;
            rec.last_seen = 2;
            store.upsert_agent(rec);

            THEN("get_agent returns the updated settings")
            {
                auto got = store.get_agent("agent-settings");
                REQUIRE(got.has_value());
                REQUIRE(got->collection_interval == 12);
                REQUIRE(got->process_limit == 7);
            }
        }
    }
}

SCENARIO("Agent threshold settings are persisted across upserts")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-thresholds";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("per-agent indicator thresholds are saved")
        {
            rec.cpu_warning_pct_of_avg = 110.0;
            rec.cpu_degraded_pct_of_avg = 140.0;
            rec.cpu_critical_pct_of_avg = 180.0;
            rec.memory_warning_pct_of_avg = 115.0;
            rec.memory_degraded_pct_of_avg = 145.0;
            rec.memory_critical_pct_of_avg = 185.0;
            rec.disk_warning_pct_of_avg = 120.0;
            rec.disk_degraded_pct_of_avg = 150.0;
            rec.disk_critical_pct_of_avg = 190.0;
            rec.network_warning_pct_of_avg = 130.0;
            rec.network_degraded_pct_of_avg = 160.0;
            rec.network_critical_pct_of_avg = 210.0;
            store.set_agent_thresholds(rec);

            THEN("get_agent returns the stored threshold values")
            {
                auto got = store.get_agent("agent-thresholds");
                REQUIRE(got.has_value());
                REQUIRE(got->cpu_warning_pct_of_avg == 110.0);
                REQUIRE(got->cpu_degraded_pct_of_avg == 140.0);
                REQUIRE(got->cpu_critical_pct_of_avg == 180.0);
                REQUIRE(got->memory_warning_pct_of_avg == 115.0);
                REQUIRE(got->memory_degraded_pct_of_avg == 145.0);
                REQUIRE(got->memory_critical_pct_of_avg == 185.0);
                REQUIRE(got->disk_warning_pct_of_avg == 120.0);
                REQUIRE(got->disk_degraded_pct_of_avg == 150.0);
                REQUIRE(got->disk_critical_pct_of_avg == 190.0);
                REQUIRE(got->network_warning_pct_of_avg == 130.0);
                REQUIRE(got->network_degraded_pct_of_avg == 160.0);
                REQUIRE(got->network_critical_pct_of_avg == 210.0);
            }
        }
    }
}

SCENARIO("Agent collector config is persisted across upserts")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-collector-config";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("collector configuration is saved")
        {
            CollectorConfig config;
            config.cpu.warning_percent = 80.0;
            config.cpu.degraded_percent = 90.0;
            config.cpu.critical_percent = 95.0;
            config.cpu_readings = 2;
            config.disk_readings = 3;

            DiskMonitorConfig disk;
            disk.mount_point = "/";
            disk.device = "/dev/sda1";
            disk.enabled = true;
            disk.thresholds.warning_percent = 81.0;
            config.disks.push_back(disk);

            NetworkInterfaceConfig network;
            network.interface_name = "eth0";
            network.enabled = false;
            network.thresholds.warning_mbps = 100.0;
            config.networks.push_back(network);

            ProcessWatchConfig process;
            process.name = "TheWatcherAgent.exe";
            process.expected_count = 2;
            config.processes.push_back(process);

            rec.collector_config = config;
            store.set_agent_collector_config(rec.agent_id, config);

            THEN("get_agent returns the stored collector config")
            {
                auto got = store.get_agent(rec.agent_id);
                REQUIRE(got.has_value());
                REQUIRE(got->collector_config.cpu.warning_percent == 80.0);
                REQUIRE(got->collector_config.cpu_readings == 2);
                REQUIRE(got->collector_config.disk_readings == 3);
                REQUIRE(got->collector_config.disks.size() == 1);
                REQUIRE(got->collector_config.disks[0].mount_point == "/");
                REQUIRE(got->collector_config.networks.size() == 1);
                REQUIRE(got->collector_config.networks[0].enabled == false);
                REQUIRE(got->collector_config.processes.size() == 1);
                REQUIRE(got->collector_config.processes[0].expected_count == 2);
            }
        }
    }
}

SCENARIO("Pending indicator readings are persisted and can be cleared")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-pending-status";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("a pending indicator status is stored")
        {
            store.set_pending_status("agent-pending-status", "cpu", "red", 2);

            THEN("the pending status can be read back")
            {
                auto pending = store.get_pending_status("agent-pending-status", "cpu");
                REQUIRE(pending.has_value());
                REQUIRE(pending->agent_id == "agent-pending-status");
                REQUIRE(pending->indicator == "cpu");
                REQUIRE(pending->target_status == "red");
                REQUIRE(pending->count == 2);
            }

            AND_WHEN("the pending status is cleared")
            {
                store.clear_pending_status("agent-pending-status", "cpu");

                THEN("the pending status is removed")
                {
                    REQUIRE_FALSE(store.get_pending_status("agent-pending-status", "cpu").has_value());
                }
            }
        }
    }
}

#ifndef THEWATCHER_STORE_TEST_POSTGRES // reopening a database file is SQLite-specific
SCENARIO("Agent maintenance metadata and group membership survive reopening the store")
{
    GIVEN("a file-backed store with a maintained approved agent assigned to groups")
    {
        auto path = unique_store_path("agent-groups-maintenance.db");
        int64_t engineering = 0;
        int64_t production = 0;

        {
            SqliteStore store(path.string());
            engineering = store.create_group("Engineering");
            production = store.create_group("Production");

            AgentRecord rec;
            rec.agent_id = "agent-grouped";
            rec.hostname = "grouped-host";
            rec.approved = true;
            rec.maintenance = true;
            rec.maintenance_reason = "patch window";
            rec.maintenance_until = 123456;
            rec.first_seen = 1;
            rec.last_seen = 2;
            store.upsert_agent(rec);
            store.set_agent_groups(rec.agent_id, {engineering, production});
        }

        WHEN("the store is reopened")
        {
            SqliteStore reopened(path.string());

            THEN("the agent maintenance metadata is retained")
            {
                auto got = reopened.get_agent("agent-grouped");
                REQUIRE(got.has_value());
                REQUIRE(got->maintenance == true);
                REQUIRE(got->maintenance_reason == "patch window");
                REQUIRE(got->maintenance_until == 123456);
            }

            AND_THEN("the agent group membership is retained")
            {
                auto groups = reopened.get_agent_groups("agent-grouped");
                REQUIRE(groups.size() == 2);
                REQUIRE(groups[0] == engineering);
                REQUIRE(groups[1] == production);
            }
        }
    }
}

#endif // THEWATCHER_STORE_TEST_POSTGRES

SCENARIO("A new store bootstraps the default admin user and Admins group")
{
    GIVEN("an empty in-memory store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("users and groups are listed")
        {
            auto user = store.get_user_by_username("thewatcher");
            auto groups = store.list_groups();

            THEN("the default admin user exists without storing the plaintext password")
            {
                REQUIRE(user.has_value());
                REQUIRE(user->role == "global_admin");
                REQUIRE(user->built_in == true);
                REQUIRE(user->password_hash != "look_at_me");
            }

            AND_THEN("the Admins group exists")
            {
                bool found = false;
                for (const auto& group : groups)
                    found = found || (group.name == "Admins" && group.built_in);
                REQUIRE(found);
            }
        }
    }
}

SCENARIO("Soft-deleted alerts are hidden from active alert queries but remain historical")
{
    GIVEN("a store with an agent and an alert")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        AgentRecord rec;
        rec.agent_id = "agent-alert";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        AlertRecord alert;
        alert.agent_id = rec.agent_id;
        alert.indicator = "cpu";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.message = "cpu changed from green to red";
        alert.created_at = 100;
        auto alert_id = store.insert_alert(alert);

        WHEN("the alert is soft-deleted")
        {
            store.soft_delete_alert(alert_id, 200);

            THEN("active alert queries hide it")
            {
                REQUIRE(store.list_alerts(false).empty());
                REQUIRE(store.list_unacknowledged_alerts().empty());
            }

            AND_THEN("historical queries can still include it")
            {
                auto all = store.list_alerts(true);
                REQUIRE(all.size() == 1);
                REQUIRE(all[0].deleted_at == 200);
            }
        }
    }
}

SCENARIO("Approved agents are marked offline after the configured cutoff")
{
    GIVEN("a store with a connected approved agent last seen before the cutoff")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-offline";
        rec.approved = true;
        rec.connected = true;
        rec.first_seen = 1;
        rec.last_seen = 1000;
        store.upsert_agent(rec);

        WHEN("mark_agents_offline_before is called with a newer cutoff")
        {
            store.mark_agents_offline_before(2000);

            THEN("the agent is no longer connected")
            {
                auto got = store.get_agent("agent-offline");
                REQUIRE(got.has_value());
                REQUIRE(got->connected == false);
            }
        }
    }
}

// ── Deletion ──────────────────────────────────────────────────────────────────

SCENARIO("Deleting an agent removes it from the store")
{
    GIVEN("a store with a known agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-003";
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        WHEN("delete_agent is called")
        {
            store.delete_agent("agent-003");

            THEN("get_agent returns nullopt")
            {
                REQUIRE_FALSE(store.get_agent("agent-003").has_value());
            }

            AND_THEN("list_agents no longer includes that agent")
            {
                auto agents = store.list_agents();
                for (auto& a : agents)
                    REQUIRE(a.agent_id != "agent-003");
            }
        }
    }
}

// ── Metrics insertion and retrieval ───────────────────────────────────────────

SCENARIO("Metrics can be inserted and retrieved for an agent")
{
    GIVEN("a store with an agent and one metrics row")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-m1";
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        MetricsRow row;
        row.agent_id = "agent-m1";
        row.timestamp_ms = 5000;
        row.metrics_cbor = {0xA1, 0x63, 'c', 'p', 'u', 0x00}; // arbitrary fixture bytes (CBOR map with one entry).
        store.insert_metrics(row);

        WHEN("get_metrics is called")
        {
            auto rows = store.get_metrics("agent-m1", 10);

            THEN("one row is returned with the correct fields")
            {
                REQUIRE(rows.size() == 1);
                REQUIRE(rows[0].agent_id == "agent-m1");
                REQUIRE(rows[0].timestamp_ms == 5000);
                REQUIRE(rows[0].metrics_cbor == row.metrics_cbor);
            }
        }
    }
}

SCENARIO("get_metrics respects the row limit and returns newest rows first")
{
    GIVEN("a store with 5 metrics rows for one agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-m2";
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        for (int i = 1; i <= 5; ++i)
        {
            MetricsRow row;
            row.agent_id = "agent-m2";
            row.timestamp_ms = i * 1000;
            row.metrics_cbor = {0xA0}; // empty CBOR map.
            store.insert_metrics(row);
        }

        WHEN("get_metrics is called with limit=2")
        {
            auto rows = store.get_metrics("agent-m2", 2);

            THEN("exactly 2 rows are returned")
            {
                REQUIRE(rows.size() == 2);
            }

            AND_THEN("the rows are ordered newest first")
            {
                REQUIRE(rows[0].timestamp_ms == 5000);
                REQUIRE(rows[1].timestamp_ms == 4000);
            }
        }
    }
}

SCENARIO("latest_metrics returns one row per agent with their most recent timestamp")
{
    GIVEN("two agents each with three metrics rows at different timestamps")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        for (auto id : {"alpha", "beta"})
        {
            AgentRecord r;
            r.agent_id = id;
            r.first_seen = 1;
            r.last_seen = 1;
            store.upsert_agent(r);

            for (int t : {1000, 2000, 3000})
            {
                MetricsRow row;
                row.agent_id = id;
                row.timestamp_ms = t;
                row.metrics_cbor = {0xA0}; // empty CBOR map.
                store.insert_metrics(row);
            }
        }

        WHEN("latest_metrics is called")
        {
            auto latest = store.latest_metrics();

            THEN("exactly one row is returned per agent")
            {
                REQUIRE(latest.size() == 2);
            }

            AND_THEN("each row has the most recent timestamp")
            {
                for (auto& r : latest)
                    REQUIRE(r.timestamp_ms == 3000);
            }
        }
    }
}

// ── Alert note field ──────────────────────────────────────────────────────────

SCENARIO("Acknowledging an alert stores the operator note alongside the ack metadata")
{
    GIVEN("a store with an agent and an active alert")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-note";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        AlertRecord alert;
        alert.agent_id = "agent-note";
        alert.indicator = "cpu";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.message = "cpu changed";
        alert.created_at = 100;
        const auto alert_id = store.insert_alert(alert);

        WHEN("the alert is acknowledged with a note")
        {
            store.acknowledge_alert(alert_id, "operator1", 200, "Investigated — transient spike, no action needed");

            THEN("list_alerts returns the stored note and ack metadata")
            {
                auto alerts = store.list_alerts(false);
                REQUIRE(alerts.size() == 1);
                REQUIRE(alerts[0].acknowledged_by == "operator1");
                REQUIRE(alerts[0].acknowledged_at == 200);
                REQUIRE(alerts[0].note == "Investigated — transient spike, no action needed");
            }
        }

        WHEN("the alert is acknowledged without a note")
        {
            store.acknowledge_alert(alert_id, "operator2", 300);

            THEN("the note is empty and ack metadata is still recorded")
            {
                auto alerts = store.list_alerts(false);
                REQUIRE(alerts.size() == 1);
                REQUIRE(alerts[0].acknowledged_by == "operator2");
                REQUIRE(alerts[0].note == "");
            }
        }
    }
}

// ── Alert escalation ──────────────────────────────────────────────────────────

SCENARIO("Unacknowledged alerts older than the cutoff are escalated")
{
    GIVEN("a store with two unacknowledged alerts at different ages")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-esc";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        AlertRecord old_alert;
        old_alert.agent_id = "agent-esc";
        old_alert.indicator = "cpu";
        old_alert.old_status = "green";
        old_alert.new_status = "red";
        old_alert.created_at = 1000;
        store.insert_alert(old_alert);

        AlertRecord recent_alert;
        recent_alert.agent_id = "agent-esc";
        recent_alert.indicator = "memory";
        recent_alert.old_status = "green";
        recent_alert.new_status = "yellow";
        recent_alert.created_at = 9000;
        store.insert_alert(recent_alert);

        WHEN("escalate_old_alerts is called with a cutoff that only covers the older alert")
        {
            store.escalate_old_alerts(5000, 10000);

            THEN("the old alert has a non-zero escalated_at")
            {
                auto alerts = store.list_alerts(false);
                REQUIRE(alerts.size() == 2);
                auto it_old = std::find_if(alerts.begin(), alerts.end(), [](const AlertRecord& a) {
                    return a.indicator == "cpu";
                });
                auto it_recent = std::find_if(alerts.begin(), alerts.end(), [](const AlertRecord& a) {
                    return a.indicator == "memory";
                });
                REQUIRE(it_old != alerts.end());
                REQUIRE(it_recent != alerts.end());
                REQUIRE(it_old->escalated_at == 10000);
                REQUIRE(it_recent->escalated_at == 0);
            }
        }
    }
}

// ── Bulk alert operations ─────────────────────────────────────────────────────

SCENARIO("Bulk acknowledging alerts sets ack metadata on all specified alerts")
{
    GIVEN("a store with an agent and three active alerts")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-bulk";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        std::vector<int64_t> ids;
        for (int i = 0; i < 3; ++i)
        {
            AlertRecord alert;
            alert.agent_id = "agent-bulk";
            alert.indicator = "cpu";
            alert.old_status = "green";
            alert.new_status = "red";
            alert.message = "alert";
            alert.created_at = 100 + i;
            ids.push_back(store.insert_alert(alert));
        }

        WHEN("bulk_acknowledge_alerts is called on the first two")
        {
            store.bulk_acknowledge_alerts({ids[0], ids[1]}, "ops-team", 500, "bulk ack");

            THEN("the first two are acknowledged with the note")
            {
                auto alerts = store.list_alerts(false);
                int acked = 0;
                for (const auto& a : alerts)
                {
                    if (a.acknowledged_at > 0)
                    {
                        REQUIRE(a.acknowledged_by == "ops-team");
                        REQUIRE(a.note == "bulk ack");
                        ++acked;
                    }
                }
                REQUIRE(acked == 2);
            }

            AND_THEN("the third alert remains unacknowledged")
            {
                REQUIRE(store.list_unacknowledged_alerts().size() == 1);
            }
        }
    }
}

// ── Metrics window count ──────────────────────────────────────────────────────

SCENARIO("count_metrics_in_window counts only rows within the time window")
{
    GIVEN("a store with 5 metrics rows for an agent spread over time")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-cnt";
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        for (int t : {1000, 2000, 3000, 4000, 5000})
        {
            MetricsRow row;
            row.agent_id = "agent-cnt";
            row.timestamp_ms = t;
            row.metrics_cbor = {0xA0};
            store.insert_metrics(row);
        }

        WHEN("count_metrics_in_window is called for the middle three timestamps")
        {
            auto count = store.count_metrics_in_window("agent-cnt", 2000, 4000);

            THEN("exactly 3 rows are counted")
            {
                REQUIRE(count == 3);
            }
        }
    }
}

// ── Maintenance windows ───────────────────────────────────────────────────────

SCENARIO("Maintenance windows can be created, listed, and deleted")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("a maintenance window is created")
        {
            MaintenanceWindowRecord w;
            w.agent_id = "*";
            w.start_ms = 1000;
            w.end_ms = 5000;
            w.reason = "patching";
            w.created_by = "admin";
            w.created_at = 500;
            auto window_id = store.create_maintenance_window(w);

            THEN("list_maintenance_windows includes it")
            {
                auto windows = store.list_maintenance_windows();
                REQUIRE(windows.size() == 1);
                REQUIRE(windows[0].window_id == window_id);
                REQUIRE(windows[0].agent_id == "*");
                REQUIRE(windows[0].reason == "patching");
            }

            AND_WHEN("it is deleted")
            {
                store.delete_maintenance_window(window_id);

                THEN("the list is empty")
                {
                    REQUIRE(store.list_maintenance_windows().empty());
                }
            }
        }
    }
}

SCENARIO("Bulk soft-deleting alerts hides all specified alerts from active queries")
{
    GIVEN("a store with an agent and four alerts")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-bulk-del";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        std::vector<int64_t> ids;
        for (int i = 0; i < 4; ++i)
        {
            AlertRecord alert;
            alert.agent_id = "agent-bulk-del";
            alert.indicator = "disk";
            alert.old_status = "green";
            alert.new_status = "amber";
            alert.message = "alert";
            alert.created_at = 200 + i;
            ids.push_back(store.insert_alert(alert));
        }

        WHEN("bulk_soft_delete_alerts archives three of the four")
        {
            store.bulk_soft_delete_alerts({ids[0], ids[1], ids[2]}, 999);

            THEN("only one active alert remains")
            {
                REQUIRE(store.list_alerts(false).size() == 1);
            }

            AND_THEN("the historical view includes all four")
            {
                REQUIRE(store.list_alerts(true).size() == 4);
            }
        }
    }
}

// ── Dead-agent alert helpers ──────────────────────────────────────────────────

SCENARIO("get_offline_unalerted_agent_ids returns only offline approved agents with no active Heartbeat alert")
{
    GIVEN("a store with several agents in different states")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        auto make_agent = [&](const std::string& id, bool approved, bool connected, bool maintenance) {
            AgentRecord r;
            r.agent_id = id;
            r.approved = approved;
            r.connected = connected;
            r.maintenance = maintenance;
            r.first_seen = 1;
            r.last_seen = connected ? 9999 : 1; // offline agents have old last_seen
            store.upsert_agent(r);
        };

        make_agent("agent-online", true, true, false);           // online — excluded
        make_agent("agent-offline-ok", true, false, false);      // offline, no alert — should appear
        make_agent("agent-offline-alerted", true, false, false); // offline, has alert — excluded
        make_agent("agent-pending", false, false, false);        // not approved — excluded
        make_agent("agent-maintenance", true, false, true);      // maintenance — excluded

        AlertRecord alert;
        alert.agent_id = "agent-offline-alerted";
        alert.indicator = "Heartbeat";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.message = "offline";
        alert.created_at = 100;
        store.insert_alert(alert);

        WHEN("get_offline_unalerted_agent_ids is called")
        {
            auto ids = store.get_offline_unalerted_agent_ids();

            THEN("only the unalerted offline approved non-maintenance agent is returned")
            {
                REQUIRE(ids.size() == 1);
                REQUIRE(ids[0] == "agent-offline-ok");
            }
        }
    }
}

SCENARIO("archive_heartbeat_alerts_for_agent removes active Heartbeat alerts for that agent only")
{
    GIVEN("two agents each with an active Heartbeat alert")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        for (auto id : {"agent-A", "agent-B"})
        {
            AgentRecord r;
            r.agent_id = id;
            r.approved = true;
            r.first_seen = 1;
            r.last_seen = 1;
            store.upsert_agent(r);

            AlertRecord alert;
            alert.agent_id = id;
            alert.indicator = "Heartbeat";
            alert.old_status = "green";
            alert.new_status = "red";
            alert.message = "offline";
            alert.created_at = 100;
            store.insert_alert(alert);
        }

        WHEN("archive_heartbeat_alerts_for_agent is called for agent-A")
        {
            store.archive_heartbeat_alerts_for_agent("agent-A", 500);

            THEN("agent-A has no active alerts")
            {
                auto active = store.list_alerts(false);
                for (const auto& a : active)
                    REQUIRE(a.agent_id != "agent-A");
            }

            AND_THEN("agent-B still has its active alert")
            {
                auto active = store.list_alerts(false);
                bool found = false;
                for (const auto& a : active)
                    found = found || (a.agent_id == "agent-B");
                REQUIRE(found);
            }

            AND_THEN("the archived alert for agent-A is visible in the historical view")
            {
                auto all = store.list_alerts(true);
                bool found = false;
                for (const auto& a : all)
                    found = found || (a.agent_id == "agent-A" && a.deleted_at == 500);
                REQUIRE(found);
            }
        }
    }
}

SCENARIO("active_maintenance_windows only returns windows that span the current time")
{
    GIVEN("a store with windows in the past, present, and future")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        MaintenanceWindowRecord past;
        past.agent_id = "*";
        past.start_ms = 100;
        past.end_ms = 500;
        past.created_at = 50;
        store.create_maintenance_window(past);

        MaintenanceWindowRecord active;
        active.agent_id = "agent-x";
        active.start_ms = 900;
        active.end_ms = 2000;
        active.created_at = 800;
        store.create_maintenance_window(active);

        MaintenanceWindowRecord future;
        future.agent_id = "*";
        future.start_ms = 5000;
        future.end_ms = 9000;
        future.created_at = 800;
        store.create_maintenance_window(future);

        WHEN("active_maintenance_windows is queried at time 1000")
        {
            auto windows = store.active_maintenance_windows(1000);

            THEN("only the currently active window is returned")
            {
                REQUIRE(windows.size() == 1);
                REQUIRE(windows[0].agent_id == "agent-x");
            }
        }
    }
}

SCENARIO("set_agent_description stores a description against a known agent")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "desc-agent";
        agent.hostname = "host";
        agent.approved = true;
        store.upsert_agent(agent);

        WHEN("set_agent_description is called with a non-empty string")
        {
            store.set_agent_description("desc-agent", "Primary database server");

            THEN("the description is returned when the agent is listed")
            {
                auto agents = store.list_agents();
                auto it = std::find_if(agents.begin(), agents.end(), [](const AgentRecord& r) {
                    return r.agent_id == "desc-agent";
                });
                REQUIRE(it != agents.end());
                REQUIRE(it->description == "Primary database server");
            }
        }

        WHEN("set_agent_description is called twice")
        {
            store.set_agent_description("desc-agent", "first");
            store.set_agent_description("desc-agent", "second");

            THEN("the latest value is stored")
            {
                auto agents = store.list_agents();
                auto it = std::find_if(agents.begin(), agents.end(), [](const AgentRecord& r) {
                    return r.agent_id == "desc-agent";
                });
                REQUIRE(it != agents.end());
                REQUIRE(it->description == "second");
            }
        }
    }
}

SCENARIO("disable_user and enable_user toggle the disabled flag")
{
    GIVEN("a store with a non-built-in user")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        store.create_user("operator1", "hash", "operator");

        auto users = store.list_users();
        auto it = std::find_if(users.begin(), users.end(), [](const UserRecord& r) {
            return r.username == "operator1";
        });
        REQUIRE(it != users.end());
        int64_t uid = it->user_id;

        WHEN("the user is disabled")
        {
            store.disable_user(uid);

            THEN("list_users shows the user as disabled")
            {
                auto updated = store.list_users();
                auto u = std::find_if(updated.begin(), updated.end(), [](const UserRecord& r) {
                    return r.username == "operator1";
                });
                REQUIRE(u != updated.end());
                REQUIRE(u->disabled == true);
            }
        }

        WHEN("a disabled user is re-enabled")
        {
            store.disable_user(uid);
            store.enable_user(uid);

            THEN("list_users shows the user as active again")
            {
                auto updated = store.list_users();
                auto u = std::find_if(updated.begin(), updated.end(), [](const UserRecord& r) {
                    return r.username == "operator1";
                });
                REQUIRE(u != updated.end());
                REQUIRE(u->disabled == false);
            }
        }
    }
}

SCENARIO("delete_user removes a non-built-in user")
{
    GIVEN("a store with two users")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        store.create_user("to-delete", "h1", "viewer");
        store.create_user("to-keep", "h2", "viewer");

        auto before = store.list_users();
        auto it = std::find_if(before.begin(), before.end(), [](const UserRecord& r) {
            return r.username == "to-delete";
        });
        REQUIRE(it != before.end());
        int64_t del_uid = it->user_id;

        WHEN("delete_user is called for the first user")
        {
            store.delete_user(del_uid);

            THEN("the user no longer appears in list_users")
            {
                auto after = store.list_users();
                auto gone = std::find_if(after.begin(), after.end(), [](const UserRecord& r) {
                    return r.username == "to-delete";
                });
                REQUIRE(gone == after.end());

                auto kept = std::find_if(after.begin(), after.end(), [](const UserRecord& r) {
                    return r.username == "to-keep";
                });
                REQUIRE(kept != after.end());
            }
        }
    }
}

SCENARIO("update_user_password changes the stored credential hash")
{
    GIVEN("a store with a user")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        store.create_user("pwuser", "old-hash", "viewer");

        auto users = store.list_users();
        auto it = std::find_if(users.begin(), users.end(), [](const UserRecord& r) {
            return r.username == "pwuser";
        });
        REQUIRE(it != users.end());
        int64_t uid = it->user_id;

        WHEN("update_user_password is called with a new hash")
        {
            store.update_user_password(uid, "new-hash");

            THEN("the stored password_hash reflects the new value")
            {
                auto updated = store.list_users();
                auto u = std::find_if(updated.begin(), updated.end(), [](const UserRecord& r) {
                    return r.username == "pwuser";
                });
                REQUIRE(u != updated.end());
                REQUIRE(u->password_hash == "new-hash");
                REQUIRE(u->password_hash != "old-hash");
            }
        }
    }
}

SCENARIO("list_approved_agents and list_pending_agents filter by enrollment state")
{
    GIVEN("a store with approved, pending, and rejected agents")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord pending_agent;
        pending_agent.agent_id = "pending-1";
        pending_agent.hostname = "pending-host";
        pending_agent.approved = false;
        pending_agent.rejected = false;
        store.upsert_agent(pending_agent);

        AgentRecord approved_agent;
        approved_agent.agent_id = "approved-1";
        approved_agent.hostname = "approved-host";
        approved_agent.approved = false;
        store.upsert_agent(approved_agent);
        store.approve_agent("approved-1");

        AgentRecord rejected_agent;
        rejected_agent.agent_id = "rejected-1";
        rejected_agent.hostname = "rejected-host";
        rejected_agent.approved = false;
        rejected_agent.rejected = false;
        store.upsert_agent(rejected_agent);
        store.reject_agent("rejected-1");

        WHEN("list_approved_agents is called")
        {
            auto approved = store.list_approved_agents();

            THEN("only the approved agent is returned")
            {
                REQUIRE(approved.size() == 1);
                REQUIRE(approved[0].agent_id == "approved-1");
            }
        }

        WHEN("list_pending_agents is called")
        {
            auto pending = store.list_pending_agents();

            THEN("only the unapproved, unrejected agent is returned")
            {
                REQUIRE(pending.size() == 1);
                REQUIRE(pending[0].agent_id == "pending-1");
            }
        }
    }
}

SCENARIO("session lifecycle: create, retrieve by token, and expire")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("a session is created and retrieved before expiry")
        {
            SessionRecord session;
            session.token = "tok-abc";
            session.user_id = 1;
            session.username = "thewatcher";
            session.role = "global_admin";
            session.created_at = 1000;
            session.expires_at = 9999;
            store.create_session(session);

            auto result = store.get_session("tok-abc", 5000);

            THEN("the session record is returned with correct fields")
            {
                REQUIRE(result.has_value());
                REQUIRE(result->username == "thewatcher");
                REQUIRE(result->role == "global_admin");
                REQUIRE(result->expires_at == 9999);
            }
        }

        WHEN("a session is retrieved after its expiry time")
        {
            SessionRecord session;
            session.token = "tok-expired";
            session.user_id = 1;
            session.username = "thewatcher";
            session.role = "global_admin";
            session.created_at = 1000;
            session.expires_at = 2000;
            store.create_session(session);

            auto result = store.get_session("tok-expired", 5000);

            THEN("no session is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }

        WHEN("a session is deleted and then looked up")
        {
            SessionRecord session;
            session.token = "tok-delete";
            session.user_id = 1;
            session.username = "thewatcher";
            session.role = "global_admin";
            session.created_at = 1000;
            session.expires_at = 99999;
            store.create_session(session);
            store.delete_session("tok-delete");

            auto result = store.get_session("tok-delete", 5000);

            THEN("no session is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }

        WHEN("an unknown token is looked up")
        {
            auto result = store.get_session("nonexistent-token", 1000);

            THEN("no session is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }
    }
}

SCENARIO("settings key-value store persists values with fallback for missing keys")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("a missing key is fetched without a fallback")
        {
            auto value = store.get_setting("no_such_key", "");

            THEN("an empty string is returned")
            {
                REQUIRE(value.empty());
            }
        }

        WHEN("a missing key is fetched with an explicit fallback")
        {
            auto value = store.get_setting("no_such_key", "default-value");

            THEN("the fallback is returned")
            {
                REQUIRE(value == "default-value");
            }
        }

        WHEN("a key is set and then retrieved")
        {
            store.set_setting("notifications.webhook_url", "https://hooks.example.com/alert");
            auto value = store.get_setting("notifications.webhook_url", "");

            THEN("the stored value is returned")
            {
                REQUIRE(value == "https://hooks.example.com/alert");
            }
        }

        WHEN("a key is overwritten")
        {
            store.set_setting("offline_after_seconds", "120");
            store.set_setting("offline_after_seconds", "300");

            THEN("the latest value is returned")
            {
                REQUIRE(store.get_setting("offline_after_seconds", "") == "300");
            }
        }
    }
}

SCENARIO("group management: groups can be created and listed")
{
    GIVEN("a fresh store with only the built-in Admins group")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        auto initial = store.list_groups();
        REQUIRE(initial.size() == 1);
        REQUIRE(initial[0].name == "Admins");
        REQUIRE(initial[0].built_in == true);

        WHEN("a new group is created")
        {
            auto new_id = store.create_group("Production");

            THEN("it appears in list_groups and the returned id is positive")
            {
                REQUIRE(new_id > 0);
                auto groups = store.list_groups();
                REQUIRE(groups.size() == 2);
                bool found = false;
                for (const auto& g : groups)
                    found = found || (g.name == "Production" && !g.built_in);
                REQUIRE(found);
            }
        }

        WHEN("multiple groups are created")
        {
            store.create_group("Group A");
            store.create_group("Group B");

            THEN("list_groups returns all of them")
            {
                REQUIRE(store.list_groups().size() == 3); // Admins + A + B
            }
        }
    }
}

SCENARIO("agent group membership can be set and retrieved")
{
    GIVEN("a store with an agent and two groups")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "grp-agent";
        agent.hostname = "grp-host";
        agent.approved = true;
        store.upsert_agent(agent);

        int64_t gid1 = store.create_group("Production");
        int64_t gid2 = store.create_group("Databases");

        WHEN("the agent is assigned to both groups")
        {
            store.set_agent_groups("grp-agent", {gid1, gid2});
            auto groups = store.get_agent_groups("grp-agent");

            THEN("both group ids are returned")
            {
                REQUIRE(groups.size() == 2);
                bool has1 = std::find(groups.begin(), groups.end(), gid1) != groups.end();
                bool has2 = std::find(groups.begin(), groups.end(), gid2) != groups.end();
                REQUIRE(has1);
                REQUIRE(has2);
            }
        }

        WHEN("the agent's group assignment is replaced")
        {
            store.set_agent_groups("grp-agent", {gid1, gid2});
            store.set_agent_groups("grp-agent", {gid2});
            auto groups = store.get_agent_groups("grp-agent");

            THEN("only the new group is retained")
            {
                REQUIRE(groups.size() == 1);
                REQUIRE(groups[0] == gid2);
            }
        }

        WHEN("the agent is assigned to no groups")
        {
            store.set_agent_groups("grp-agent", {gid1});
            store.set_agent_groups("grp-agent", {});

            THEN("get_agent_groups returns an empty list")
            {
                REQUIRE(store.get_agent_groups("grp-agent").empty());
            }
        }
    }
}

SCENARIO("user group membership can be set and retrieved")
{
    GIVEN("a store with a user and two groups")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        int64_t uid = store.create_user("viewer1", "hash", "viewer");
        int64_t gid1 = store.create_group("TeamA");
        int64_t gid2 = store.create_group("TeamB");

        WHEN("the user is assigned to a group")
        {
            store.set_user_groups(uid, {gid1});
            auto groups = store.get_user_groups(uid);

            THEN("that group is returned")
            {
                REQUIRE(groups.size() == 1);
                REQUIRE(groups[0] == gid1);
            }
        }

        WHEN("the user's group assignment is replaced")
        {
            store.set_user_groups(uid, {gid1});
            store.set_user_groups(uid, {gid2});
            auto groups = store.get_user_groups(uid);

            THEN("only the new group is retained")
            {
                REQUIRE(groups.size() == 1);
                REQUIRE(groups[0] == gid2);
            }
        }
    }
}

SCENARIO("status history records transitions and the latest entry is queryable per indicator")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "hist-agent";
        agent.hostname = "hist-host";
        agent.approved = true;
        store.upsert_agent(agent);

        WHEN("two status transitions are inserted for the cpu indicator")
        {
            StatusHistoryRow row1;
            row1.agent_id = "hist-agent";
            row1.indicator = "cpu";
            row1.old_status = "green";
            row1.new_status = "yellow";
            row1.message = "cpu changed";
            row1.created_at = 1000;
            store.insert_status_history(row1);

            StatusHistoryRow row2;
            row2.agent_id = "hist-agent";
            row2.indicator = "cpu";
            row2.old_status = "yellow";
            row2.new_status = "red";
            row2.message = "cpu worsened";
            row2.created_at = 2000;
            store.insert_status_history(row2);

            THEN("latest_status_for_indicator returns the most recent row")
            {
                auto latest = store.latest_status_for_indicator("hist-agent", "cpu");
                REQUIRE(latest.has_value());
                REQUIRE(latest->new_status == "red");
                REQUIRE(latest->old_status == "yellow");
                REQUIRE(latest->created_at == 2000);
            }

            AND_THEN("list_status_history returns both rows with the most recent first")
            {
                auto history = store.list_status_history("hist-agent", 10);
                REQUIRE(history.size() == 2);
                REQUIRE(history[0].new_status == "red");
                REQUIRE(history[1].new_status == "yellow");
            }
        }

        WHEN("a transition is inserted for a different indicator")
        {
            StatusHistoryRow cpu_row;
            cpu_row.agent_id = "hist-agent";
            cpu_row.indicator = "cpu";
            cpu_row.old_status = "green";
            cpu_row.new_status = "amber";
            cpu_row.created_at = 1000;
            store.insert_status_history(cpu_row);

            StatusHistoryRow mem_row;
            mem_row.agent_id = "hist-agent";
            mem_row.indicator = "memory";
            mem_row.old_status = "green";
            mem_row.new_status = "yellow";
            mem_row.created_at = 2000;
            store.insert_status_history(mem_row);

            THEN("latest_status_for_indicator is independent per indicator")
            {
                auto cpu_latest = store.latest_status_for_indicator("hist-agent", "cpu");
                REQUIRE(cpu_latest.has_value());
                REQUIRE(cpu_latest->new_status == "amber");

                auto mem_latest = store.latest_status_for_indicator("hist-agent", "memory");
                REQUIRE(mem_latest.has_value());
                REQUIRE(mem_latest->new_status == "yellow");
            }
        }

        WHEN("latest_status_for_indicator is called for an unknown indicator")
        {
            THEN("nullopt is returned")
            {
                REQUIRE_FALSE(store.latest_status_for_indicator("hist-agent", "unknown").has_value());
            }
        }
    }
}

SCENARIO("pending status accumulates consecutive readings and clears on recovery")
{
    GIVEN("a store with an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "pending-agent";
        agent.hostname = "pending-host";
        agent.approved = true;
        store.upsert_agent(agent);

        WHEN("a pending status is set for the first reading")
        {
            store.set_pending_status("pending-agent", "cpu", "red", 1);

            THEN("get_pending_status returns the stored record")
            {
                auto pending = store.get_pending_status("pending-agent", "cpu");
                REQUIRE(pending.has_value());
                REQUIRE(pending->target_status == "red");
                REQUIRE(pending->count == 1);
            }
        }

        WHEN("the pending count is incremented across two calls")
        {
            store.set_pending_status("pending-agent", "cpu", "red", 1);
            store.set_pending_status("pending-agent", "cpu", "red", 2);

            THEN("the count is updated to the latest value")
            {
                auto pending = store.get_pending_status("pending-agent", "cpu");
                REQUIRE(pending.has_value());
                REQUIRE(pending->count == 2);
            }
        }

        WHEN("the pending status is cleared")
        {
            store.set_pending_status("pending-agent", "cpu", "red", 1);
            store.clear_pending_status("pending-agent", "cpu");

            THEN("get_pending_status returns nullopt")
            {
                REQUIRE_FALSE(store.get_pending_status("pending-agent", "cpu").has_value());
            }
        }

        WHEN("get_pending_status is called when no record exists")
        {
            THEN("nullopt is returned")
            {
                REQUIRE_FALSE(store.get_pending_status("pending-agent", "cpu").has_value());
            }
        }
    }
}

SCENARIO("clear_active_alerts_for_agent archives only that agent's alerts")
{
    GIVEN("a store with active alerts for two different agents")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord a1;
        a1.agent_id = "agent-one";
        a1.hostname = "host-one";
        a1.approved = true;
        store.upsert_agent(a1);

        AgentRecord a2;
        a2.agent_id = "agent-two";
        a2.hostname = "host-two";
        a2.approved = true;
        store.upsert_agent(a2);

        AlertRecord alert1;
        alert1.agent_id = "agent-one";
        alert1.indicator = "cpu";
        alert1.old_status = "green";
        alert1.new_status = "red";
        alert1.created_at = 1000;
        store.insert_alert(alert1);

        AlertRecord alert2;
        alert2.agent_id = "agent-two";
        alert2.indicator = "memory";
        alert2.old_status = "green";
        alert2.new_status = "amber";
        alert2.created_at = 2000;
        store.insert_alert(alert2);

        WHEN("clear_active_alerts_for_agent is called for agent-one")
        {
            store.clear_active_alerts_for_agent("agent-one", 5000);

            THEN("agent-one's alert is archived but agent-two's alert remains active")
            {
                auto unacked = store.list_unacknowledged_alerts();
                REQUIRE(unacked.size() == 1);
                REQUIRE(unacked[0].agent_id == "agent-two");
            }

            AND_THEN("the cleared alert is still retrievable and shows as acknowledged by maintenance")
            {
                auto all = store.list_alerts(false);
                bool found_cleared = false;
                for (const auto& a : all)
                    found_cleared = found_cleared || (a.agent_id == "agent-one" && a.acknowledged_at > 0);
                REQUIRE(found_cleared);
            }
        }
    }
}

// ── Silence rules ─────────────────────────────────────────────────────────────

SCENARIO("Silence rules can be created, listed, and deleted")
{
    TestStoreHandle test_store;
    Store& store = test_store.store();
    const int64_t now = 1'000'000;

    GIVEN("an empty silences table")
    {
        THEN("list_silences returns empty")
        {
            REQUIRE(store.list_silences().empty());
        }

        WHEN("a global silence rule is created")
        {
            SilenceRecord rec;
            rec.agent_id = "*";
            rec.indicator = "*";
            rec.reason = "planned maintenance";
            rec.until_ms = now + 3'600'000;
            rec.created_by = "admin";
            rec.created_at = now;
            const auto id = store.create_silence(rec);

            THEN("the rule is returned by list_silences")
            {
                auto list = store.list_silences();
                REQUIRE(list.size() == 1);
                REQUIRE(list[0].silence_id == id);
                REQUIRE(list[0].agent_id == "*");
                REQUIRE(list[0].indicator == "*");
                REQUIRE(list[0].reason == "planned maintenance");
                REQUIRE(list[0].until_ms == now + 3'600'000);
                REQUIRE(list[0].created_by == "admin");
            }

            AND_THEN("is_silenced returns true for any agent/indicator during the window")
            {
                REQUIRE(store.is_silenced("agent-x", "cpu", now + 1000));
                REQUIRE(store.is_silenced("agent-y", "memory", now + 1000));
            }

            AND_THEN("is_silenced returns false after the window expires")
            {
                REQUIRE_FALSE(store.is_silenced("agent-x", "cpu", now + 3'600'001));
            }

            AND_THEN("deleting the rule removes it")
            {
                store.delete_silence(id);
                REQUIRE(store.list_silences().empty());
                REQUIRE_FALSE(store.is_silenced("agent-x", "cpu", now + 1000));
            }
        }
    }
}

SCENARIO("Silence rules support wildcard and specific matching")
{
    TestStoreHandle test_store;
    Store& store = test_store.store();
    const int64_t now = 2'000'000;
    const int64_t future = now + 3'600'000;

    GIVEN("a silence rule scoped to a specific agent")
    {
        SilenceRecord rec;
        rec.agent_id = "agent-alpha";
        rec.indicator = "*";
        rec.reason = "agent-specific";
        rec.until_ms = future;
        rec.created_by = "op";
        rec.created_at = now;
        store.create_silence(rec);

        THEN("is_silenced is true for that agent")
        {
            REQUIRE(store.is_silenced("agent-alpha", "cpu", now + 1000));
        }

        AND_THEN("is_silenced is false for a different agent")
        {
            REQUIRE_FALSE(store.is_silenced("agent-beta", "cpu", now + 1000));
        }
    }

    GIVEN("a silence rule scoped to a specific indicator")
    {
        SilenceRecord rec;
        rec.agent_id = "*";
        rec.indicator = "memory";
        rec.reason = "memory spike expected";
        rec.until_ms = future;
        rec.created_by = "op";
        rec.created_at = now;
        store.create_silence(rec);

        THEN("is_silenced is true for that indicator on any agent")
        {
            REQUIRE(store.is_silenced("agent-x", "memory", now + 1000));
        }

        AND_THEN("is_silenced is false for a different indicator")
        {
            REQUIRE_FALSE(store.is_silenced("agent-x", "cpu", now + 1000));
        }
    }
}

// ── Metrics pruning ───────────────────────────────────────────────────────────

SCENARIO("prune_metrics_before removes old metrics rows")
{
    TestStoreHandle test_store;
    Store& store = test_store.store();

    GIVEN("three metrics rows at different timestamps")
    {
        AgentRecord agent;
        agent.agent_id = "agent-prune";
        agent.hostname = "host";
        agent.approved = true;
        store.upsert_agent(agent);

        MetricsRow r1;
        r1.agent_id = "agent-prune";
        r1.timestamp_ms = 1000;
        r1.metrics_cbor = {0x01};
        store.insert_metrics(r1);

        MetricsRow r2;
        r2.agent_id = "agent-prune";
        r2.timestamp_ms = 2000;
        r2.metrics_cbor = {0x02};
        store.insert_metrics(r2);

        MetricsRow r3;
        r3.agent_id = "agent-prune";
        r3.timestamp_ms = 3000;
        r3.metrics_cbor = {0x03};
        store.insert_metrics(r3);

        WHEN("pruning with cutoff=2500 (removes rows <=2499)")
        {
            store.prune_metrics_before(2500);

            THEN("only the row at timestamp 3000 remains")
            {
                auto rows = store.get_metrics("agent-prune", 100);
                REQUIRE(rows.size() == 1);
                REQUIRE(rows[0].timestamp_ms == 3000);
            }
        }

        WHEN("pruning with cutoff=0 removes nothing")
        {
            store.prune_metrics_before(0);

            THEN("all three rows remain")
            {
                REQUIRE(store.get_metrics("agent-prune", 100).size() == 3);
            }
        }

        WHEN("pruning with cutoff=4000 removes everything")
        {
            store.prune_metrics_before(4000);

            THEN("no rows remain")
            {
                REQUIRE(store.get_metrics("agent-prune", 100).empty());
            }
        }
    }
}

// ── Alert acknowledgment prevents escalation ──────────────────────────────────

SCENARIO("Acknowledged alerts are not escalated by escalate_old_alerts")
{
    GIVEN("a store with one acknowledged and one unacknowledged alert both older than the cutoff")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-esc-ack";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        AlertRecord acked_alert;
        acked_alert.agent_id = "agent-esc-ack";
        acked_alert.indicator = "cpu";
        acked_alert.old_status = "green";
        acked_alert.new_status = "red";
        acked_alert.created_at = 1000;
        auto acked_id = store.insert_alert(acked_alert);
        store.acknowledge_alert(acked_id, "operator1", 1500, "acknowledged");

        AlertRecord unacked_alert;
        unacked_alert.agent_id = "agent-esc-ack";
        unacked_alert.indicator = "memory";
        unacked_alert.old_status = "green";
        unacked_alert.new_status = "amber";
        unacked_alert.created_at = 1000;
        store.insert_alert(unacked_alert);

        WHEN("escalate_old_alerts is called with a cutoff that covers both alerts")
        {
            store.escalate_old_alerts(5000, 9000);

            THEN("only the unacknowledged alert is escalated")
            {
                auto alerts = store.list_alerts(false);
                auto cpu_it = std::find_if(alerts.begin(), alerts.end(), [](const AlertRecord& a) {
                    return a.indicator == "cpu";
                });
                auto mem_it = std::find_if(alerts.begin(), alerts.end(), [](const AlertRecord& a) {
                    return a.indicator == "memory";
                });

                REQUIRE(cpu_it != alerts.end());
                REQUIRE(mem_it != alerts.end());
                REQUIRE(cpu_it->escalated_at == 0);
                REQUIRE(mem_it->escalated_at == 9000);
            }
        }
    }
}

// ── Log match CRUD ────────────────────────────────────────────────────────────

SCENARIO("Log matches can be inserted and retrieved by agent")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "log-agent";
        agent.hostname = "log-host";
        agent.approved = true;
        store.upsert_agent(agent);

        WHEN("a log match is inserted for that agent")
        {
            LogMatchRecord rec;
            rec.agent_id = "log-agent";
            rec.indicator_name = "log:error";
            rec.path = "/var/log/app.log";
            rec.matched_line = "ERROR: connection refused";
            rec.severity = "red";
            rec.created_at = 5000;
            store.insert_log_match(rec);

            THEN("list_log_matches returns it")
            {
                auto matches = store.list_log_matches("log-agent", 10);
                REQUIRE(matches.size() == 1);
                REQUIRE(matches[0].agent_id == "log-agent");
                REQUIRE(matches[0].indicator_name == "log:error");
                REQUIRE(matches[0].path == "/var/log/app.log");
                REQUIRE(matches[0].matched_line == "ERROR: connection refused");
                REQUIRE(matches[0].severity == "red");
                REQUIRE(matches[0].created_at == 5000);
            }
        }

        WHEN("multiple log matches are inserted and a limit is applied")
        {
            for (int i = 0; i < 5; ++i)
            {
                LogMatchRecord rec;
                rec.agent_id = "log-agent";
                rec.indicator_name = "log:warn";
                rec.path = "/var/log/app.log";
                rec.matched_line = "WARN line " + std::to_string(i);
                rec.severity = "yellow";
                rec.created_at = 1000 + i;
                store.insert_log_match(rec);
            }

            THEN("the limit is respected and newest entries come first")
            {
                auto matches = store.list_log_matches("log-agent", 3);
                REQUIRE(matches.size() == 3);
                REQUIRE(matches[0].created_at >= matches[1].created_at);
                REQUIRE(matches[1].created_at >= matches[2].created_at);
            }
        }

        WHEN("list_log_matches is called for an agent with no matches")
        {
            THEN("an empty vector is returned")
            {
                REQUIRE(store.list_log_matches("log-agent", 10).empty());
            }
        }
    }
}

SCENARIO("Log matches are isolated per agent")
{
    GIVEN("a store with two agents each with a log match")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        for (auto id : {"agent-A", "agent-B"})
        {
            AgentRecord r;
            r.agent_id = id;
            r.hostname = id;
            r.approved = true;
            store.upsert_agent(r);

            LogMatchRecord rec;
            rec.agent_id = id;
            rec.indicator_name = "log:error";
            rec.path = "/var/log/app.log";
            rec.matched_line = std::string("line from ") + id;
            rec.severity = "red";
            rec.created_at = 1000;
            store.insert_log_match(rec);
        }

        WHEN("list_log_matches is called for agent-A")
        {
            auto matches = store.list_log_matches("agent-A", 10);

            THEN("only agent-A's match is returned")
            {
                REQUIRE(matches.size() == 1);
                REQUIRE(matches[0].agent_id == "agent-A");
                REQUIRE(matches[0].matched_line == "line from agent-A");
            }
        }
    }
}

// ── Custom views CRUD ─────────────────────────────────────────────────────────

SCENARIO("Views can be created, retrieved, updated, and deleted")
{
    GIVEN("a store with a user")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const int64_t uid = store.create_user("view-owner", "hash", "operator");

        WHEN("a private view is created for that user")
        {
            ViewRecord v;
            v.owner_user_id = uid;
            v.owner_username = "view-owner";
            v.name = "My Servers";
            v.is_public = false;
            v.agent_ids = {"agent-1", "agent-2"};
            v.created_at = 1000;
            const auto view_id = store.create_view(v);

            THEN("get_view returns the record")
            {
                auto got = store.get_view(view_id);
                REQUIRE(got.has_value());
                REQUIRE(got->view_id == view_id);
                REQUIRE(got->name == "My Servers");
                REQUIRE(got->owner_user_id == uid);
                REQUIRE(got->owner_username == "view-owner");
                REQUIRE(got->is_public == false);
                REQUIRE(got->agent_ids.size() == 2);
            }

            AND_THEN("list_views for the owner includes it")
            {
                auto views = store.list_views(uid);
                REQUIRE(views.size() == 1);
                REQUIRE(views[0].view_id == view_id);
            }

            AND_WHEN("it is updated with new name and agents")
            {
                auto rec = store.get_view(view_id);
                REQUIRE(rec.has_value());
                rec->name = "Renamed View";
                rec->agent_ids = {"agent-3"};
                rec->is_public = true;
                store.update_view(*rec);

                THEN("get_view reflects the changes")
                {
                    auto updated = store.get_view(view_id);
                    REQUIRE(updated.has_value());
                    REQUIRE(updated->name == "Renamed View");
                    REQUIRE(updated->is_public == true);
                    REQUIRE(updated->agent_ids.size() == 1);
                    REQUIRE(updated->agent_ids[0] == "agent-3");
                }
            }

            AND_WHEN("the view is deleted")
            {
                store.delete_view(view_id);

                THEN("get_view returns nullopt")
                {
                    REQUIRE_FALSE(store.get_view(view_id).has_value());
                }

                AND_THEN("list_views for the owner is empty")
                {
                    REQUIRE(store.list_views(uid).empty());
                }
            }
        }
    }
}

SCENARIO("list_views returns own views and public views but not other users' private views")
{
    GIVEN("two users each with a private view, and one user with a public view")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const int64_t uid_a = store.create_user("user-a", "ha", "operator");
        const int64_t uid_b = store.create_user("user-b", "hb", "operator");

        ViewRecord priv_a;
        priv_a.owner_user_id = uid_a;
        priv_a.owner_username = "user-a";
        priv_a.name = "Private A";
        priv_a.is_public = false;
        priv_a.created_at = 1000;
        store.create_view(priv_a);

        ViewRecord priv_b;
        priv_b.owner_user_id = uid_b;
        priv_b.owner_username = "user-b";
        priv_b.name = "Private B";
        priv_b.is_public = false;
        priv_b.created_at = 2000;
        store.create_view(priv_b);

        ViewRecord pub_b;
        pub_b.owner_user_id = uid_b;
        pub_b.owner_username = "user-b";
        pub_b.name = "Public B";
        pub_b.is_public = true;
        pub_b.created_at = 3000;
        store.create_view(pub_b);

        WHEN("list_views is called for user-a")
        {
            auto views = store.list_views(uid_a);

            THEN("user-a sees their own private view and user-b's public view")
            {
                REQUIRE(views.size() == 2);
                bool saw_priv_a = false, saw_pub_b = false;
                for (const auto& v : views)
                {
                    if (v.name == "Private A")
                        saw_priv_a = true;
                    if (v.name == "Public B")
                        saw_pub_b = true;
                }
                REQUIRE(saw_priv_a);
                REQUIRE(saw_pub_b);
            }

            AND_THEN("user-a does not see user-b's private view")
            {
                for (const auto& v : views)
                    REQUIRE(v.name != "Private B");
            }
        }

        WHEN("list_views is called for user-b")
        {
            auto views = store.list_views(uid_b);

            THEN("user-b sees both their own views but not user-a's private view")
            {
                REQUIRE(views.size() == 2);
                for (const auto& v : views)
                    REQUIRE(v.name != "Private A");
            }
        }
    }
}

SCENARIO("get_view returns nullopt for an unknown view id")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("get_view is called with a non-existent id")
        {
            auto result = store.get_view(9999);

            THEN("nullopt is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }
    }
}

// ── get_metrics_in_window boundaries ─────────────────────────────────────────

SCENARIO("get_metrics_in_window uses inclusive boundaries and returns only rows in range")
{
    GIVEN("a store with four metrics rows at distinct timestamps")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "win-agent";
        agent.hostname = "win-host";
        agent.approved = true;
        store.upsert_agent(agent);

        for (int64_t ts : {1000LL, 2000LL, 3000LL, 4000LL})
        {
            MetricsRow r;
            r.agent_id = "win-agent";
            r.timestamp_ms = ts;
            r.metrics_cbor = {0xA0};
            store.insert_metrics(r);
        }

        WHEN("the window exactly covers the middle two rows [2000, 3000]")
        {
            auto rows = store.get_metrics_in_window("win-agent", 2000, 3000);

            THEN("both boundary rows are included (>= and <=)")
            {
                REQUIRE(rows.size() == 2);
                bool has_2000 = false, has_3000 = false;
                for (const auto& r : rows)
                {
                    if (r.timestamp_ms == 2000)
                        has_2000 = true;
                    if (r.timestamp_ms == 3000)
                        has_3000 = true;
                }
                REQUIRE(has_2000);
                REQUIRE(has_3000);
            }
        }

        WHEN("the window covers only a single timestamp [2000, 2000]")
        {
            auto rows = store.get_metrics_in_window("win-agent", 2000, 2000);

            THEN("exactly one row is returned")
            {
                REQUIRE(rows.size() == 1);
                REQUIRE(rows[0].timestamp_ms == 2000);
            }
        }

        WHEN("the window is empty (since > until)")
        {
            auto rows = store.get_metrics_in_window("win-agent", 3000, 2000);

            THEN("no rows are returned")
            {
                REQUIRE(rows.empty());
            }
        }
    }
}

SCENARIO("get_metrics_in_window returns empty for an agent with no rows in the range")
{
    GIVEN("a store with an agent but no metrics")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "no-rows";
        agent.hostname = "host";
        agent.approved = true;
        store.upsert_agent(agent);

        WHEN("the window is queried")
        {
            auto rows = store.get_metrics_in_window("no-rows", 0, 9999999);

            THEN("an empty vector is returned")
            {
                REQUIRE(rows.empty());
            }
        }
    }
}

// ── Re-acknowledging an alert ─────────────────────────────────────────────────

SCENARIO("Re-acknowledging an already-acknowledged alert overwrites the note and timestamp")
{
    GIVEN("a store with an acknowledged alert")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord rec;
        rec.agent_id = "agent-reack";
        rec.approved = true;
        rec.first_seen = 1;
        rec.last_seen = 1;
        store.upsert_agent(rec);

        AlertRecord alert;
        alert.agent_id = "agent-reack";
        alert.indicator = "cpu";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.created_at = 100;
        auto id = store.insert_alert(alert);
        store.acknowledge_alert(id, "alice", 200, "first ack");

        WHEN("the same alert is acknowledged again by a different operator")
        {
            store.acknowledge_alert(id, "bob", 500, "second ack");

            THEN("the latest ack metadata replaces the previous one")
            {
                auto alerts = store.list_alerts(false);
                REQUIRE(alerts.size() == 1);
                REQUIRE(alerts[0].acknowledged_by == "bob");
                REQUIRE(alerts[0].acknowledged_at == 500);
                REQUIRE(alerts[0].note == "second ack");
            }
        }
    }
}

// ── Session expiry ────────────────────────────────────────────────────────────

SCENARIO("get_session respects the expiry timestamp and rejects disabled users")
{
    GIVEN("a store with a user and an active session expiring at t=5000")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        // Use the bootstrapped admin user (user_id=1, username="thewatcher").
        auto users = store.list_users();
        auto admin_it = std::find_if(users.begin(), users.end(), [](const UserRecord& u) {
            return u.built_in;
        });
        REQUIRE(admin_it != users.end());

        SessionRecord session;
        session.token = "tok-expiry";
        session.user_id = admin_it->user_id;
        session.username = admin_it->username;
        session.role = admin_it->role;
        session.created_at = 1000;
        session.expires_at = 5000;
        store.create_session(session);

        WHEN("get_session is called before expiry (now_ms=4999)")
        {
            auto result = store.get_session("tok-expiry", 4999);

            THEN("the session record is returned")
            {
                REQUIRE(result.has_value());
                REQUIRE(result->username == admin_it->username);
            }
        }

        WHEN("get_session is called exactly at expiry (now_ms=5000)")
        {
            // expires_at > now_ms; at boundary now_ms==expires_at the condition is false
            auto result = store.get_session("tok-expiry", 5000);

            THEN("the session is expired and nullopt is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }

        WHEN("get_session is called after expiry (now_ms=6000)")
        {
            auto result = store.get_session("tok-expiry", 6000);

            THEN("nullopt is returned")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }
    }
}

SCENARIO("get_session returns nullopt when the user account is disabled")
{
    GIVEN("a store with a disabled user who has an active session")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        const int64_t uid = store.create_user("locked-user", "hash", "operator");

        SessionRecord session;
        session.token = "tok-disabled";
        session.user_id = uid;
        session.username = "locked-user";
        session.role = "operator";
        session.created_at = 1000;
        session.expires_at = 9999999;
        store.create_session(session);

        store.disable_user(uid);

        WHEN("get_session is called with the valid token")
        {
            auto result = store.get_session("tok-disabled", 5000);

            THEN("nullopt is returned because the user is disabled")
            {
                REQUIRE_FALSE(result.has_value());
            }
        }
    }
}

// ── Agent deletion cascade ────────────────────────────────────────────────────

SCENARIO("Deleting an agent cascades to remove its metrics, alerts, and status history")
{
    GIVEN("a store with an agent that has metrics, an alert, and status history")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "cascade-agent";
        agent.hostname = "cascade-host";
        agent.approved = true;
        agent.first_seen = 1;
        agent.last_seen = 1;
        store.upsert_agent(agent);

        MetricsRow row;
        row.agent_id = "cascade-agent";
        row.timestamp_ms = 1000;
        row.metrics_cbor = {0xA0};
        store.insert_metrics(row);

        AlertRecord alert;
        alert.agent_id = "cascade-agent";
        alert.indicator = "cpu";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.created_at = 2000;
        store.insert_alert(alert);

        StatusHistoryRow history;
        history.agent_id = "cascade-agent";
        history.indicator = "cpu";
        history.old_status = "green";
        history.new_status = "red";
        history.created_at = 2000;
        store.insert_status_history(history);

        WHEN("the agent is deleted")
        {
            store.delete_agent("cascade-agent");

            THEN("the agent is gone")
            {
                REQUIRE_FALSE(store.get_agent("cascade-agent").has_value());
            }

            AND_THEN("its metrics are removed by cascade")
            {
                REQUIRE(store.get_metrics("cascade-agent", 100).empty());
            }

            AND_THEN("its alerts are removed by cascade")
            {
                auto all = store.list_alerts(true);
                for (const auto& a : all)
                    REQUIRE(a.agent_id != "cascade-agent");
            }

            AND_THEN("its status history is removed by cascade")
            {
                REQUIRE(store.list_status_history("cascade-agent", 100).empty());
            }
        }
    }
}

// ── mark_agents_offline_before with no matches ────────────────────────────────

SCENARIO("mark_agents_offline_before is a no-op when all agents are within the cutoff")
{
    GIVEN("a store with an agent whose last_seen is recent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "fresh-agent";
        agent.approved = true;
        agent.connected = true;
        agent.last_seen = 9000;
        agent.first_seen = 1;
        store.upsert_agent(agent);

        WHEN("mark_agents_offline_before is called with a cutoff before last_seen")
        {
            store.mark_agents_offline_before(8000);

            THEN("the agent remains connected")
            {
                auto got = store.get_agent("fresh-agent");
                REQUIRE(got.has_value());
                REQUIRE(got->connected == true);
            }
        }
    }
}

// ── View with empty agent list ────────────────────────────────────────────────

SCENARIO("A view with an empty agent list is stored and retrieved correctly")
{
    GIVEN("a store with a user")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const int64_t uid = store.create_user("empty-view-owner", "hash", "operator");

        WHEN("a view is created with no agent ids")
        {
            ViewRecord v;
            v.owner_user_id = uid;
            v.owner_username = "empty-view-owner";
            v.name = "Empty View";
            v.is_public = false;
            v.agent_ids = {};
            v.created_at = 1000;
            const auto view_id = store.create_view(v);

            THEN("get_view returns the record with an empty agent list")
            {
                auto got = store.get_view(view_id);
                REQUIRE(got.has_value());
                REQUIRE(got->agent_ids.empty());
                REQUIRE(got->name == "Empty View");
            }
        }
    }
}

// ── Silence rule expiry boundary ─────────────────────────────────────────────

SCENARIO("is_silenced uses strict less-than on until_ms so expiry is exact")
{
    GIVEN("a silence rule expiring at t=10000")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        SilenceRecord rec;
        rec.agent_id = "*";
        rec.indicator = "*";
        rec.reason = "test";
        rec.until_ms = 10'000;
        rec.created_by = "admin";
        rec.created_at = 0;
        store.create_silence(rec);

        THEN("is_silenced returns true just before expiry (now=9999)")
        {
            REQUIRE(store.is_silenced("any-agent", "cpu", 9999));
        }

        THEN("is_silenced returns false exactly at until_ms (now=10000)")
        {
            // The SQL condition is until_ms > now_ms; at boundary they are equal → false
            REQUIRE_FALSE(store.is_silenced("any-agent", "cpu", 10'000));
        }

        THEN("is_silenced returns false after expiry (now=10001)")
        {
            REQUIRE_FALSE(store.is_silenced("any-agent", "cpu", 10'001));
        }
    }
}

// ── approve_agent overrides a previous rejection ──────────────────────────────

SCENARIO("approve_agent on a rejected agent clears the rejected flag and approves the agent")
{
    GIVEN("a store with a rejected agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "rejected-agent";
        agent.hostname = "bad-host";
        agent.approved = false;
        agent.rejected = false;
        agent.first_seen = 1;
        agent.last_seen = 1;
        store.upsert_agent(agent);
        store.reject_agent("rejected-agent");

        auto after_reject = store.get_agent("rejected-agent");
        REQUIRE(after_reject.has_value());
        REQUIRE(after_reject->rejected == true);

        WHEN("approve_agent is called on the rejected agent")
        {
            store.approve_agent("rejected-agent");

            THEN("the agent is approved and the rejected flag is cleared")
            {
                auto got = store.get_agent("rejected-agent");
                REQUIRE(got.has_value());
                REQUIRE(got->approved == true);
                REQUIRE(got->rejected == false);
            }
        }
    }
}

// ── list_views for user with no views ────────────────────────────────────────

SCENARIO("list_views returns empty for a user who owns no views and there are no public views")
{
    GIVEN("a store with two users, neither with views")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const int64_t uid_a = store.create_user("user-no-views-a", "ha", "operator");
        const int64_t uid_b = store.create_user("user-no-views-b", "hb", "operator");

        ViewRecord priv_b;
        priv_b.owner_user_id = uid_b;
        priv_b.owner_username = "user-no-views-b";
        priv_b.name = "B Private";
        priv_b.is_public = false;
        priv_b.created_at = 1000;
        store.create_view(priv_b);

        WHEN("list_views is called for user-a who has no views")
        {
            auto views = store.list_views(uid_a);

            THEN("an empty list is returned (no public views exist)")
            {
                REQUIRE(views.empty());
            }
        }
    }
}

// ── Runbook CRUD ──────────────────────────────────────────────────────────────

SCENARIO("Runbooks can be created, listed, and deleted")
{
    GIVEN("an empty store")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        WHEN("no runbooks have been created")
        {
            THEN("list_runbooks returns an empty list")
            {
                REQUIRE(store.list_runbooks().empty());
            }
        }

        WHEN("a runbook is created for indicator=cpu status=red")
        {
            RunbookRecord rec;
            rec.indicator = "cpu";
            rec.status = "red";
            rec.url = "https://wiki.example.com/cpu-runbook";
            rec.notes = "Check top processes";
            rec.created_by = "admin";
            rec.created_at = 1000;
            const auto id = store.create_runbook(rec);

            THEN("list_runbooks returns it")
            {
                auto list = store.list_runbooks();
                REQUIRE(list.size() == 1);
                REQUIRE(list[0].runbook_id == id);
                REQUIRE(list[0].indicator == "cpu");
                REQUIRE(list[0].status == "red");
                REQUIRE(list[0].url == "https://wiki.example.com/cpu-runbook");
                REQUIRE(list[0].notes == "Check top processes");
                REQUIRE(list[0].created_by == "admin");
            }

            AND_WHEN("it is deleted")
            {
                store.delete_runbook(id);

                THEN("list_runbooks is empty again")
                {
                    REQUIRE(store.list_runbooks().empty());
                }
            }
        }
    }
}

SCENARIO("get_runbook returns exact indicator match before wildcard")
{
    GIVEN("a store with a wildcard runbook and an exact runbook for the same status")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        RunbookRecord wildcard;
        wildcard.indicator = "*";
        wildcard.status = "red";
        wildcard.url = "https://wiki.example.com/generic-red";
        wildcard.created_at = 1000;
        store.create_runbook(wildcard);

        RunbookRecord exact;
        exact.indicator = "cpu";
        exact.status = "red";
        exact.url = "https://wiki.example.com/cpu-red";
        exact.created_at = 2000;
        store.create_runbook(exact);

        THEN("get_runbook for cpu/red returns the exact match")
        {
            auto result = store.get_runbook("agent-1", "cpu", "red");
            REQUIRE(result.has_value());
            REQUIRE(result->url == "https://wiki.example.com/cpu-red");
        }

        THEN("get_runbook for memory/red (no exact) returns the wildcard")
        {
            auto result = store.get_runbook("agent-1", "memory", "red");
            REQUIRE(result.has_value());
            REQUIRE(result->url == "https://wiki.example.com/generic-red");
        }

        THEN("get_runbook for cpu/yellow (no match at all) returns nullopt")
        {
            auto result = store.get_runbook("agent-1", "cpu", "yellow");
            REQUIRE_FALSE(result.has_value());
        }
    }
}

SCENARIO("insert_alert persists runbook_url and list_alerts returns it")
{
    GIVEN("a store with a runbook for cpu/red")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        AgentRecord agent;
        agent.agent_id = "agent-rb";
        agent.hostname = "host";
        agent.platform = "linux";
        agent.curve_public_key_z85 = "key";
        agent.approved = true;
        agent.connected = true;
        store.upsert_agent(agent);

        RunbookRecord rb;
        rb.indicator = "cpu";
        rb.status = "red";
        rb.url = "https://wiki.example.com/cpu-runbook";
        rb.created_at = 1000;
        store.create_runbook(rb);

        WHEN("an alert is inserted with the runbook URL already populated")
        {
            AlertRecord alert;
            alert.agent_id = "agent-rb";
            alert.indicator = "cpu";
            alert.old_status = "green";
            alert.new_status = "red";
            alert.message = "cpu went red";
            alert.created_at = 5000;
            alert.runbook_url = rb.url;
            const auto id = store.insert_alert(alert);

            THEN("list_alerts returns it with the runbook_url set")
            {
                auto list = store.list_alerts(false);
                REQUIRE(list.size() == 1);
                REQUIRE(list[0].alert_id == id);
                REQUIRE(list[0].runbook_url == "https://wiki.example.com/cpu-runbook");
            }
        }
    }
}

SCENARIO("get_runbook never returns another agent's runbook")
{
    GIVEN("a store with a runbook scoped to agent-a and a generic runbook")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        RunbookRecord scoped;
        scoped.agent_id = "agent-a";
        scoped.indicator = "cpu";
        scoped.status = "red";
        scoped.url = "https://wiki.example.com/agent-a-cpu-red";
        scoped.created_at = 2000;
        store.create_runbook(scoped);

        RunbookRecord generic;
        generic.indicator = "cpu";
        generic.status = "red";
        generic.url = "https://wiki.example.com/generic-cpu-red";
        generic.created_at = 1000;
        store.create_runbook(generic);

        THEN("an alert on agent-a gets its own runbook")
        {
            auto result = store.get_runbook("agent-a", "cpu", "red");
            REQUIRE(result.has_value());
            REQUIRE(result->url == "https://wiki.example.com/agent-a-cpu-red");
        }

        THEN("an alert on agent-b gets the generic runbook, not agent-a's")
        {
            auto result = store.get_runbook("agent-b", "cpu", "red");
            REQUIRE(result.has_value());
            REQUIRE(result->url == "https://wiki.example.com/generic-cpu-red");
        }
    }

    GIVEN("a store with only a runbook scoped to agent-a")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();

        RunbookRecord scoped;
        scoped.agent_id = "agent-a";
        scoped.indicator = "*";
        scoped.status = "red";
        scoped.url = "https://wiki.example.com/agent-a-any-red";
        store.create_runbook(scoped);

        THEN("an alert on agent-b gets no runbook")
        {
            REQUIRE_FALSE(store.get_runbook("agent-b", "cpu", "red").has_value());
        }
    }
}

// ── Backend parity (#74 #75 #77 #80) ──────────────────────────────────────────
// These scenarios pin behaviour that used to differ between SQLite and
// PostgreSQL. They run on whichever backend TestStore selects.

namespace
{
void add_agent(Store& store, const std::string& id)
{
    AgentRecord rec;
    rec.agent_id = id;
    rec.hostname = "host-" + id;
    store.upsert_agent(rec);
}

void add_metric(Store& store, const std::string& agent_id, int64_t timestamp_ms, uint8_t marker = 0)
{
    MetricsRow row;
    row.agent_id = agent_id;
    row.timestamp_ms = timestamp_ms;
    row.metrics_cbor = {marker};
    store.insert_metrics(row);
}
} // namespace

SCENARIO("A metrics window larger than its limit returns the newest rows, oldest first")
{
    GIVEN("an agent with 3000 metric rows at timestamps 1..3000")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        add_agent(store, "win-limit");
        for (int64_t ts = 1; ts <= 3000; ++ts)
            add_metric(store, "win-limit", ts);

        WHEN("the window is read with the default limit")
        {
            const auto rows = store.get_metrics_in_window("win-limit", 0, 10000);

            THEN("it holds the newest 2880 rows in ascending order")
            {
                REQUIRE(rows.size() == static_cast<size_t>(kMetricsWindowLimit));
                CHECK(rows.front().timestamp_ms == 3000 - kMetricsWindowLimit + 1);
                CHECK(rows.back().timestamp_ms == 3000);
                CHECK(std::is_sorted(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
                    return a.timestamp_ms < b.timestamp_ms;
                }));
            }
        }

        WHEN("the window is read with an explicit limit of 3")
        {
            const auto rows = store.get_metrics_in_window("win-limit", 0, 10000, 3);

            THEN("it holds the three newest rows, oldest first")
            {
                REQUIRE(rows.size() == 3);
                CHECK(rows[0].timestamp_ms == 2998);
                CHECK(rows[2].timestamp_ms == 3000);
            }
        }

        WHEN("the window is read with a zero or negative limit")
        {
            THEN("nothing is returned")
            {
                CHECK(store.get_metrics_in_window("win-limit", 0, 10000, 0).empty());
                CHECK(store.get_metrics_in_window("win-limit", 0, 10000, -1).empty());
            }
        }
    }
}

SCENARIO("A non-positive limit returns nothing from every limited read")
{
    GIVEN("an agent with metrics, status history and log matches")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        add_agent(store, "neg-limit");
        add_metric(store, "neg-limit", 1);
        StatusHistoryRow history;
        history.agent_id = "neg-limit";
        history.indicator = "cpu";
        history.old_status = "green";
        history.new_status = "red";
        history.created_at = 1;
        store.insert_status_history(history);
        LogMatchRecord match;
        match.agent_id = "neg-limit";
        match.indicator_name = "log";
        match.created_at = 1;
        store.insert_log_match(match);

        WHEN("each is read with limit -1 or 0")
        {
            THEN("none returns rows, rather than SQLite returning all and PostgreSQL failing")
            {
                CHECK(store.get_metrics("neg-limit", -1).empty());
                CHECK(store.get_metrics("neg-limit", 0).empty());
                CHECK(store.list_status_history("neg-limit", -1).empty());
                CHECK(store.list_log_matches("neg-limit", -1).empty());
                CHECK(store.get_metrics("neg-limit", 1).size() == 1);
            }
        }
    }
}

SCENARIO("Status transitions in the same millisecond keep a deterministic order")
{
    GIVEN("two transitions for one indicator with the same created_at")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        add_agent(store, "tie-agent");
        StatusHistoryRow first;
        first.agent_id = "tie-agent";
        first.indicator = "cpu";
        first.old_status = "green";
        first.new_status = "yellow";
        first.created_at = 5000;
        store.insert_status_history(first);
        StatusHistoryRow second = first;
        second.old_status = "yellow";
        second.new_status = "red";
        store.insert_status_history(second);

        WHEN("the latest status and the history are read")
        {
            const auto latest = store.latest_status_for_indicator("tie-agent", "cpu");
            const auto history = store.list_status_history("tie-agent", 10);

            THEN("the transition inserted last wins and is listed first")
            {
                REQUIRE(latest.has_value());
                CHECK(latest->new_status == "red");
                REQUIRE(history.size() == 2);
                CHECK(history[0].new_status == "red");
                CHECK(history[1].new_status == "yellow");
            }
        }
    }
}

SCENARIO("latest_metrics returns one row per agent even when timestamps tie")
{
    GIVEN("two agents, one with two rows at the same newest timestamp")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        add_agent(store, "lm-b");
        add_agent(store, "lm-a");
        add_metric(store, "lm-a", 100, 1);
        add_metric(store, "lm-a", 200, 2);
        add_metric(store, "lm-a", 200, 3);
        add_metric(store, "lm-b", 50, 9);

        WHEN("latest_metrics is read")
        {
            const auto rows = store.latest_metrics();

            THEN("each agent appears once, the later insert wins a tie, and agents are sorted by id")
            {
                REQUIRE(rows.size() == 2);
                CHECK(rows[0].agent_id == "lm-a");
                CHECK(rows[0].metrics_cbor == std::vector<uint8_t>{3});
                CHECK(rows[1].agent_id == "lm-b");
            }
        }
    }
}

SCENARIO("Groups and users are listed in byte order of their names on every backend")
{
    GIVEN("groups and users whose names differ in case")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        store.create_group("zeta");
        store.create_group("Beta");
        store.create_group("alpha");
        store.create_user("zed", "hash", "viewer");
        store.create_user("Amy", "hash", "viewer");
        store.create_user("bob", "hash", "viewer");

        WHEN("they are listed")
        {
            const auto groups = store.list_groups();
            const auto users = store.list_users();

            THEN("capital letters sort before lower case, regardless of the database collation")
            {
                std::vector<std::string> group_names;
                for (const auto& g : groups)
                    group_names.push_back(g.name);
                CHECK(std::is_sorted(group_names.begin(), group_names.end()));
                CHECK(group_names.front() == "Admins");
                CHECK(group_names.back() == "zeta");

                std::vector<std::string> user_names;
                for (const auto& u : users)
                    user_names.push_back(u.username);
                CHECK(std::is_sorted(user_names.begin(), user_names.end()));
                CHECK(user_names.front() == "Amy");
            }
        }
    }
}

SCENARIO("Active maintenance windows are listed newest start first")
{
    GIVEN("three overlapping windows")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        MaintenanceWindowRecord w;
        w.agent_id = "*";
        w.end_ms = 10000;
        w.start_ms = 100;
        store.create_maintenance_window(w);
        w.start_ms = 300;
        store.create_maintenance_window(w);
        w.start_ms = 200;
        store.create_maintenance_window(w);

        WHEN("the active windows are read")
        {
            const auto windows = store.active_maintenance_windows(500);

            THEN("they are ordered by start time, newest first")
            {
                REQUIRE(windows.size() == 3);
                CHECK(windows[0].start_ms == 300);
                CHECK(windows[1].start_ms == 200);
                CHECK(windows[2].start_ms == 100);
            }
        }
    }
}

SCENARIO("Creating a session with an existing token replaces that session")
{
    GIVEN("a stored session")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const auto admin = store.get_user_by_username("thewatcher");
        REQUIRE(admin.has_value());
        SessionRecord session;
        session.token = "dup-token";
        session.user_id = admin->user_id;
        session.created_at = 1000;
        session.expires_at = 5000;
        store.create_session(session);

        WHEN("another session is created with the same token and a later expiry")
        {
            session.expires_at = 9000;
            store.create_session(session);

            THEN("the new expiry is the one that applies")
            {
                const auto got = store.get_session("dup-token", 6000);
                REQUIRE(got.has_value());
                CHECK(got->expires_at == 9000);
            }
        }
    }
}

SCENARIO("Pruning metrics removes every row before the cutoff, across batches")
{
    GIVEN("more old rows than one prune batch, plus newer rows for two agents")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        add_agent(store, "prune-a");
        add_agent(store, "prune-b");
        const int old_rows = kPruneBatchRows + 500;
        for (int i = 1; i <= old_rows; ++i)
            add_metric(store, i % 2 ? "prune-a" : "prune-b", i);
        add_metric(store, "prune-a", 1'000'000);
        add_metric(store, "prune-b", 1'000'000);

        WHEN("metrics before the cutoff are pruned")
        {
            store.prune_metrics_before(500'000);

            THEN("only the rows at or after the cutoff remain")
            {
                CHECK(store.count_metrics_in_window("prune-a", 0, 2'000'000) == 1);
                CHECK(store.count_metrics_in_window("prune-b", 0, 2'000'000) == 1);
            }
        }
    }
}

SCENARIO("Agents with equal last_seen are listed in a stable order")
{
    GIVEN("three agents seen at the same instant")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        for (const char* id : {"stable-c", "stable-a", "stable-b"})
        {
            AgentRecord rec;
            rec.agent_id = id;
            rec.last_seen = 777;
            store.upsert_agent(rec);
        }

        WHEN("agents are listed")
        {
            const auto agents = store.list_agents();

            THEN("ties are broken by agent id")
            {
                REQUIRE(agents.size() == 3);
                CHECK(agents[0].agent_id == "stable-a");
                CHECK(agents[1].agent_id == "stable-b");
                CHECK(agents[2].agent_id == "stable-c");
            }
        }
    }
}

#ifndef THEWATCHER_STORE_TEST_POSTGRES
SCENARIO("A SQLite store creates the hot-path indexes")
{
    GIVEN("a file-backed store")
    {
        const auto path = unique_store_path("indexes.db");
        {
            SqliteStore store(path.string());
        }

        WHEN("the database catalogue is read")
        {
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open(path.string().c_str(), &raw) == SQLITE_OK);
            std::vector<std::string> names;
            sqlite3_stmt* st = nullptr;
            REQUIRE(sqlite3_prepare_v2(raw, "SELECT name FROM sqlite_master WHERE type='index';", -1, &st, nullptr) ==
                    SQLITE_OK);
            while (sqlite3_step(st) == SQLITE_ROW)
                names.emplace_back(reinterpret_cast<const char*>(sqlite3_column_text(st, 0)));
            sqlite3_finalize(st);
            sqlite3_close(raw);

            THEN("the indexes for pruning, alert lookups, group cascades and sessions exist")
            {
                for (const char* index : {"idx_metrics_ts", "idx_alerts_agent_indicator", "idx_agent_groups_group",
                                          "idx_user_groups_group", "idx_sessions_expires", "idx_sessions_user"})
                {
                    INFO(index);
                    CHECK(std::find(names.begin(), names.end(), index) != names.end());
                }
            }
        }
    }
}
#endif // THEWATCHER_STORE_TEST_POSTGRES

// The token-at-rest scenarios read the SQLite file directly; the PostgreSQL
// equivalents live in store_postgres_test.cpp.
#ifndef THEWATCHER_STORE_TEST_POSTGRES

// ── Session tokens at rest (#145) ─────────────────────────────────────────────

namespace
{
// Reads the sessions table through a second connection, so the test sees what
// is really on disk rather than what the store hands back.
std::vector<std::string> stored_session_tokens(const std::filesystem::path& path)
{
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open(path.string().c_str(), &raw) == SQLITE_OK);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, &sqlite3_close);
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db.get(), "SELECT token FROM sessions ORDER BY token;", -1, &stmt, nullptr) ==
            SQLITE_OK);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> guard(stmt, &sqlite3_finalize);
    std::vector<std::string> tokens;
    while (sqlite3_step(stmt) == SQLITE_ROW)
        tokens.emplace_back(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0)));
    return tokens;
}

void run_raw_sql(const std::filesystem::path& path, const std::string& sql)
{
    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open(path.string().c_str(), &raw) == SQLITE_OK);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, &sqlite3_close);
    REQUIRE(sqlite3_exec(db.get(), sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
}

SessionRecord make_admin_session(const std::string& token, int64_t expires_at = 99999)
{
    SessionRecord session;
    session.token = token;
    session.user_id = 1; // the bootstrapped admin
    session.created_at = 1000;
    session.expires_at = expires_at;
    return session;
}
} // namespace

SCENARIO("hash_session_token returns the lowercase hex SHA-256 of a token")
{
    GIVEN("the well-known SHA-256 test vectors")
    {
        THEN("the helper reproduces them")
        {
            REQUIRE(hash_session_token("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
            REQUIRE(hash_session_token("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        }
    }
}

SCENARIO("sessions are stored as SHA-256 hashes of their tokens")
{
    GIVEN("a file-backed store holding a session created with a raw token")
    {
        const auto path = unique_store_path("session-hash.db");
        SqliteStore store(path.string());
        store.create_session(make_admin_session("raw-token-one"));

        THEN("the table holds the hex hash and no row equals the raw token")
        {
            const auto rows = stored_session_tokens(path);
            REQUIRE(rows.size() == 1);
            REQUIRE(rows[0] == hash_session_token("raw-token-one"));
            REQUIRE(rows[0] != "raw-token-one");
        }

        WHEN("the session is looked up with the raw token")
        {
            const auto found = store.get_session("raw-token-one", 5000);

            THEN("the record carries the raw token, so passing it back never hashes twice")
            {
                REQUIRE(found.has_value());
                REQUIRE(found->token == "raw-token-one");
                REQUIRE(store.get_session(found->token, 5000).has_value());
            }
        }

        WHEN("the stored hash is presented as if it were a token")
        {
            THEN("it does not authenticate")
            {
                REQUIRE_FALSE(store.get_session(hash_session_token("raw-token-one"), 5000).has_value());
            }
        }

        WHEN("the session is deleted by its raw token")
        {
            store.delete_session("raw-token-one");

            THEN("it is gone")
            {
                REQUIRE_FALSE(store.get_session("raw-token-one", 5000).has_value());
                REQUIRE(stored_session_tokens(path).empty());
            }
        }

        WHEN("a second session is created and the user's sessions are revoked except the first")
        {
            store.create_session(make_admin_session("raw-token-two"));
            const auto revoked = store.delete_sessions_for_user(1, "raw-token-one");

            THEN("only the kept session survives")
            {
                REQUIRE(revoked == 1);
                REQUIRE(store.get_session("raw-token-one", 5000).has_value());
                REQUIRE_FALSE(store.get_session("raw-token-two", 5000).has_value());
            }
        }

        WHEN("the user's sessions are revoked with no kept token")
        {
            store.create_session(make_admin_session("raw-token-two"));

            THEN("every session goes")
            {
                REQUIRE(store.delete_sessions_for_user(1) == 2);
                REQUIRE(stored_session_tokens(path).empty());
            }
        }

        WHEN("a password change keeps the caller's raw token")
        {
            store.create_session(make_admin_session("raw-token-two"));
            const auto revoked = store.update_user_password_and_revoke_sessions(1, "new-hash", "raw-token-two");

            THEN("that session survives and the other is revoked")
            {
                REQUIRE(revoked.has_value());
                REQUIRE(*revoked == 1);
                REQUIRE(store.get_session("raw-token-two", 5000).has_value());
                REQUIRE_FALSE(store.get_session("raw-token-one", 5000).has_value());
            }
        }

        WHEN("an expired session is purged")
        {
            store.create_session(make_admin_session("raw-token-old", 2000));

            THEN("only the expired row is removed")
            {
                REQUIRE(store.delete_expired_sessions(5000) == 1);
                REQUIRE(stored_session_tokens(path) == std::vector<std::string>{hash_session_token("raw-token-one")});
            }
        }
    }
}

SCENARIO("a session created after a credentials check is also stored hashed")
{
    GIVEN("a file-backed store and the admin's current password hash")
    {
        const auto path = unique_store_path("session-hash-login.db");
        SqliteStore store(path.string());
        const auto admin = store.get_user_by_username("thewatcher");
        REQUIRE(admin.has_value());

        WHEN("create_session_if_credentials_current succeeds")
        {
            REQUIRE(
                store.create_session_if_credentials_current(make_admin_session("login-token"), admin->password_hash));

            THEN("the table holds only the hash and the raw token still looks up")
            {
                REQUIRE(stored_session_tokens(path) == std::vector<std::string>{hash_session_token("login-token")});
                const auto found = store.get_session("login-token", 5000);
                REQUIRE(found.has_value());
                REQUIRE(found->token == "login-token");
            }
        }
    }
}

SCENARIO("upgrading clears sessions that were stored as raw tokens, exactly once")
{
    GIVEN("a database from before token hashing holding a raw-token session")
    {
        const auto path = unique_store_path("session-migrate.db");
        {
            SqliteStore first(path.string());
        }
        // A pre-upgrade database has the schema but no migration marker, and
        // its session rows hold raw tokens. Dropping every setting removes the
        // marker whatever it is called.
        run_raw_sql(path, "DELETE FROM server_settings;"
                          "INSERT INTO sessions(token,user_id,created_at,expires_at) "
                          "VALUES('legacy-raw-token',1,1000,99999999999);");
        REQUIRE(stored_session_tokens(path) == std::vector<std::string>{"legacy-raw-token"});

        WHEN("the upgraded server opens it")
        {
            SqliteStore upgraded(path.string());

            THEN("the old session is gone and its raw token no longer authenticates")
            {
                REQUIRE(stored_session_tokens(path).empty());
                REQUIRE_FALSE(upgraded.get_session("legacy-raw-token", 5000).has_value());
            }

            AND_WHEN("a new session is created and the server is restarted")
            {
                upgraded.create_session(make_admin_session("fresh-token", 99999999999LL));
                SqliteStore restarted(path.string());

                THEN("the migration does not run again and the new session survives")
                {
                    REQUIRE(restarted.get_session("fresh-token", 5000).has_value());
                    REQUIRE(stored_session_tokens(path) == std::vector<std::string>{hash_session_token("fresh-token")});
                }
            }
        }
    }

    GIVEN("a brand new database")
    {
        const auto path = unique_store_path("session-migrate-new.db");

        WHEN("it is opened, a session is made and it is opened again")
        {
            {
                SqliteStore first(path.string());
                first.create_session(make_admin_session("kept-token", 99999999999LL));
            }
            SqliteStore second(path.string());

            THEN("the session is still there")
            {
                REQUIRE(second.get_session("kept-token", 5000).has_value());
            }
        }
    }
}

#endif // THEWATCHER_STORE_TEST_POSTGRES

// ── Retention and per-agent offline (#76, #46) ────────────────────────────────

SCENARIO("latest_status_per_indicator returns the newest row of each indicator")
{
    TestStoreHandle test_store;
    Store& store = test_store.store();

    GIVEN("an agent with two indicators and two rows for one of them")
    {
        AgentRecord agent;
        agent.agent_id = "agent-latest";
        agent.hostname = "host";
        agent.approved = true;
        store.upsert_agent(agent);
        store.insert_status_history({0, "agent-latest", "cpu", "green", "red", "", 1000});
        store.insert_status_history({0, "agent-latest", "cpu", "red", "green", "", 2000});
        store.insert_status_history({0, "agent-latest", "memory", "green", "yellow", "", 1500});

        WHEN("the latest rows are listed")
        {
            const auto rows = store.latest_status_per_indicator("agent-latest");

            THEN("there is one row per indicator and it is the newest")
            {
                REQUIRE(rows.size() == 2);
                for (const auto& row : rows)
                {
                    if (row.indicator == "cpu")
                        REQUIRE(row.new_status == "green");
                    else
                        REQUIRE(row.new_status == "yellow");
                }
            }
        }

        WHEN("another agent is queried")
        {
            THEN("nothing is returned")
            {
                REQUIRE(store.latest_status_per_indicator("nobody").empty());
            }
        }
    }
}

SCENARIO("mark_agent_offline disconnects only the named agent")
{
    TestStoreHandle test_store;
    Store& store = test_store.store();

    GIVEN("two connected agents")
    {
        for (const auto* id : {"agent-a", "agent-b"})
        {
            AgentRecord agent;
            agent.agent_id = id;
            agent.hostname = "host";
            agent.approved = true;
            agent.connected = true;
            agent.last_seen = 1000;
            store.upsert_agent(agent);
        }

        WHEN("one is marked offline")
        {
            store.mark_agent_offline("agent-a");

            THEN("only that one is disconnected")
            {
                REQUIRE_FALSE(store.get_agent("agent-a")->connected);
                REQUIRE(store.get_agent("agent-b")->connected);
            }
        }
    }
}

// ── Agent delete cascade (#146) ───────────────────────────────────────────────

namespace
{
AgentRecord make_agent(const std::string& id, const std::string& key = "")
{
    AgentRecord agent;
    agent.agent_id = id;
    agent.hostname = id + "-host";
    agent.platform = "linux";
    agent.curve_public_key_z85 = key.empty() ? id + "-key" : key;
    agent.approved = true;
    return agent;
}
} // namespace

SCENARIO("Deleting an agent removes its silences, maintenance windows, runbooks and view references")
{
    GIVEN("two agents that each have a silence, a maintenance window, a runbook and a shared view")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        store.upsert_agent(make_agent("gone"));
        store.upsert_agent(make_agent("stays"));

        for (const auto* id : {"gone", "stays"})
        {
            SilenceRecord silence;
            silence.agent_id = id;
            silence.indicator = "*";
            silence.until_ms = 9'000'000'000'000;
            silence.created_at = 1;
            store.create_silence(silence);

            MaintenanceWindowRecord window;
            window.agent_id = id;
            window.start_ms = 1;
            window.end_ms = 9'000'000'000'000;
            window.created_at = 1;
            store.create_maintenance_window(window);

            RunbookRecord runbook;
            runbook.agent_id = id;
            runbook.indicator = "cpu";
            runbook.status = "red";
            runbook.url = "https://wiki.example.com/cpu";
            runbook.created_at = 1;
            store.create_runbook(runbook);
        }

        // Rows that are not tied to one agent must survive.
        SilenceRecord global_silence;
        global_silence.agent_id = "*";
        global_silence.indicator = "*";
        global_silence.until_ms = 9'000'000'000'000;
        global_silence.created_at = 1;
        store.create_silence(global_silence);
        RunbookRecord generic_runbook;
        generic_runbook.indicator = "*";
        generic_runbook.status = "red";
        generic_runbook.url = "https://wiki.example.com/generic";
        generic_runbook.created_at = 1;
        store.create_runbook(generic_runbook);

        ViewRecord view;
        view.name = "both";
        view.owner_user_id = 1;
        view.created_at = 1;
        view.agent_ids = {"gone", "stays"};
        const auto view_id = store.create_view(view);

        WHEN("one agent is deleted")
        {
            store.delete_agent("gone");

            THEN("its agent-scoped silence, window and runbook are gone")
            {
                for (const auto& s : store.list_silences())
                    REQUIRE(s.agent_id != "gone");
                for (const auto& w : store.list_maintenance_windows())
                    REQUIRE(w.agent_id != "gone");
                for (const auto& r : store.list_runbooks())
                    REQUIRE(r.agent_id != "gone");
            }

            AND_THEN("a re-enrolled agent with the same id inherits nothing")
            {
                store.upsert_agent(make_agent("gone"));
                // Only the generic runbook may match; the old agent runbook is gone.
                const auto runbook = store.get_runbook("gone", "cpu", "red");
                REQUIRE((!runbook || runbook->agent_id.empty()));
                REQUIRE(store.active_maintenance_windows(2).size() == 1);
            }

            AND_THEN("the other agent's rows and the generic rows are untouched")
            {
                REQUIRE(store.is_silenced("stays", "cpu", 2));
                REQUIRE(store.list_silences().size() == 2);
                REQUIRE(store.list_maintenance_windows().size() == 1);
                REQUIRE(store.list_runbooks().size() == 2);
            }

            AND_THEN("the deleted id is removed from views but the others stay")
            {
                const auto updated = store.get_view(view_id);
                REQUIRE(updated.has_value());
                REQUIRE(updated->agent_ids == std::vector<std::string>{"stays"});
            }
        }
    }
}

// ── Filtered alert queries (#68) ──────────────────────────────────────────────

namespace
{
int64_t add_alert(Store& store, const std::string& agent, int64_t created_at, int64_t acknowledged_at = 0,
                  int64_t deleted_at = 0)
{
    AlertRecord alert;
    alert.agent_id = agent;
    alert.indicator = "cpu";
    alert.old_status = "green";
    alert.new_status = "red";
    alert.message = "m";
    alert.created_at = created_at;
    alert.acknowledged_at = acknowledged_at;
    alert.deleted_at = deleted_at;
    return store.insert_alert(alert);
}
} // namespace

SCENARIO("query_alerts filters, joins group access and paginates in the store")
{
    GIVEN("alerts on agents in two groups and a user who belongs to one group")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        auto mine = make_agent("mine");
        mine.runbook_markdown = "# mine runbook";
        store.upsert_agent(mine);
        store.upsert_agent(make_agent("theirs"));
        const auto group_a = store.create_group("A");
        const auto group_b = store.create_group("B");
        store.set_agent_groups("mine", {group_a});
        store.set_agent_groups("theirs", {group_b});
        const auto user_id = store.create_user("alice", "hash", "group_viewer");
        store.set_user_groups(user_id, {group_a});

        const auto a1 = add_alert(store, "mine", 100);
        const auto a2 = add_alert(store, "mine", 200, 250);    // acknowledged
        const auto a3 = add_alert(store, "mine", 300, 0, 350); // archived
        const auto b1 = add_alert(store, "theirs", 400);
        const auto a4 = add_alert(store, "mine", 500);

        WHEN("the user's visible, non-archived alerts are queried")
        {
            AlertQuery query;
            query.visible_to_user_id = user_id;
            const auto rows = store.query_alerts(query);

            THEN("only alerts of the user's groups come back, newest first, with the agent runbook")
            {
                REQUIRE(rows.size() == 3);
                REQUIRE(rows[0].alert_id == a4);
                REQUIRE(rows[1].alert_id == a2);
                REQUIRE(rows[2].alert_id == a1);
                REQUIRE(rows[0].runbook_markdown == "# mine runbook");
            }
        }

        WHEN("archived alerts are included")
        {
            AlertQuery query;
            query.visible_to_user_id = user_id;
            query.include_deleted = true;

            THEN("the archived alert is returned too")
            {
                REQUIRE(store.query_alerts(query).size() == 4);
            }
        }

        WHEN("only unacknowledged alerts are requested for everyone")
        {
            AlertQuery query;
            query.unacknowledged_only = true;
            const auto rows = store.query_alerts(query);

            THEN("acknowledged and archived alerts are left out")
            {
                REQUIRE(rows.size() == 3);
                for (const auto& row : rows)
                    REQUIRE(row.acknowledged_at == 0);
            }
        }

        WHEN("a page is requested")
        {
            AlertQuery query;
            query.limit = 2;
            query.offset = 1;
            const auto rows = store.query_alerts(query);

            THEN("limit and offset apply after ordering")
            {
                REQUIRE(rows.size() == 2);
                REQUIRE(rows[0].alert_id == b1);
                REQUIRE(rows[1].alert_id == a2);
            }
        }

        WHEN("specific ids are requested")
        {
            AlertQuery query;
            query.visible_to_user_id = user_id;
            query.alert_ids = {a1, b1, 99999};
            const auto rows = store.query_alerts(query);

            THEN("unknown ids and ids outside the user's groups are not returned")
            {
                REQUIRE(rows.size() == 1);
                REQUIRE(rows[0].alert_id == a1);
            }
        }

        THEN("get_alert returns one alert, including archived ones, or nothing")
        {
            REQUIRE(store.get_alert(a3).has_value());
            REQUIRE(store.get_alert(a3)->deleted_at == 350);
            REQUIRE_FALSE(store.get_alert(99999).has_value());
        }
    }
}

// ── Review follow-ups ─────────────────────────────────────────────────────────

SCENARIO("A duplicate username raises UniqueViolation")
{
    GIVEN("a store with a user")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        store.create_user("alice", "hash", "group_viewer");

        THEN("creating the same name again throws the typed uniqueness error")
        {
            REQUIRE_THROWS_AS(store.create_user("alice", "hash", "group_viewer"), UniqueViolation);
        }

        THEN("create_group is idempotent by name and returns the existing id")
        {
            const auto first = store.create_group("ops");
            REQUIRE(store.create_group("ops") == first);
        }
    }
}

#ifndef THEWATCHER_STORE_TEST_POSTGRES // reads the SQLite file or the SQLite-specific API directly
SCENARIO("Deleting an agent never leaves its id in a view with an undecodable config")
{
    GIVEN("a file store with a view whose stored config is corrupt and mentions the agent")
    {
        const auto path = unique_store_path("corrupt-view.db").string();
        SqliteStore store(path);
        store.upsert_agent(make_agent("gone"));
        ViewRecord view;
        view.name = "v";
        view.owner_user_id = 1;
        view.created_at = 1;
        view.agent_ids = {"gone"};
        const auto view_id = store.create_view(view);
        {
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open(path.c_str(), &raw) == SQLITE_OK);
            const auto sql =
                "UPDATE views SET config_json='{\"agent_ids\":[\"gone\"' WHERE view_id=" + std::to_string(view_id) +
                ";";
            REQUIRE(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
            sqlite3_close(raw);
        }

        WHEN("the agent is deleted")
        {
            THEN("the delete fails and rolls back, so the agent still exists")
            {
                REQUIRE_THROWS(store.delete_agent("gone"));
                REQUIRE(store.get_agent("gone").has_value());
            }
        }
    }

    GIVEN("a corrupt view that does not mention the agent")
    {
        const auto path = unique_store_path("corrupt-view-other.db").string();
        SqliteStore store(path);
        store.upsert_agent(make_agent("gone"));
        ViewRecord view;
        view.name = "v";
        view.owner_user_id = 1;
        view.created_at = 1;
        const auto view_id = store.create_view(view);
        {
            sqlite3* raw = nullptr;
            REQUIRE(sqlite3_open(path.c_str(), &raw) == SQLITE_OK);
            const auto sql = "UPDATE views SET config_json='not json' WHERE view_id=" + std::to_string(view_id) + ";";
            REQUIRE(sqlite3_exec(raw, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
            sqlite3_close(raw);
        }

        THEN("the agent is deleted normally")
        {
            store.delete_agent("gone");
            REQUIRE_FALSE(store.get_agent("gone").has_value());
        }
    }

    GIVEN("a view whose config keeps other keys next to agent_ids")
    {
        SqliteStore store(":memory:");
        store.upsert_agent(make_agent("gone"));
        ViewRecord view;
        view.name = "v";
        view.owner_user_id = 1;
        view.group_id = 0;
        view.created_at = 1;
        view.agent_ids = {"gone", "stays"};
        const auto view_id = store.create_view(view);

        WHEN("the agent is deleted")
        {
            store.delete_agent("gone");

            THEN("only that id is removed")
            {
                REQUIRE(store.get_view(view_id)->agent_ids == std::vector<std::string>{"stays"});
            }
        }
    }
}

SCENARIO("A read error while scanning views rolls the agent delete back")
{
    GIVEN("a file store whose views relation fails when it is read")
    {
        const auto path = unique_store_path("failing-views.db").string();
        // One store stays open for the whole scenario, so its schema set-up never
        // runs against the replaced relation (a later migration that alters or
        // indexes views would otherwise break this fixture).
        SqliteStore store(path);
        store.upsert_agent(make_agent("gone"));
        SilenceRecord silence;
        silence.agent_id = "gone";
        silence.indicator = "*";
        silence.until_ms = 9'000'000'000'000;
        silence.created_at = 1;
        store.create_silence(silence);

        // Through a second connection (the store holds no transaction here),
        // replace the views table by a SQL view whose config_json raises
        // "integer overflow" (SQLITE_ERROR) when a row is stepped. Unlike a
        // corrupt page, this error does not make SQLite roll the transaction
        // back by itself, so only the store's own error handling can.
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open(path.c_str(), &raw) == SQLITE_OK);
        REQUIRE(
            sqlite3_exec(raw,
                         "DROP TABLE views;"
                         "CREATE VIEW views AS SELECT 1 AS view_id, 'v' AS name, 1 AS owner_user_id, 0 AS is_public,"
                         " 0 AS group_id, abs(-9223372036854775807-1) AS config_json, 1 AS created_at;",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw);

        WHEN("the agent is deleted")
        {
            THEN("the delete fails instead of committing with the id left in the views")
            {
                REQUIRE_THROWS(store.delete_agent("gone"));
            }

            AND_THEN("nothing was deleted: the agent and its silence are still there")
            {
                try
                {
                    store.delete_agent("gone");
                }
                catch (const std::exception&)
                {
                }
                REQUIRE(store.get_agent("gone").has_value());
                REQUIRE(store.list_silences().size() == 1);
            }
        }
    }
}
#endif // THEWATCHER_STORE_TEST_POSTGRES

SCENARIO("query_alerts returns only alerts strictly after a (created_at, alert_id) cursor")
{
    GIVEN("alerts with a shared created_at")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        store.upsert_agent(make_agent("a"));
        const auto old_alert = add_alert(store, "a", 100);
        const auto tie_a = add_alert(store, "a", 200);
        const auto tie_b = add_alert(store, "a", 200);
        const auto new_alert = add_alert(store, "a", 300);

        WHEN("the cursor is the second of the tied alerts")
        {
            AlertQuery query;
            query.before = AlertCursor{200, tie_b};
            const auto rows = store.query_alerts(query);

            THEN("the tied lower id and the older alert follow, newest first")
            {
                REQUIRE(rows.size() == 2);
                REQUIRE(rows[0].alert_id == tie_a);
                REQUIRE(rows[1].alert_id == old_alert);
            }
        }

        WHEN("the cursor is combined with a limit")
        {
            AlertQuery query;
            query.before = AlertCursor{300, new_alert};
            query.limit = 1;
            const auto rows = store.query_alerts(query);

            THEN("the limit applies after the cursor")
            {
                REQUIRE(rows.size() == 1);
                REQUIRE(rows[0].alert_id == tie_b);
            }
        }
    }
}

#ifndef THEWATCHER_STORE_TEST_POSTGRES // reads the SQLite file or the SQLite-specific API directly
SCENARIO("SqliteStore::create_group_if_absent answers correctly under concurrent writers")
{
    GIVEN("one store shared by several threads and a group that already exists")
    {
        thewatcher::test::ScopedTempDir dir("group-race");
        SqliteStore store((dir.path() / "race.db").string());
        REQUIRE(store.create_group_if_absent("existing").has_value());
        constexpr int threads = 4;
        constexpr int iterations = 300;
        std::vector<std::vector<std::pair<std::string, std::optional<int64_t>>>> created(threads);
        std::atomic<int> retry_wrong{0};

        WHEN("each thread creates its own groups and retries the existing name")
        {
            std::vector<std::thread> workers;
            for (int t = 0; t < threads; ++t)
            {
                workers.emplace_back([&, t] {
                    for (int i = 0; i < iterations; ++i)
                    {
                        const auto name = "g-" + std::to_string(t) + "-" + std::to_string(i);
                        created[static_cast<std::size_t>(t)].emplace_back(name, store.create_group_if_absent(name));
                        if (store.create_group_if_absent("existing").has_value())
                            ++retry_wrong;
                    }
                });
            }
            for (auto& worker : workers)
                worker.join();

            THEN("every new group got its own id and every retry was refused")
            {
                REQUIRE(retry_wrong == 0);
                std::map<int64_t, std::string> names;
                for (const auto& group : store.list_groups())
                    names[group.group_id] = group.name;
                for (const auto& per_thread : created)
                {
                    for (const auto& [name, id] : per_thread)
                    {
                        REQUIRE(id.has_value());
                        REQUIRE(names.at(*id) == name);
                    }
                }
            }
        }
#endif // THEWATCHER_STORE_TEST_POSTGRES
    }
}

SCENARIO("get_runbook_candidates lists every match best first and only uses built-in kinds")
{
    GIVEN("agent, global, kind, exact and wildcard runbooks plus a custom 'Auth' runbook")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        auto add = [&](const std::string& agent, const std::string& indicator, const std::string& url) {
            RunbookRecord rb;
            rb.agent_id = agent;
            rb.indicator = indicator;
            rb.status = "red";
            rb.url = url;
            rb.created_at = 1000;
            store.create_runbook(rb);
        };
        add("", "*", "https://w/global-any");
        add("", "disk", "https://w/global-disk");
        add("a1", "disk:/", "https://w/agent-exact");
        add("", "Auth", "https://w/auth");

        WHEN("the candidates for agent a1 and disk:/ are requested")
        {
            const auto found = store.get_runbook_candidates("a1", "disk:/", "red");

            THEN("they are ordered agent exact, global kind, global wildcard")
            {
                REQUIRE(found.size() == 3);
                CHECK(found[0].url == "https://w/agent-exact");
                CHECK(found[1].url == "https://w/global-disk");
                CHECK(found[2].url == "https://w/global-any");
                CHECK(store.get_runbook("a1", "disk:/", "red")->url == "https://w/agent-exact");
            }
        }

        WHEN("the candidates for the alert indicator Auth:Failure are requested")
        {
            const auto found = store.get_runbook_candidates("a1", "Auth:Failure", "red");

            THEN("the custom Auth runbook is not among them")
            {
                REQUIRE(found.size() == 1);
                CHECK(found[0].url == "https://w/global-any");
            }
        }
    }
}

SCENARIO("latest_indicator_status_all returns the newest status of every indicator of every agent in one call")
{
    TestStoreHandle test_store;
    Store& store = test_store.store();

    GIVEN("two agents with several transitions, one indicator that has not changed for a long time")
    {
        const auto add = [&](const std::string& agent, const std::string& indicator, const std::string& to,
                             int64_t at) {
            StatusHistoryRow row;
            row.agent_id = agent;
            row.indicator = indicator;
            row.old_status = "grey";
            row.new_status = to;
            row.created_at = at;
            store.insert_status_history(row);
        };
        for (const auto* id : {"agent-a", "agent-b"})
        {
            AgentRecord rec;
            rec.agent_id = id;
            rec.hostname = id;
            store.upsert_agent(rec);
        }
        add("agent-b", "cpu", "green", 10);
        add("agent-a", "disk:/", "green", 1); // old, and never changed again
        add("agent-a", "cpu", "yellow", 2000);
        add("agent-a", "cpu", "red", 3000);
        add("agent-a", "cpu", "green", 1500); // a later insert with an earlier timestamp is still the newest row

        WHEN("the latest statuses of all agents are read")
        {
            const auto rows = store.latest_indicator_status_all();

            THEN("there is one row per agent and indicator, ordered by agent then indicator")
            {
                REQUIRE(rows.size() == 3);
                REQUIRE(rows[0].agent_id == "agent-a");
                REQUIRE(rows[0].indicator == "cpu");
                REQUIRE(rows[0].new_status == "green");
                REQUIRE(rows[1].agent_id == "agent-a");
                REQUIRE(rows[1].indicator == "disk:/");
                REQUIRE(rows[1].new_status == "green");
                REQUIRE(rows[2].agent_id == "agent-b");
                REQUIRE(rows[2].indicator == "cpu");
            }
        }
    }

    GIVEN("no status history")
    {
        THEN("the result is empty")
        {
            REQUIRE(store.latest_indicator_status_all().empty());
        }
    }
}

SCENARIO("Session-revoking disable and enable honour the acting group admin's scope")
{
    GIVEN("a group admin's scope, a user inside it and a user outside it, each holding a session")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const auto own_group = store.create_group("scope-own");
        const auto other_group = store.create_group("scope-other");
        const auto inside = store.create_user("scope-inside", "hash", "group_viewer");
        const auto outside = store.create_user("scope-outside", "hash", "group_viewer");
        store.set_user_groups(inside, {own_group});
        store.set_user_groups(outside, {other_group});
        const auto add_session = [&](int64_t user_id, const std::string& token) {
            SessionRecord session;
            session.token = token;
            session.user_id = user_id;
            session.created_at = 1000;
            session.expires_at = 999'999'999'999LL;
            store.create_session(session);
        };
        add_session(inside, "scope-inside-token");
        add_session(outside, "scope-outside-token");
        UserScope scope;
        scope.restricted = true;
        scope.group_ids = {own_group};

        WHEN("the group admin disables the user outside their groups")
        {
            const auto result = store.disable_user_and_revoke_sessions(outside, scope);

            THEN("the change is refused and that user keeps their session")
            {
                CHECK(result == kOutOfScope);
                CHECK(store.get_session("scope-outside-token", 2000).has_value());
            }
        }

        WHEN("the group admin disables the user inside their groups")
        {
            const auto result = store.disable_user_and_revoke_sessions(inside, scope);

            THEN("the user is disabled and their session is gone, even after an enable")
            {
                CHECK(result == 1);
                CHECK(store.get_user_by_username("scope-inside")->disabled);
                REQUIRE(store.enable_user(inside) == 1);
                CHECK_FALSE(store.get_session("scope-inside-token", 2000).has_value());
            }
        }

        WHEN("the group admin enables a disabled user outside their groups")
        {
            REQUIRE(store.disable_user_and_revoke_sessions(outside) == 1);
            const auto result = store.enable_user_and_revoke_sessions(outside, scope);

            THEN("the change is reported as out of scope and the user stays disabled")
            {
                REQUIRE(result.has_value());
                CHECK(*result == kOutOfScope);
                CHECK(store.get_user_by_username("scope-outside")->disabled);
            }
        }

        WHEN("the group admin enables a disabled user inside their groups, and the enable is retried")
        {
            REQUIRE(store.disable_user_and_revoke_sessions(inside) == 1);
            const auto first = store.enable_user_and_revoke_sessions(inside, scope);
            const auto retry = store.enable_user_and_revoke_sessions(inside, scope);

            THEN("the user is enabled and the retry revokes nothing")
            {
                REQUIRE(first.has_value());
                CHECK(*first == 0); // disabling already revoked the session, so nothing was left
                REQUIRE(retry.has_value());
                CHECK(*retry == 0);
                CHECK_FALSE(store.get_user_by_username("scope-inside")->disabled);
            }
        }

        WHEN("an unknown user is enabled under that scope")
        {
            THEN("the store reports no such user")
            {
                CHECK_FALSE(store.enable_user_and_revoke_sessions(987654, scope).has_value());
            }
        }
    }
}

SCENARIO("touch_agent records the peer address only when the frame carried one")
{
    GIVEN("an enrolled agent with no known address")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        add_agent(store, "touch-ip");

        WHEN("it is seen from a valid address")
        {
            store.touch_agent("touch-ip", 1000, true, "203.0.113.9");

            THEN("the address is stored")
            {
                CHECK(store.get_agent("touch-ip")->ip_address == "203.0.113.9");
            }

            AND_WHEN("it is seen again without a readable address")
            {
                store.touch_agent("touch-ip", 2000, true);

                THEN("the last known address is kept and last_seen still moves")
                {
                    CHECK(store.get_agent("touch-ip")->ip_address == "203.0.113.9");
                    CHECK(store.get_agent("touch-ip")->last_seen == 2000);
                }
            }
        }
    }
}

// ── Approval and configuration saves are single transactions (#63, #62, #112) ─

SCENARIO("A pending agent is approved together with its groups, or not at all")
{
    GIVEN("a store with a pending agent and two groups")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const auto prod = store.create_group("Prod");
        const auto dev = store.create_group("Dev");
        AgentRecord rec;
        rec.agent_id = "pending-agent";
        rec.first_seen = 1;
        store.upsert_agent(rec);

        WHEN("it is approved into Dev")
        {
            const auto approved = store.approve_pending_agent("pending-agent", {dev});

            THEN("it is approved and belongs to Dev only")
            {
                REQUIRE(approved);
                REQUIRE(store.get_agent("pending-agent")->approved);
                REQUIRE(store.get_agent_groups("pending-agent") == std::vector<int64_t>{dev});
            }
        }

        WHEN("it is approved with a group that does not exist")
        {
            THEN("the call throws and the agent is still pending with no groups")
            {
                REQUIRE_THROWS(store.approve_pending_agent("pending-agent", {dev, 9999}));
                REQUIRE_FALSE(store.get_agent("pending-agent")->approved);
                REQUIRE(store.get_agent_groups("pending-agent").empty());
            }
        }

        WHEN("it is approved twice")
        {
            REQUIRE(store.approve_pending_agent("pending-agent", {dev}));

            THEN("the second approval reports false and leaves the groups alone")
            {
                REQUIRE_FALSE(store.approve_pending_agent("pending-agent", {prod}));
                REQUIRE(store.get_agent_groups("pending-agent") == std::vector<int64_t>{dev});
            }
        }

        WHEN("it was rejected first")
        {
            store.reject_agent("pending-agent");

            THEN("approval reports false and the agent stays rejected")
            {
                REQUIRE_FALSE(store.approve_pending_agent("pending-agent", {dev}));
                REQUIRE(store.get_agent("pending-agent")->rejected);
                REQUIRE_FALSE(store.get_agent("pending-agent")->approved);
            }
        }

        THEN("an unknown agent reports false")
        {
            REQUIRE_FALSE(store.approve_pending_agent("nobody", {dev}));
        }
    }
}

SCENARIO("An agent configuration save writes the config and groups in one transaction")
{
    GIVEN("an approved agent in two groups")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        const auto a = store.create_group("A");
        const auto b = store.create_group("B");
        AgentRecord rec;
        rec.agent_id = "agent-1";
        rec.approved = true;
        rec.connected = true;
        rec.last_seen = 1234;
        rec.collection_interval = 30;
        store.upsert_agent(rec);
        store.set_agent_groups("agent-1", {a, b});

        auto edited = *store.get_agent("agent-1");
        edited.collection_interval = 60;
        edited.heartbeat_interval = 7;
        edited.process_limit = 9;
        edited.runbook_markdown = "restart the service";
        edited.collector_config.cpu_readings = 4;
        // A stale copy of fields the modal does not own must not be written back.
        edited.last_seen = 1;
        edited.connected = false;
        const auto to_update = [&edited](std::optional<std::vector<int64_t>> groups) {
            AgentConfigUpdate update;
            update.collection_interval = edited.collection_interval;
            update.heartbeat_interval = edited.heartbeat_interval;
            update.process_limit = edited.process_limit;
            update.collector_config = edited.collector_config;
            update.runbook_markdown = edited.runbook_markdown;
            update.group_ids = std::move(groups);
            return update;
        };

        WHEN("it is saved without a group list")
        {
            REQUIRE(store.save_agent_configuration("agent-1", to_update(std::nullopt)));

            THEN("the edited fields are stored and the groups and liveness fields are untouched")
            {
                const auto got = *store.get_agent("agent-1");
                REQUIRE(got.collection_interval == 60);
                REQUIRE(got.heartbeat_interval == 7);
                REQUIRE(got.process_limit == 9);
                REQUIRE(got.runbook_markdown == "restart the service");
                REQUIRE(got.collector_config.cpu_readings == 4);
                REQUIRE(got.last_seen == 1234);
                REQUIRE(got.connected);
                REQUIRE(store.get_agent_groups("agent-1") == std::vector<int64_t>{a, b});
            }
        }

        WHEN("it is saved with a new group list")
        {
            REQUIRE(store.save_agent_configuration("agent-1", to_update(std::vector<int64_t>{b})));

            THEN("both the config and the groups change")
            {
                REQUIRE(store.get_agent("agent-1")->collection_interval == 60);
                REQUIRE(store.get_agent_groups("agent-1") == std::vector<int64_t>{b});
            }
        }

        WHEN("it is saved with a group that does not exist")
        {
            THEN("nothing changes")
            {
                REQUIRE_THROWS(store.save_agent_configuration("agent-1", to_update(std::vector<int64_t>{a, 9999})));
                REQUIRE(store.get_agent("agent-1")->collection_interval == 30);
                REQUIRE(store.get_agent_groups("agent-1") == std::vector<int64_t>{a, b});
            }
        }
    }
}

SCENARIO("reject_agent reports whether it rejected a pending agent")
{
    GIVEN("a pending agent and an approved agent")
    {
        TestStoreHandle test_store;
        Store& store = test_store.store();
        AgentRecord pending;
        pending.agent_id = "pending";
        store.upsert_agent(pending);
        AgentRecord approved;
        approved.agent_id = "approved";
        approved.approved = true;
        store.upsert_agent(approved);

        THEN("rejecting the pending agent returns true and sets rejected")
        {
            REQUIRE(store.reject_agent("pending"));
            REQUIRE(store.get_agent("pending")->rejected);
            AND_THEN("rejecting it again returns false")
            {
                REQUIRE_FALSE(store.reject_agent("pending"));
            }
        }

        THEN("rejecting the approved agent returns false and changes nothing")
        {
            REQUIRE_FALSE(store.reject_agent("approved"));
            REQUIRE(store.get_agent("approved")->approved);
            REQUIRE_FALSE(store.get_agent("approved")->rejected);
        }

        THEN("rejecting an unknown agent returns false")
        {
            REQUIRE_FALSE(store.reject_agent("nobody"));
        }
    }
}

#ifndef THEWATCHER_STORE_TEST_POSTGRES // reopening a database file is SQLite-specific

SCENARIO("A legacy view whose group is only in its config is listed to that group's members")
{
    GIVEN("a stored view with group_id 0 in its column and group A in its config, then the store is reopened")
    {
        const auto path = unique_store_path("legacy-view-group.db");
        int64_t member_id = 0;
        int64_t outsider_id = 0;
        {
            SqliteStore store(path.string());
            const auto group_a = store.create_group("A");
            member_id = store.create_user("member", "hash", "group_viewer");
            store.set_user_groups(member_id, {group_a});
            outsider_id = store.create_user("outsider", "hash", "group_viewer");
            ViewRecord view;
            view.name = "legacy";
            view.owner_user_id = 1;
            view.group_id = group_a;
            view.created_at = 1;
            store.create_view(view);
        }
        {
            // Simulate a row written before group scoping: the column is 0, the group lives in the config.
            sqlite3* db = nullptr;
            REQUIRE(sqlite3_open(path.string().c_str(), &db) == SQLITE_OK);
            REQUIRE(sqlite3_exec(db, "UPDATE views SET group_id=0;", nullptr, nullptr, nullptr) == SQLITE_OK);
            sqlite3_close(db);
        }

        WHEN("the store is opened again")
        {
            SqliteStore store(path.string());

            THEN("the group member's list includes the view and an outsider's does not")
            {
                REQUIRE(store.list_views(member_id).size() == 1);
                REQUIRE(store.list_views(outsider_id).empty());
                AND_THEN("the column now carries the group")
                {
                    REQUIRE(store.list_views(member_id).front().group_id > 0);
                }
            }
        }
    }
}

#endif // THEWATCHER_STORE_TEST_POSTGRES
