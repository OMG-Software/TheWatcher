//! Fixtures for the alerting engine tests (the helpers the C++ suites
//! repeated in `status_engine_test.cpp`, `alert_pipeline_test.cpp` and
//! friends).

use std::sync::Arc;

use thewatcher::metrics::{DiskMetrics, NetworkMetrics, ProcessInfo, SystemMetrics, TemperatureMetrics};
use thewatcher_server::access::GLOBAL_TENANT_ID;
use thewatcher_server::store::{AgentRecord, MetricsRow, RunbookRecord, Store, make_store};

/// A private in-memory SQLite store, shareable with the engine types.
pub fn memory_store() -> Arc<dyn Store> {
    make_store("sqlite", ":memory:", &crate::support::initial_admin_password).expect("open an in-memory SQLite store")
}

/// An approved agent that has never reported.
pub fn insert_approved_agent(store: &dyn Store, agent_id: &str) {
    store
        .upsert_agent(&AgentRecord {
            agent_id: agent_id.to_string(),
            hostname: "status-host".to_string(),
            platform: "linux".to_string(),
            approved: true,
            first_seen: 1,
            last_seen: 1,
            ..AgentRecord::default()
        })
        .expect("insert an agent");
}

/// Edits the agent's collector config (`store.get_agent` then
/// `set_agent_collector_config`).
pub fn configure_agent(
    store: &dyn Store,
    agent_id: &str,
    edit: impl FnOnce(&mut thewatcher::collector_config::CollectorConfig),
) {
    let mut agent = store
        .get_agent(agent_id)
        .expect("read the agent")
        .expect("the agent exists");
    edit(&mut agent.collector_config);
    store
        .set_agent_collector_config(agent_id, &agent.collector_config)
        .expect("save the collector config");
}

/// Metrics with the given CPU load, 10 % memory, a disk "/", a process
/// "init" and an up interface "eth0".
pub fn metrics_with_cpu(cpu_percent: f64) -> SystemMetrics {
    let mut metrics = SystemMetrics::default();
    metrics.cpu.usage_percent = cpu_percent;
    metrics.memory.usage_percent = 10.0;
    metrics.hostname = "status-host".to_string();
    metrics.platform = "linux".to_string();
    metrics.uptime_seconds = 100.0;
    metrics.disks.push(DiskMetrics {
        device: "disk0".to_string(),
        mount_point: "/".to_string(),
        filesystem: "ext4".to_string(),
        usage_percent: 10.0,
        ..DiskMetrics::default()
    });
    metrics.temperatures.push(TemperatureMetrics {
        sensor_name: "cpu".to_string(),
        temperature_celsius: 30.0,
        ..TemperatureMetrics::default()
    });
    metrics.top_processes.push(ProcessInfo {
        pid: 1,
        name: "init".to_string(),
        cpu_percent: 1.0,
        ..ProcessInfo::default()
    });
    metrics.networks.push(NetworkMetrics {
        interface_name: "eth0".to_string(),
        is_up: true,
        ..NetworkMetrics::default()
    });
    metrics
}

/// `metrics_with_cpu(10.0)` whose process list is exactly `names`.
pub fn metrics_with_processes(names: &[&str]) -> SystemMetrics {
    let mut metrics = metrics_with_cpu(10.0);
    metrics.top_processes = names
        .iter()
        .zip(100u32..)
        .map(|(name, pid)| ProcessInfo {
            pid,
            name: (*name).to_string(),
            cpu_percent: 1.0,
            ..ProcessInfo::default()
        })
        .collect();
    metrics
}

/// Stores `metrics` as the agent's reading at `timestamp_ms`.
pub fn insert_metrics(store: &dyn Store, agent_id: &str, timestamp_ms: i64, metrics: &SystemMetrics) {
    store
        .insert_metrics(&MetricsRow {
            agent_id: agent_id.to_string(),
            timestamp_ms,
            metrics_cbor: thewatcher::proto::pack(metrics),
        })
        .expect("insert metrics");
}

/// A runbook row of the global tenant for `agent_id` ("" = every agent of the tenant).
pub fn add_runbook(store: &dyn Store, agent_id: &str, indicator: &str, status: &str, url: &str) {
    store
        .create_runbook(&RunbookRecord {
            tenant_id: GLOBAL_TENANT_ID,
            agent_id: agent_id.to_string(),
            indicator: indicator.to_string(),
            status: status.to_string(),
            url: url.to_string(),
            created_at: 1000,
            ..RunbookRecord::default()
        })
        .expect("create a runbook");
}
