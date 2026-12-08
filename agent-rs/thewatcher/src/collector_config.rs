//! Per-agent collector configuration pushed by the server in `CONFIG_UPDATE`
//! (port of the types in `common/collector_config.hpp`). Field order is wire
//! order; defaults match the C++ defaults.
//!
//! The agent uses `processes` (watched process names) and `logs` (log
//! monitors). Thresholds, readings and anomaly settings are evaluated by the
//! server; the agent only has to decode them.

#[derive(Debug, Clone, PartialEq)]
pub struct PercentThresholds {
    pub warning_percent: f64,
    pub degraded_percent: f64,
    pub critical_percent: f64,
}

impl Default for PercentThresholds {
    fn default() -> Self {
        Self {
            warning_percent: 80.0,
            degraded_percent: 90.0,
            critical_percent: 95.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkThresholds {
    pub warning_mbps: f64,
    pub degraded_mbps: f64,
    pub critical_mbps: f64,
}

impl Default for NetworkThresholds {
    fn default() -> Self {
        Self {
            warning_mbps: 100.0,
            degraded_mbps: 200.0,
            critical_mbps: 300.0,
        }
    }
}

/// Server-side anomaly detection for one indicator; `multiplier` 0 disables it.
#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyConfig {
    pub multiplier: f64,
    pub baseline_window_hours: i32,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            multiplier: 0.0,
            baseline_window_hours: 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiskMonitorConfig {
    pub mount_point: String,
    pub device: String,
    pub enabled: bool,
    pub thresholds: PercentThresholds,
    pub anomaly: AnomalyConfig,
}

impl Default for DiskMonitorConfig {
    fn default() -> Self {
        Self {
            mount_point: String::new(),
            device: String::new(),
            enabled: true,
            thresholds: PercentThresholds::default(),
            anomaly: AnomalyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkInterfaceConfig {
    pub interface_name: String,
    pub enabled: bool,
    pub thresholds: NetworkThresholds,
    pub anomaly: AnomalyConfig,
}

impl Default for NetworkInterfaceConfig {
    fn default() -> Self {
        Self {
            interface_name: String::new(),
            enabled: true,
            thresholds: NetworkThresholds::default(),
            anomaly: AnomalyConfig::default(),
        }
    }
}

/// A process the agent reports on even when it is not in the top N.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessWatchConfig {
    pub name: String,
    pub expected_count: i32,
    pub enabled: bool,
}

impl Default for ProcessWatchConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            expected_count: 1,
            enabled: true,
        }
    }
}

/// A log file the agent tails, with the regex that raises a `LOG_MATCH`.
#[derive(Debug, Clone, PartialEq)]
pub struct LogMonitorConfig {
    pub path: String,
    pub pattern: String,
    pub indicator_name: String,
    /// "yellow", "amber" or "red".
    pub severity: String,
    pub enabled: bool,
}

impl Default for LogMonitorConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            pattern: String::new(),
            indicator_name: String::new(),
            severity: "red".to_string(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CollectorConfig {
    pub cpu: PercentThresholds,
    pub memory: PercentThresholds,
    pub cpu_readings: i32,
    pub memory_readings: i32,
    pub disk_readings: i32,
    pub network_readings: i32,
    pub process_readings: i32,
    pub disks: Vec<DiskMonitorConfig>,
    pub networks: Vec<NetworkInterfaceConfig>,
    pub processes: Vec<ProcessWatchConfig>,
    pub cpu_anomaly: AnomalyConfig,
    pub memory_anomaly: AnomalyConfig,
    /// Seconds after which an unchanged reading counts as stale; 0 disables it.
    pub stale_after_seconds: i32,
    pub logs: Vec<LogMonitorConfig>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            cpu: PercentThresholds::default(),
            memory: PercentThresholds::default(),
            cpu_readings: 1,
            memory_readings: 1,
            disk_readings: 1,
            network_readings: 1,
            process_readings: 3,
            disks: Vec::new(),
            networks: Vec::new(),
            processes: Vec::new(),
            cpu_anomaly: AnomalyConfig::default(),
            memory_anomaly: AnomalyConfig::default(),
            stale_after_seconds: 0,
            logs: Vec::new(),
        }
    }
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────
// `impl crate::proto::Wire for ...` for every type above goes here.
