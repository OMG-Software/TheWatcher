//! The metrics snapshot an agent sends in a `METRICS` frame (port of the types
//! in `common/metrics.hpp`).
//!
//! Field order here is the wire order: each struct is one definite-length CBOR
//! array with its fields in declaration order. Integers that are `int` in C++
//! are `i32` here, `uint64_t` is `u64`, `double` is `f64`. The CBOR codecs are
//! the `Wire` impls at the end of this file.

/// CPU usage. Percentages are 0-100.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CpuMetrics {
    pub usage_percent: f64,
    pub user_percent: f64,
    pub system_percent: f64,
    pub idle_percent: f64,
    pub iowait_percent: f64,
    pub per_core_usage: Vec<f64>,
    pub frequency_mhz: f64,
    pub num_physical_cores: i32,
    pub num_logical_cores: i32,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MemoryMetrics {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub cached_bytes: u64,
    pub buffers_bytes: u64,
    pub usage_percent: f64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_free_bytes: u64,
}

/// One mounted volume.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DiskMetrics {
    pub device: String,
    pub mount_point: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub usage_percent: f64,
    pub read_bytes_per_sec: u64,
    pub write_bytes_per_sec: u64,
}

/// Kept for wire compatibility. Neither agent collects temperatures any more,
/// so `SystemMetrics::temperatures` is always sent empty.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TemperatureMetrics {
    pub sensor_name: String,
    pub sensor_label: String,
    pub temperature_celsius: f64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub status: String,
    pub cpu_percent: f64,
    pub memory_rss_bytes: u64,
    pub memory_vms_bytes: u64,
    pub username: String,
    pub num_threads: i32,
}

/// One network interface. Rates are per second over the last collection interval.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NetworkMetrics {
    pub interface_name: String,
    pub bytes_sent_per_sec: u64,
    pub bytes_recv_per_sec: u64,
    pub packets_sent_per_sec: u64,
    pub packets_recv_per_sec: u64,
    pub errors_in: u64,
    pub errors_out: u64,
    pub drops_in: u64,
    pub drops_out: u64,
    pub ip_address: String,
    pub mac_address: String,
    pub is_up: bool,
    /// Wire element 13, appended in 0.9.0; absent from older agents (decodes as false).
    pub is_loopback: bool,
}

/// The whole snapshot carried by one `METRICS` frame.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SystemMetrics {
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub disks: Vec<DiskMetrics>,
    pub temperatures: Vec<TemperatureMetrics>,
    pub top_processes: Vec<ProcessInfo>,
    pub networks: Vec<NetworkMetrics>,
    pub os_name: String,
    pub os_version: String,
    pub hostname: String,
    pub platform: String,
    pub uptime_seconds: f64,
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────
// `impl crate::proto::Wire for ...` for every type above goes here.
