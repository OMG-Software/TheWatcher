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

/// One login session on the host.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LoginSession {
    /// The account: a user name, or `DOMAIN\\user` on Windows.
    pub username: String,
    /// The terminal or station (`tty2`, `pts/0`, `RDP-Tcp#3`); may be empty.
    pub terminal: String,
    /// Where a remote login came from; empty for a local one.
    pub remote_host: String,
    /// When the session began, in Unix milliseconds; 0 when the OS does not say.
    pub login_time_ms: u64,
}

/// Who is logged in to the host.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LoginMetrics {
    /// False when the agent cannot tell who is logged in (or predates the
    /// logins collector): an empty `sessions` then means "unknown", not "no one".
    pub available: bool,
    pub sessions: Vec<LoginSession>,
}

impl LoginMetrics {
    /// The accounts with at least one session, each once, sorted. One person
    /// with several terminals is one user.
    pub fn users(&self) -> Vec<&str> {
        let mut users: Vec<&str> = self.sessions.iter().map(|session| session.username.as_str()).collect();
        users.sort_unstable();
        users.dedup();
        users
    }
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
    /// Wire element 12; absent from older agents (decodes as not available).
    pub logins: LoginMetrics,
    /// The watched processes this snapshot looked for, by the watch's name.
    /// Only these are known not to run when `top_processes` has none of them.
    /// Wire element 13; absent from older agents (decodes as none).
    pub watched_processes: Vec<String>,
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────

use minicbor::Decoder;

use crate::proto::cbor::{
    Seq, put_array, put_bool, put_double, put_double_vec, put_int, put_string, put_string_vec, put_uint64, put_vec,
    read_bool, read_double, read_double_vec, read_int, read_string, read_string_vec, read_uint32, read_uint64,
    read_vec,
};
use crate::proto::{ProtoError, Wire};

impl Wire for CpuMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 12);
        put_double(out, self.usage_percent);
        put_double(out, self.user_percent);
        put_double(out, self.system_percent);
        put_double(out, self.idle_percent);
        put_double(out, self.iowait_percent);
        put_double_vec(out, &self.per_core_usage);
        put_double(out, self.frequency_mhz);
        put_int(out, self.num_physical_cores);
        put_int(out, self.num_logical_cores);
        put_double(out, self.load_avg_1m);
        put_double(out, self.load_avg_5m);
        put_double(out, self.load_avg_15m);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 12, "Invalid CpuMetrics CBOR payload")?;
        let usage_percent = seq.field(d, read_double)?;
        let user_percent = seq.field(d, read_double)?;
        let system_percent = seq.field(d, read_double)?;
        let idle_percent = seq.field(d, read_double)?;
        let iowait_percent = seq.field(d, read_double)?;
        let per_core_usage = seq.field(d, read_double_vec)?;
        let frequency_mhz = seq.field(d, read_double)?;
        let num_physical_cores = seq.field(d, read_int)?;
        let num_logical_cores = seq.field(d, read_int)?;
        let load_avg_1m = seq.field(d, read_double)?;
        let load_avg_5m = seq.field(d, read_double)?;
        let load_avg_15m = seq.field(d, read_double)?;
        seq.finish(d)?;
        Ok(Self {
            usage_percent,
            user_percent,
            system_percent,
            idle_percent,
            iowait_percent,
            per_core_usage,
            frequency_mhz,
            num_physical_cores,
            num_logical_cores,
            load_avg_1m,
            load_avg_5m,
            load_avg_15m,
        })
    }
}

impl Wire for MemoryMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 10);
        put_uint64(out, self.total_bytes);
        put_uint64(out, self.used_bytes);
        put_uint64(out, self.free_bytes);
        put_uint64(out, self.available_bytes);
        put_uint64(out, self.cached_bytes);
        put_uint64(out, self.buffers_bytes);
        put_double(out, self.usage_percent);
        put_uint64(out, self.swap_total_bytes);
        put_uint64(out, self.swap_used_bytes);
        put_uint64(out, self.swap_free_bytes);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 10, "Invalid MemoryMetrics CBOR payload")?;
        let total_bytes = seq.field(d, read_uint64)?;
        let used_bytes = seq.field(d, read_uint64)?;
        let free_bytes = seq.field(d, read_uint64)?;
        let available_bytes = seq.field(d, read_uint64)?;
        let cached_bytes = seq.field(d, read_uint64)?;
        let buffers_bytes = seq.field(d, read_uint64)?;
        let usage_percent = seq.field(d, read_double)?;
        let swap_total_bytes = seq.field(d, read_uint64)?;
        let swap_used_bytes = seq.field(d, read_uint64)?;
        let swap_free_bytes = seq.field(d, read_uint64)?;
        seq.finish(d)?;
        Ok(Self {
            total_bytes,
            used_bytes,
            free_bytes,
            available_bytes,
            cached_bytes,
            buffers_bytes,
            usage_percent,
            swap_total_bytes,
            swap_used_bytes,
            swap_free_bytes,
        })
    }
}

impl Wire for DiskMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 9);
        put_string(out, &self.device);
        put_string(out, &self.mount_point);
        put_string(out, &self.filesystem);
        put_uint64(out, self.total_bytes);
        put_uint64(out, self.used_bytes);
        put_uint64(out, self.free_bytes);
        put_double(out, self.usage_percent);
        put_uint64(out, self.read_bytes_per_sec);
        put_uint64(out, self.write_bytes_per_sec);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 9, "Invalid DiskMetrics CBOR payload")?;
        let device = seq.field(d, read_string)?;
        let mount_point = seq.field(d, read_string)?;
        let filesystem = seq.field(d, read_string)?;
        let total_bytes = seq.field(d, read_uint64)?;
        let used_bytes = seq.field(d, read_uint64)?;
        let free_bytes = seq.field(d, read_uint64)?;
        let usage_percent = seq.field(d, read_double)?;
        let read_bytes_per_sec = seq.field(d, read_uint64)?;
        let write_bytes_per_sec = seq.field(d, read_uint64)?;
        seq.finish(d)?;
        Ok(Self {
            device,
            mount_point,
            filesystem,
            total_bytes,
            used_bytes,
            free_bytes,
            usage_percent,
            read_bytes_per_sec,
            write_bytes_per_sec,
        })
    }
}

impl Wire for TemperatureMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 3);
        put_string(out, &self.sensor_name);
        put_string(out, &self.sensor_label);
        put_double(out, self.temperature_celsius);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid TemperatureMetrics CBOR payload")?;
        let sensor_name = seq.field(d, read_string)?;
        let sensor_label = seq.field(d, read_string)?;
        let temperature_celsius = seq.field(d, read_double)?;
        seq.finish(d)?;
        Ok(Self {
            sensor_name,
            sensor_label,
            temperature_celsius,
        })
    }
}

impl Wire for ProcessInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 8);
        put_uint64(out, u64::from(self.pid));
        put_string(out, &self.name);
        put_string(out, &self.status);
        put_double(out, self.cpu_percent);
        put_uint64(out, self.memory_rss_bytes);
        put_uint64(out, self.memory_vms_bytes);
        put_string(out, &self.username);
        put_int(out, self.num_threads);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 8, "Invalid ProcessInfo CBOR payload")?;
        let pid = seq.field(d, read_uint32)?;
        let name = seq.field(d, read_string)?;
        let status = seq.field(d, read_string)?;
        let cpu_percent = seq.field(d, read_double)?;
        let memory_rss_bytes = seq.field(d, read_uint64)?;
        let memory_vms_bytes = seq.field(d, read_uint64)?;
        let username = seq.field(d, read_string)?;
        let num_threads = seq.field(d, read_int)?;
        seq.finish(d)?;
        Ok(Self {
            pid,
            name,
            status,
            cpu_percent,
            memory_rss_bytes,
            memory_vms_bytes,
            username,
            num_threads,
        })
    }
}

impl Wire for NetworkMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 13);
        put_string(out, &self.interface_name);
        put_uint64(out, self.bytes_sent_per_sec);
        put_uint64(out, self.bytes_recv_per_sec);
        put_uint64(out, self.packets_sent_per_sec);
        put_uint64(out, self.packets_recv_per_sec);
        put_uint64(out, self.errors_in);
        put_uint64(out, self.errors_out);
        put_uint64(out, self.drops_in);
        put_uint64(out, self.drops_out);
        put_string(out, &self.ip_address);
        put_string(out, &self.mac_address);
        put_bool(out, self.is_up);
        put_bool(out, self.is_loopback);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 12, "Invalid NetworkMetrics CBOR payload")?;
        let interface_name = seq.field(d, read_string)?;
        let bytes_sent_per_sec = seq.field(d, read_uint64)?;
        let bytes_recv_per_sec = seq.field(d, read_uint64)?;
        let packets_sent_per_sec = seq.field(d, read_uint64)?;
        let packets_recv_per_sec = seq.field(d, read_uint64)?;
        let errors_in = seq.field(d, read_uint64)?;
        let errors_out = seq.field(d, read_uint64)?;
        let drops_in = seq.field(d, read_uint64)?;
        let drops_out = seq.field(d, read_uint64)?;
        let ip_address = seq.field(d, read_string)?;
        let mac_address = seq.field(d, read_string)?;
        let is_up = seq.field(d, read_bool)?;
        // Element 13 (is_loopback) is absent from agents older than 0.9.0.
        let is_loopback = seq.optional(d, read_bool)?.unwrap_or_default();
        seq.finish(d)?;
        Ok(Self {
            interface_name,
            bytes_sent_per_sec,
            bytes_recv_per_sec,
            packets_sent_per_sec,
            packets_recv_per_sec,
            errors_in,
            errors_out,
            drops_in,
            drops_out,
            ip_address,
            mac_address,
            is_up,
            is_loopback,
        })
    }
}

impl Wire for LoginSession {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 4);
        put_string(out, &self.username);
        put_string(out, &self.terminal);
        put_string(out, &self.remote_host);
        put_uint64(out, self.login_time_ms);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 4, "Invalid LoginSession CBOR payload")?;
        let username = seq.field(d, read_string)?;
        let terminal = seq.field(d, read_string)?;
        let remote_host = seq.field(d, read_string)?;
        let login_time_ms = seq.field(d, read_uint64)?;
        seq.finish(d)?;
        Ok(Self {
            username,
            terminal,
            remote_host,
            login_time_ms,
        })
    }
}

impl Wire for LoginMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 2);
        put_bool(out, self.available);
        put_vec(out, &self.sessions);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 2, "Invalid LoginMetrics CBOR payload")?;
        let available = seq.field(d, read_bool)?;
        let sessions = seq.field(d, read_vec)?;
        seq.finish(d)?;
        Ok(Self { available, sessions })
    }
}

impl Wire for SystemMetrics {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 13);
        self.cpu.encode(out);
        self.memory.encode(out);
        put_vec(out, &self.disks);
        put_vec(out, &self.temperatures);
        put_vec(out, &self.top_processes);
        put_vec(out, &self.networks);
        put_string(out, &self.os_name);
        put_string(out, &self.os_version);
        put_string(out, &self.hostname);
        put_string(out, &self.platform);
        put_double(out, self.uptime_seconds);
        self.logins.encode(out);
        put_string_vec(out, &self.watched_processes);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 11, "Invalid SystemMetrics CBOR payload")?;
        let cpu = seq.field(d, CpuMetrics::decode)?;
        let memory = seq.field(d, MemoryMetrics::decode)?;
        let disks = seq.field(d, read_vec)?;
        let temperatures = seq.field(d, read_vec)?;
        let top_processes = seq.field(d, read_vec)?;
        let networks = seq.field(d, read_vec)?;
        let os_name = seq.field(d, read_string)?;
        let os_version = seq.field(d, read_string)?;
        let hostname = seq.field(d, read_string)?;
        let platform = seq.field(d, read_string)?;
        let uptime_seconds = seq.field(d, read_double)?;
        // Elements 12 (logins) and 13 (watched_processes) are absent from
        // agents that predate them.
        let logins = seq.optional(d, LoginMetrics::decode)?.unwrap_or_default();
        let watched_processes = seq.optional(d, read_string_vec)?.unwrap_or_default();
        seq.finish(d)?;
        Ok(Self {
            cpu,
            memory,
            disks,
            temperatures,
            top_processes,
            networks,
            os_name,
            os_version,
            hostname,
            platform,
            uptime_seconds,
            logins,
            watched_processes,
        })
    }
}
