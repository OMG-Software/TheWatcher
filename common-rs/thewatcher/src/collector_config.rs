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

/// When the number of logged-in users raises a status. Evaluated by the
/// server; the agent reports its logins whatever this says.
#[derive(Debug, Clone, PartialEq)]
pub struct LoginMonitorConfig {
    pub enabled: bool,
    /// Users logged in at which each status starts; 0 turns that status off.
    pub warning_users: i32,
    pub degraded_users: i32,
    pub critical_users: i32,
    /// Consecutive readings before a worse status counts.
    pub readings: i32,
}

/// Green with no one logged in, red with one user or more.
impl Default for LoginMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            warning_users: 0,
            degraded_users: 0,
            critical_users: 1,
            readings: 1,
        }
    }
}

/// Where a log monitor reads its entries from: the `source` of a
/// [`LogMonitorConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSource {
    /// A text file, named by `path`.
    File,
    /// The systemd journal (Linux), filtered to the unit named by `target`.
    Journal,
    /// A Windows Event Log channel, named by `target`.
    EventLog,
}

impl LogSource {
    /// Every source, in the order the dashboard offers them.
    pub const ALL: [Self; 3] = [Self::File, Self::Journal, Self::EventLog];

    /// The name on the wire and in the REST API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Journal => "journal",
            Self::EventLog => "eventlog",
        }
    }

    /// The source a wire or API name stands for; `None` for a name this build
    /// does not know.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|source| source.as_str() == name)
    }
}

/// A log the agent watches, with the regex that raises a `LOG_MATCH`.
///
/// A file monitor names its file in `path` and leaves `target` empty. A
/// journal or Event Log monitor names its unit or channel in `target` and
/// leaves `path` empty: agents that predate `source` (and the C++ agent) skip a
/// monitor with an empty path, so they ignore these monitors instead of
/// taking a unit or channel name for a file. `source` stays a string so a
/// source added later is skipped by this build, not a decode error that loses
/// the whole config.
#[derive(Debug, Clone, PartialEq)]
pub struct LogMonitorConfig {
    pub path: String,
    pub pattern: String,
    pub indicator_name: String,
    /// "yellow", "amber" or "red".
    pub severity: String,
    pub enabled: bool,
    /// "file", "journal" or "eventlog" ([`LogSource`]).
    pub source: String,
    /// The journal unit or Event Log channel; empty for a file.
    pub target: String,
}

impl Default for LogMonitorConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            pattern: String::new(),
            indicator_name: String::new(),
            severity: "red".to_string(),
            enabled: true,
            source: LogSource::File.as_str().to_string(),
            target: String::new(),
        }
    }
}

impl LogMonitorConfig {
    /// The source this monitor reads; `None` when this build does not know it.
    pub fn log_source(&self) -> Option<LogSource> {
        LogSource::parse(&self.source)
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
    pub logins: LoginMonitorConfig,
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
            logins: LoginMonitorConfig::default(),
        }
    }
}

// ── CBOR codecs ──────────────────────────────────────────────────────────────

use minicbor::Decoder;

use crate::proto::cbor::{
    Seq, put_array, put_bool, put_double, put_int, put_string, put_vec, read_bool, read_double, read_int, read_string,
    read_vec,
};
use crate::proto::{ProtoError, Wire};

impl Wire for PercentThresholds {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 3);
        put_double(out, self.warning_percent);
        put_double(out, self.degraded_percent);
        put_double(out, self.critical_percent);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid PercentThresholds CBOR payload")?;
        let warning_percent = seq.field(d, read_double)?;
        let degraded_percent = seq.field(d, read_double)?;
        let critical_percent = seq.field(d, read_double)?;
        seq.finish(d)?;
        Ok(Self {
            warning_percent,
            degraded_percent,
            critical_percent,
        })
    }
}

impl Wire for NetworkThresholds {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 3);
        put_double(out, self.warning_mbps);
        put_double(out, self.degraded_mbps);
        put_double(out, self.critical_mbps);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid NetworkThresholds CBOR payload")?;
        let warning_mbps = seq.field(d, read_double)?;
        let degraded_mbps = seq.field(d, read_double)?;
        let critical_mbps = seq.field(d, read_double)?;
        seq.finish(d)?;
        Ok(Self {
            warning_mbps,
            degraded_mbps,
            critical_mbps,
        })
    }
}

impl Wire for AnomalyConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 2);
        put_double(out, self.multiplier);
        put_int(out, self.baseline_window_hours);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 2, "Invalid AnomalyConfig CBOR payload")?;
        let multiplier = seq.field(d, read_double)?;
        let baseline_window_hours = seq.field(d, read_int)?;
        seq.finish(d)?;
        Ok(Self {
            multiplier,
            baseline_window_hours,
        })
    }
}

impl Wire for DiskMonitorConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 5);
        put_string(out, &self.mount_point);
        put_string(out, &self.device);
        put_bool(out, self.enabled);
        self.thresholds.encode(out);
        self.anomaly.encode(out);
    }

    /// The anomaly settings are element 5; older servers send four elements.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 4, "Invalid DiskMonitorConfig CBOR payload")?;
        let mount_point = seq.field(d, read_string)?;
        let device = seq.field(d, read_string)?;
        let enabled = seq.field(d, read_bool)?;
        let thresholds = seq.field(d, PercentThresholds::decode)?;
        let anomaly = seq.optional(d, AnomalyConfig::decode)?.unwrap_or_default();
        seq.finish(d)?;
        Ok(Self {
            mount_point,
            device,
            enabled,
            thresholds,
            anomaly,
        })
    }
}

impl Wire for NetworkInterfaceConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 4);
        put_string(out, &self.interface_name);
        put_bool(out, self.enabled);
        self.thresholds.encode(out);
        self.anomaly.encode(out);
    }

    /// The anomaly settings are element 4; older servers send three elements.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid NetworkInterfaceConfig CBOR payload")?;
        let interface_name = seq.field(d, read_string)?;
        let enabled = seq.field(d, read_bool)?;
        let thresholds = seq.field(d, NetworkThresholds::decode)?;
        let anomaly = seq.optional(d, AnomalyConfig::decode)?.unwrap_or_default();
        seq.finish(d)?;
        Ok(Self {
            interface_name,
            enabled,
            thresholds,
            anomaly,
        })
    }
}

impl Wire for ProcessWatchConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 3);
        put_string(out, &self.name);
        put_int(out, self.expected_count);
        put_bool(out, self.enabled);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 3, "Invalid ProcessWatchConfig CBOR payload")?;
        let name = seq.field(d, read_string)?;
        let expected_count = seq.field(d, read_int)?;
        let enabled = seq.field(d, read_bool)?;
        seq.finish(d)?;
        Ok(Self {
            name,
            expected_count,
            enabled,
        })
    }
}

impl Wire for LogMonitorConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 7);
        put_string(out, &self.path);
        put_string(out, &self.pattern);
        put_string(out, &self.indicator_name);
        put_string(out, &self.severity);
        put_bool(out, self.enabled);
        put_string(out, &self.source);
        put_string(out, &self.target);
    }

    /// `source` and `target` are elements 6 and 7; older servers send five
    /// elements, which is a file monitor. Older agents read the first five and
    /// skip the rest.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 5, "Invalid LogMonitorConfig CBOR payload")?;
        let path = seq.field(d, read_string)?;
        let pattern = seq.field(d, read_string)?;
        let indicator_name = seq.field(d, read_string)?;
        let severity = seq.field(d, read_string)?;
        let enabled = seq.field(d, read_bool)?;
        let defaults = Self::default();
        let source = seq.optional(d, read_string)?.unwrap_or(defaults.source);
        let target = seq.optional(d, read_string)?.unwrap_or(defaults.target);
        seq.finish(d)?;
        Ok(Self {
            path,
            pattern,
            indicator_name,
            severity,
            enabled,
            source,
            target,
        })
    }
}

impl Wire for LoginMonitorConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 5);
        put_bool(out, self.enabled);
        put_int(out, self.warning_users);
        put_int(out, self.degraded_users);
        put_int(out, self.critical_users);
        put_int(out, self.readings);
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 5, "Invalid LoginMonitorConfig CBOR payload")?;
        let enabled = seq.field(d, read_bool)?;
        let warning_users = seq.field(d, read_int)?;
        let degraded_users = seq.field(d, read_int)?;
        let critical_users = seq.field(d, read_int)?;
        let readings = seq.field(d, read_int)?;
        seq.finish(d)?;
        Ok(Self {
            enabled,
            warning_users,
            degraded_users,
            critical_users,
            readings,
        })
    }
}

impl Wire for CollectorConfig {
    fn encode(&self, out: &mut Vec<u8>) {
        put_array(out, 15);
        self.cpu.encode(out);
        self.memory.encode(out);
        put_int(out, self.cpu_readings);
        put_int(out, self.memory_readings);
        put_int(out, self.disk_readings);
        put_int(out, self.network_readings);
        put_int(out, self.process_readings);
        put_vec(out, &self.disks);
        put_vec(out, &self.networks);
        put_vec(out, &self.processes);
        self.cpu_anomaly.encode(out);
        self.memory_anomaly.encode(out);
        put_int(out, self.stale_after_seconds);
        put_vec(out, &self.logs);
        self.logins.encode(out);
    }

    /// Ten elements are required. The two anomaly configs (elements 11 and 12
    /// together), the staleness setting (13), the log monitors (14) and the
    /// login monitor (15) were appended over time; whatever an older server leaves out keeps its default.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, ProtoError> {
        let mut seq = Seq::open(d, 10, "Invalid CollectorConfig CBOR payload")?;
        let mut c = Self {
            cpu: seq.field(d, PercentThresholds::decode)?,
            memory: seq.field(d, PercentThresholds::decode)?,
            cpu_readings: seq.field(d, read_int)?,
            memory_readings: seq.field(d, read_int)?,
            disk_readings: seq.field(d, read_int)?,
            network_readings: seq.field(d, read_int)?,
            process_readings: seq.field(d, read_int)?,
            disks: seq.field(d, read_vec)?,
            networks: seq.field(d, read_vec)?,
            processes: seq.field(d, read_vec)?,
            ..Self::default()
        };
        // The pair is only read when both are present (C++: size >= 12); a lone
        // eleventh element is skipped, and nothing after it can exist.
        if seq.at_least(d, 2)? {
            c.cpu_anomaly = seq.field(d, AnomalyConfig::decode)?;
            c.memory_anomaly = seq.field(d, AnomalyConfig::decode)?;
            if let Some(stale_after_seconds) = seq.optional(d, read_int)? {
                c.stale_after_seconds = stale_after_seconds;
            }
            if let Some(logs) = seq.optional(d, read_vec)? {
                c.logs = logs;
            }
            if let Some(logins) = seq.optional(d, LoginMonitorConfig::decode)? {
                c.logins = logins;
            }
        }
        seq.finish(d)?;
        Ok(c)
    }
}
