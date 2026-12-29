//! Turns agent metrics into indicator statuses and alerts (port of
//! `server/status_engine.{hpp,cpp}`).
//!
//! The engine keeps per-agent caches (anomaly baselines, stale-value clocks,
//! the maintenance marks) and is used from the server thread only, so its
//! methods take `&mut self`. A store error stops the call and is returned; the
//! C++ let the exception reach the caller, which logged it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Value, json};
use thewatcher::collector_config::{
    AnomalyConfig, CollectorConfig, DiskMonitorConfig, LoginMonitorConfig, NetworkInterfaceConfig, NetworkThresholds,
    PercentThresholds,
};
use thewatcher::metrics::{DiskMetrics, LoginMetrics, NetworkMetrics, SystemMetrics};
use thewatcher::proto;

use crate::alert_pipeline::{AlertPipeline, AlertRequest};
use crate::indicators;
use crate::logins;
use crate::store::{
    AgentRecord, METRICS_WINDOW_LIMIT, MaintenanceWindowRecord, StatusHistoryRow, Store, StoreError, StoreResult,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndicatorStatus {
    Green = 0,
    Grey = 1,
    Yellow = 2,
    Amber = 3,
    Red = 4,
    Blue = 5,
}

pub fn status_to_string(status: IndicatorStatus) -> &'static str {
    match status {
        IndicatorStatus::Green => "green",
        IndicatorStatus::Grey => "grey",
        IndicatorStatus::Yellow => "yellow",
        IndicatorStatus::Amber => "amber",
        IndicatorStatus::Red => "red",
        IndicatorStatus::Blue => "blue",
    }
}

/// An unknown name is Grey; "orange" is the legacy spelling of Amber.
pub fn status_from_string(value: &str) -> IndicatorStatus {
    match value {
        "green" => IndicatorStatus::Green,
        "yellow" => IndicatorStatus::Yellow,
        "amber" | "orange" => IndicatorStatus::Amber,
        "red" => IndicatorStatus::Red,
        "blue" => IndicatorStatus::Blue,
        _ => IndicatorStatus::Grey,
    }
}

/// True when `current` is a more severe problem than `previous` and so should
/// raise an alert. Grey (no data) and Blue (maintenance) carry no severity: a
/// transition TO either never alerts (#55), and a transition FROM either is
/// judged as if there were no previous problem, so Blue->Red alerts (#44) and
/// Grey->Green does not.
pub fn is_worse_status(previous: IndicatorStatus, current: IndicatorStatus) -> bool {
    // Grey and Blue are not severities: never alert on arriving at them.
    if current == IndicatorStatus::Grey || current == IndicatorStatus::Blue {
        return false;
    }
    // Leaving Grey/Blue there is no earlier problem to compare with, so any
    // real problem (Yellow or worse) is a worsening and Green is not.
    if previous == IndicatorStatus::Grey || previous == IndicatorStatus::Blue {
        return current as i32 >= IndicatorStatus::Yellow as i32;
    }
    current as i32 > previous as i32
}

// -- Helpers ------------------------------------------------------------------

/// Received plus sent, in megabits per second. Added as `f64`, so two rates
/// whose sum does not fit in a `u64` give the huge rate they are instead of
/// wrapping to a small one (the C++ wrapped).
pub(crate) fn network_mbps(network: &NetworkMetrics) -> f64 {
    (network.bytes_recv_per_sec as f64 + network.bytes_sent_per_sec as f64) * 8.0 / 1_000_000.0
}

fn disk_label(disk: &DiskMetrics) -> String {
    format!("{} ({})", disk.mount_point, disk.device)
}

/// `std::to_string(double)`: "%f", six decimals.
fn c_to_string(value: f64) -> String {
    if value.is_nan() {
        return if value.is_sign_negative() { "-nan" } else { "nan" }.to_string();
    }
    if value.is_infinite() {
        return if value < 0.0 { "-inf" } else { "inf" }.to_string();
    }
    format!("{value:.6}")
}

fn transition_message(
    indicator: &str,
    previous: IndicatorStatus,
    next: IndicatorStatus,
    value: f64,
    unit: &str,
) -> String {
    format!(
        "{indicator} changed from {} to {} value={}{unit}",
        status_to_string(previous),
        status_to_string(next),
        c_to_string(value)
    )
}

fn disk_config_for<'a>(config: &'a CollectorConfig, disk: &DiskMetrics) -> Option<&'a DiskMonitorConfig> {
    config.disks.iter().find(|item| item.mount_point == disk.mount_point)
}

fn network_config_for<'a>(config: &'a CollectorConfig, network: &NetworkMetrics) -> Option<&'a NetworkInterfaceConfig> {
    config
        .networks
        .iter()
        .find(|item| item.interface_name == network.interface_name)
}

/// True when `name` is `prefix` followed only by digits (lo, lo0, enc0).
fn is_numbered_device(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
}

/// True for interfaces that are not real links: loopback and pseudo devices
/// (BSD lo0/pflog0/pfsync0/enc0, Windows loopback and tunnel pseudo
/// adapters). The agent's is_loopback flag is authoritative; the name
/// patterns catch pseudo devices the agent cannot flag and older agents.
fn is_loopback_or_pseudo_interface(network: &NetworkMetrics) -> bool {
    if network.is_loopback {
        return true;
    }

    let name = network.interface_name.to_ascii_lowercase();
    if ["lo", "pflog", "pfsync", "enc", "ipfw"]
        .iter()
        .any(|prefix| is_numbered_device(&name, prefix))
    {
        return true;
    }
    ["loopback", "pseudo-interface", "isatap", "teredo", "6to4"]
        .iter()
        .any(|fragment| name.contains(fragment))
}

/// With no explicit network configuration only real, connected interfaces
/// are evaluated: a down interface (disconnected Wi-Fi/VPN, unused NIC) is
/// ignored unless the operator configures it by name.
fn should_monitor_default_network(network: &NetworkMetrics) -> bool {
    network.is_up && !is_loopback_or_pseudo_interface(network)
}

/// Whether the configuration watches the disk: every disk, until it names some.
pub(crate) fn is_disk_monitored(config: &CollectorConfig, disk: &DiskMetrics) -> bool {
    disk_config_for(config, disk).map_or(config.disks.is_empty(), |item| item.enabled)
}

/// Whether the configuration watches the interface: every connected real one,
/// until it names some.
pub(crate) fn is_network_monitored(config: &CollectorConfig, network: &NetworkMetrics) -> bool {
    network_config_for(config, network).map_or(
        config.networks.is_empty() && should_monitor_default_network(network),
        |item| item.enabled,
    )
}

fn classify_percent(value: f64, thresholds: &PercentThresholds) -> IndicatorStatus {
    if !value.is_finite() {
        return IndicatorStatus::Grey;
    }
    if value >= thresholds.critical_percent {
        IndicatorStatus::Red
    } else if value >= thresholds.degraded_percent {
        IndicatorStatus::Amber
    } else if value >= thresholds.warning_percent {
        IndicatorStatus::Yellow
    } else {
        IndicatorStatus::Green
    }
}

fn classify_network_mbps(value: f64, thresholds: &NetworkThresholds) -> IndicatorStatus {
    if !value.is_finite() {
        return IndicatorStatus::Grey;
    }
    if value >= thresholds.critical_mbps {
        IndicatorStatus::Red
    } else if value >= thresholds.degraded_mbps {
        IndicatorStatus::Amber
    } else if value >= thresholds.warning_mbps {
        IndicatorStatus::Yellow
    } else {
        IndicatorStatus::Green
    }
}

/// Red after `readings_to_red` missing readings, Amber from two thirds of the
/// way (rounded up, at least 2). Worked out in `i64`, so a configured count
/// near `i32::MAX` cannot overflow.
fn process_status_for_count(missing_count: i32, readings_to_red: i32) -> IndicatorStatus {
    let missing_count = i64::from(missing_count);
    let red_after = i64::from(readings_to_red.max(1));
    if missing_count >= red_after {
        IndicatorStatus::Red
    } else if missing_count >= 2.max((red_after * 2 + 2) / 3) {
        IndicatorStatus::Amber
    } else {
        IndicatorStatus::Yellow
    }
}

/// How long a computed baseline mean is reused: 5 minutes.
const BASELINE_CACHE_TTL_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Copy)]
struct BaselineCacheEntry {
    mean: f64,
    computed_at: i64,
}

impl Default for BaselineCacheEntry {
    fn default() -> Self {
        Self {
            mean: -1.0,
            computed_at: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct StalenessEntry {
    last_value: f64,
    /// Timestamp when this value was first observed.
    value_since_ms: i64,
}

/// One numeric indicator's reading, as `evaluate_metrics` hands it on.
struct Reading<'a> {
    indicator: &'a str,
    /// The threshold classification before confirmation.
    raw: IndicatorStatus,
    value: f64,
    required_readings: i32,
    anomaly: &'a AnomalyConfig,
    /// Anomaly and stale checks are skipped for an interface that is down.
    check_anomaly_and_stale: bool,
    message_label: &'a str,
    unit: &'a str,
}

/// What the engine knows of one user logged in to a host.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct KnownLogin {
    /// Consecutive readings the user was logged in for, up to the announcement.
    readings: i32,
    /// The login lasted as long as the monitor asks, and any alert that called
    /// for is stored. It holds until the user is gone, also when the monitor
    /// is changed to ask for more readings.
    announced: bool,
}

impl KnownLogin {
    fn counts(self, required_readings: i32) -> bool {
        self.announced || self.readings >= required_readings
    }
}

/// user -> their login.
type KnownLogins = BTreeMap<String, KnownLogin>;

fn known_logins_to_json(known: &KnownLogins) -> String {
    let users = known.iter().map(|(user, login)| {
        let state = json!({ "readings": login.readings, "announced": login.announced });
        (user.clone(), state)
    });
    Value::Object(users.collect()).to_string()
}

/// `None` for text that [`known_logins_to_json`] did not write.
fn known_logins_from_json(text: &str) -> Option<KnownLogins> {
    let Ok(Value::Object(users)) = serde_json::from_str(text) else {
        return None;
    };
    users
        .into_iter()
        .map(|(user, state)| {
            let login = KnownLogin {
                readings: i32::try_from(state["readings"].as_i64()?).ok()?,
                announced: state["announced"].as_bool()?,
            };
            Some((user, login))
        })
        .collect()
}

/// What one [`StatusEngine::reconcile_maintenance`] pass did.
#[derive(Debug, Default)]
pub struct MaintenancePass {
    /// Agents the pass took out of maintenance.
    pub ended: Vec<String>,
    /// Agents whose step failed, with the error. The next pass retries them.
    pub failed: Vec<(String, StoreError)>,
}

pub struct StatusEngine {
    store: Arc<dyn Store>,
    pipeline: Arc<AlertPipeline>,
    /// Agents whose indicators were already marked Blue for the current maintenance.
    maintenance_marked: HashSet<String>,
    /// agent_id -> indicator -> state. Nested so one agent's state can be
    /// dropped cheaply when it is deleted or leaves maintenance.
    baseline_cache: HashMap<String, HashMap<String, BaselineCacheEntry>>,
    staleness_cache: HashMap<String, HashMap<String, StalenessEntry>>,
    /// agent_id -> what the store holds for it. See
    /// [`save_known_logins`](Self::save_known_logins).
    known_logins: HashMap<String, KnownLogins>,
}

impl StatusEngine {
    /// Alerts are stored but send no webhook.
    pub fn new(store: Arc<dyn Store>) -> Self {
        let pipeline = Arc::new(AlertPipeline::new(Arc::clone(&store)));
        Self::with_pipeline(store, pipeline)
    }

    /// Alerts go through `pipeline`, which applies maintenance, silences and webhooks.
    pub fn with_pipeline(store: Arc<dyn Store>, pipeline: Arc<AlertPipeline>) -> Self {
        Self {
            store,
            pipeline,
            maintenance_marked: HashSet::new(),
            baseline_cache: HashMap::new(),
            staleness_cache: HashMap::new(),
            known_logins: HashMap::new(),
        }
    }

    pub fn evaluate_metrics(&mut self, agent_id: &str, metrics: &SystemMetrics, timestamp_ms: i64) -> StoreResult<()> {
        let agent = self.store.get_agent(agent_id)?;
        if agent.as_ref().is_some_and(|agent| agent.maintenance) {
            log::debug!("Skipping status evaluation during maintenance agent_id={agent_id}");
            return Ok(());
        }

        let config = agent.map(|agent| agent.collector_config).unwrap_or_default();
        let stale_after = config.stale_after_seconds;

        self.evaluate_numeric(
            agent_id,
            &Reading {
                indicator: indicators::CPU,
                raw: classify_percent(metrics.cpu.usage_percent, &config.cpu),
                value: metrics.cpu.usage_percent,
                required_readings: config.cpu_readings,
                anomaly: &config.cpu_anomaly,
                check_anomaly_and_stale: true,
                message_label: indicators::CPU,
                unit: "%",
            },
            stale_after,
            timestamp_ms,
        )?;

        self.evaluate_numeric(
            agent_id,
            &Reading {
                indicator: indicators::MEMORY,
                raw: classify_percent(metrics.memory.usage_percent, &config.memory),
                value: metrics.memory.usage_percent,
                required_readings: config.memory_readings,
                anomaly: &config.memory_anomaly,
                check_anomaly_and_stale: true,
                message_label: indicators::MEMORY,
                unit: "%",
            },
            stale_after,
            timestamp_ms,
        )?;

        for disk in &metrics.disks {
            if !is_disk_monitored(&config, disk) {
                continue;
            }

            let disk_config = disk_config_for(&config, disk);
            let thresholds = disk_config.map(|item| item.thresholds.clone()).unwrap_or_default();
            let no_anomaly = AnomalyConfig::default();
            let anomaly = disk_config.map_or(&no_anomaly, |item| &item.anomaly);
            let indicator = indicators::make(indicators::DISK, &disk.mount_point);
            let label = format!("disk {}", disk_label(disk));
            self.evaluate_numeric(
                agent_id,
                &Reading {
                    indicator: &indicator,
                    raw: classify_percent(disk.usage_percent, &thresholds),
                    value: disk.usage_percent,
                    required_readings: config.disk_readings,
                    anomaly,
                    check_anomaly_and_stale: true,
                    message_label: &label,
                    unit: "%",
                },
                stale_after,
                timestamp_ms,
            )?;
        }

        for network in &metrics.networks {
            if !is_network_monitored(&config, network) {
                continue;
            }

            let network_config = network_config_for(&config, network);
            let thresholds = network_config.map(|item| item.thresholds.clone()).unwrap_or_default();
            let no_anomaly = AnomalyConfig::default();
            let anomaly = network_config.map_or(&no_anomaly, |item| &item.anomaly);
            let value = network_mbps(network);
            let mut raw = classify_network_mbps(value, &thresholds);
            if !network.is_up {
                raw = IndicatorStatus::Red;
            }

            let indicator = indicators::make(indicators::NETWORK, &network.interface_name);
            let label = format!("network {}", network.interface_name);
            self.evaluate_numeric(
                agent_id,
                &Reading {
                    indicator: &indicator,
                    raw,
                    value,
                    required_readings: config.network_readings,
                    anomaly,
                    check_anomaly_and_stale: network.is_up,
                    message_label: &label,
                    unit: "Mbps",
                },
                stale_after,
                timestamp_ms,
            )?;
        }

        for watch in &config.processes {
            if !watch.enabled || watch.name.is_empty() {
                continue;
            }

            let seen = metrics
                .top_processes
                .iter()
                .filter(|process| process.name == watch.name)
                .count();
            let seen = i32::try_from(seen).unwrap_or(i32::MAX);

            let indicator = indicators::make(indicators::PROCESS, &watch.name);
            let mut next = IndicatorStatus::Green;
            if seen < watch.expected_count {
                let pending = self.store.get_pending_status(agent_id, &indicator)?;
                let missing_count = match pending {
                    // Saturates: a stored count at i32::MAX stays there.
                    Some(pending) if pending.target_status == "missing" => pending.count.saturating_add(1),
                    _ => 1,
                };
                self.store
                    .set_pending_status(agent_id, &indicator, "missing", missing_count)?;
                next = process_status_for_count(missing_count, config.process_readings);
            } else {
                self.store.clear_pending_status(agent_id, &indicator)?;
            }

            let message = format!("process {} expected={} found={seen}", watch.name, watch.expected_count);
            self.record_transition(agent_id, &indicator, next, &message, timestamp_ms)?;
        }

        self.evaluate_logins(agent_id, &metrics.logins, &config.logins, timestamp_ms)
    }

    /// The logged-in users indicator, and its alerts. A login counts once it
    /// lasted `config.readings` readings, each user's by itself, so the status
    /// needs no confirmation of its own. A worsening alerts like any other and
    /// names everyone who counts. Another user logging in while the light is
    /// already on changes no status, so that raises an alert of its own,
    /// naming them.
    fn evaluate_logins(
        &mut self,
        agent_id: &str,
        logins: &LoginMetrics,
        config: &LoginMonitorConfig,
        timestamp_ms: i64,
    ) -> StoreResult<()> {
        if !config.enabled {
            // Turned on again it starts afresh, whoever is logged in by then.
            return self.save_known_logins(agent_id, KnownLogins::new());
        }
        if !logins.available {
            self.save_known_logins(agent_id, KnownLogins::new())?;
            // An agent that never reported logins has no such indicator.
            if self
                .store
                .latest_status_for_indicator(agent_id, indicators::LOGINS)?
                .is_some()
            {
                let message = "the agent cannot tell who is logged in";
                self.record_transition(
                    agent_id,
                    indicators::LOGINS,
                    IndicatorStatus::Grey,
                    message,
                    timestamp_ms,
                )?;
            }
            return Ok(());
        }

        // Stored before anything is raised: when storing an alert fails, its
        // users are still not announced, and the next reading raises it, also
        // after a restart.
        let before = self.known_logins(agent_id)?;
        let mut known = KnownLogins::new();
        for user in logins.users() {
            let mut login = before.get(user).copied().unwrap_or_default();
            if !login.announced {
                login.readings = login.readings.saturating_add(1);
            }
            known.insert(user.to_string(), login);
        }
        self.save_known_logins(agent_id, known.clone())?;
        let confirmed = LoginMetrics {
            available: true,
            sessions: logins
                .sessions
                .iter()
                .filter(|session| {
                    known
                        .get(&session.username)
                        .is_some_and(|login| login.counts(config.readings))
                })
                .cloned()
                .collect(),
        };
        let users = confirmed.users();
        let new_users: Vec<&str> = users
            .iter()
            .copied()
            .filter(|user| known.get(*user).is_some_and(|login| !login.announced))
            .collect();

        let previous = self
            .store
            .latest_status_for_indicator(agent_id, indicators::LOGINS)?
            .map_or(IndicatorStatus::Grey, |row| status_from_string(&row.new_status));
        let next = logins::classify(users.len(), config);
        // A light that is off can still have logins to count: they are named too.
        let message = logins::describe(if next == IndicatorStatus::Green {
            logins
        } else {
            &confirmed
        });
        self.record_transition(agent_id, indicators::LOGINS, next, &message, timestamp_ms)?;

        if next != IndicatorStatus::Green && !is_worse_status(previous, next) && !new_users.is_empty() {
            let status = status_to_string(next).to_string();
            self.pipeline.raise(&AlertRequest {
                agent_id: agent_id.to_string(),
                indicator: indicators::LOGINS.to_string(),
                old_status: status.clone(),
                new_status: status,
                message: logins::describe_new(&confirmed, &new_users),
                created_at: timestamp_ms,
                deduplicate: false,
                single_open_heartbeat: false,
            })?;
        }
        for login in known.values_mut() {
            login.announced = login.counts(config.readings);
        }
        self.save_known_logins(agent_id, known)
    }

    /// Who was logged in to the host at its last reading, from the store the
    /// first time.
    fn known_logins(&mut self, agent_id: &str) -> StoreResult<KnownLogins> {
        if let Some(known) = self.known_logins.get(agent_id) {
            return Ok(known.clone());
        }
        let row = self.store.get_pending_status(agent_id, indicators::LOGINS)?;
        let known = row.map_or_else(KnownLogins::new, |row| {
            known_logins_from_json(&row.target_status).unwrap_or_else(|| {
                log::warn!("Stored logins cannot be read; counting them afresh agent_id={agent_id}");
                KnownLogins::new()
            })
        });
        self.known_logins.insert(agent_id.to_string(), known.clone());
        Ok(known)
    }

    /// Keeps `known` for the next reading, in the store too, so that a restart
    /// neither repeats an alert nor loses one that could not be stored. It is
    /// the logins indicator's pending status, as JSON. Written only when it
    /// changes, which is when someone comes, is counted or goes.
    fn save_known_logins(&mut self, agent_id: &str, known: KnownLogins) -> StoreResult<()> {
        if self.known_logins(agent_id)? == known {
            return Ok(());
        }
        if known.is_empty() {
            self.store.clear_pending_status(agent_id, indicators::LOGINS)?;
        } else {
            let state = known_logins_to_json(&known);
            self.store.set_pending_status(agent_id, indicators::LOGINS, &state, 0)?;
        }
        self.known_logins.insert(agent_id.to_string(), known);
        Ok(())
    }

    /// The common path of cpu, memory, disks and interfaces: confirm the raw
    /// classification over consecutive readings, apply anomaly and stale
    /// detection, record the transition.
    fn evaluate_numeric(
        &mut self,
        agent_id: &str,
        reading: &Reading<'_>,
        stale_after_seconds: i32,
        timestamp_ms: i64,
    ) -> StoreResult<()> {
        let previous_row = self.store.latest_status_for_indicator(agent_id, reading.indicator)?;
        let previous = previous_row.map_or(IndicatorStatus::Grey, |row| status_from_string(&row.new_status));
        let (confirmed, clear_pending_once_recorded) = self.confirm_numeric_status(
            agent_id,
            reading.indicator,
            previous,
            reading.raw,
            reading.required_readings,
        )?;
        let next = if reading.check_anomaly_and_stale {
            let anomaly = self.maybe_anomaly_status(
                confirmed,
                agent_id,
                reading.indicator,
                reading.value,
                reading.anomaly,
                timestamp_ms,
            )?;
            self.maybe_stale_status(
                anomaly,
                agent_id,
                reading.indicator,
                reading.value,
                stale_after_seconds,
                timestamp_ms,
            )
        } else {
            confirmed
        };
        let message = transition_message(reading.message_label, previous, next, reading.value, reading.unit);
        self.record_transition(agent_id, reading.indicator, next, &message, timestamp_ms)?;
        if clear_pending_once_recorded {
            self.store.clear_pending_status(agent_id, reading.indicator)?;
        }
        Ok(())
    }

    /// The flag and the clearing of active alerts are one store transaction,
    /// so a failure there changes nothing and the caller can retry. Marking
    /// the indicators Blue comes after; if it fails, the agent is in
    /// maintenance but not yet marked, and the next
    /// [`reconcile_maintenance`](Self::reconcile_maintenance) marks it.
    pub fn enter_maintenance(&mut self, agent_id: &str, reason: &str, until_ms: i64, now_ms: i64) -> StoreResult<()> {
        self.store.enter_agent_maintenance(agent_id, reason, until_ms, now_ms)?;
        self.mark_indicators_blue(agent_id, now_ms)?;
        self.maintenance_marked.insert(agent_id.to_string());
        // Readings frozen during maintenance must not look stale afterwards.
        self.forget_agent_state(agent_id);
        Ok(())
    }

    /// Applies an agent's acknowledged PAUSE command. An agent already in
    /// maintenance (set through the API) keeps its reason and expiry; otherwise
    /// it enters open-ended maintenance with the reason "command".
    pub fn pause_agent(&mut self, agent_id: &str, now_ms: i64) -> StoreResult<()> {
        match self.store.get_agent(agent_id)? {
            Some(agent) if agent.maintenance => {
                self.enter_maintenance(agent_id, &agent.maintenance_reason, agent.maintenance_until, now_ms)
            }
            _ => self.enter_maintenance(agent_id, "command", 0, now_ms),
        }
    }

    /// Drops the stale-value clocks, baselines and known logins of one agent.
    fn forget_agent_state(&mut self, agent_id: &str) {
        self.baseline_cache.remove(agent_id);
        self.staleness_cache.remove(agent_id);
        self.known_logins.remove(agent_id);
    }

    /// Number of agents with cached state (for tests and diagnostics).
    pub fn tracked_agent_count(&self) -> usize {
        let ids: HashSet<&String> = self.baseline_cache.keys().chain(self.staleness_cache.keys()).collect();
        ids.len()
    }

    /// Indicators stay Blue until the next evaluation replaces them. Blue carries no
    /// severity (see [`is_worse_status`]), so the first real reading after maintenance
    /// alerts normally.
    pub fn exit_maintenance(&mut self, agent_id: &str) -> StoreResult<()> {
        self.store.set_agent_maintenance(agent_id, false, "", 0)?;
        self.maintenance_marked.remove(agent_id);
        self.forget_agent_state(agent_id);
        Ok(())
    }

    /// Records Blue for cpu, memory and every indicator the agent already has.
    fn mark_indicators_blue(&mut self, agent_id: &str, now_ms: i64) -> StoreResult<()> {
        // cpu and memory are always evaluated; the rest are the indicators the
        // agent really has (disk:<mount>, network:<iface>, process:<name>, ...).
        let mut names = vec!["cpu".to_string(), "memory".to_string()];
        for row in self.store.latest_status_per_indicator(agent_id)? {
            if !names.contains(&row.indicator) {
                names.push(row.indicator);
            }
        }
        for indicator in &names {
            self.record_transition(agent_id, indicator, IndicatorStatus::Blue, "maintenance mode", now_ms)?;
        }
        Ok(())
    }

    /// The one maintenance state machine (#44, #45). Called from the server's
    /// periodic maintenance tick for every approved agent:
    ///  - timed manual maintenance whose until time has passed ends,
    ///  - an agent covered by an active maintenance window enters maintenance
    ///    (reason "mw:<window reason>"), and one whose window is over leaves it,
    ///  - an agent whose maintenance flag was set elsewhere (the API) gets its
    ///    indicators marked Blue.
    ///
    /// Manual and scheduled maintenance both go through
    /// `enter_maintenance` / `exit_maintenance`. Each agent's step is its own:
    /// one that fails is reported in [`MaintenancePass::failed`] and retried
    /// on the next pass, and the others go on. The pass reports the agents it
    /// took out of maintenance (timed maintenance that expired with no window
    /// to take over, or a window that ended), including one whose step failed
    /// after its exit was stored. The agent may have been paused while in
    /// it, so the caller sends each RESUME. An error is returned only when
    /// the windows or agents cannot be read.
    pub fn reconcile_maintenance(&mut self, now_ms: i64) -> StoreResult<MaintenancePass> {
        let mut pass = MaintenancePass::default();
        let active_windows = self.store.active_maintenance_windows(now_ms)?;
        let agents = self.store.list_approved_agents()?;

        // Drop engine state of agents that were deleted or are no longer approved.
        let known: HashSet<&str> = agents.iter().map(|agent| agent.agent_id.as_str()).collect();
        self.maintenance_marked.retain(|id| known.contains(id.as_str()));
        self.baseline_cache.retain(|id, _| known.contains(id.as_str()));
        self.staleness_cache.retain(|id, _| known.contains(id.as_str()));
        self.known_logins.retain(|id, _| known.contains(id.as_str()));

        for agent in agents {
            let agent_id = agent.agent_id.clone();
            if let Err(error) = self.reconcile_agent_maintenance(agent, &active_windows, now_ms, &mut pass.ended) {
                pass.failed.push((agent_id, error));
            }
        }
        Ok(pass)
    }

    /// One agent's step of [`reconcile_maintenance`](Self::reconcile_maintenance).
    /// An exit is pushed to `ended` as soon as it is stored, so a later
    /// failure in the step does not lose it.
    fn reconcile_agent_maintenance(
        &mut self,
        mut agent: AgentRecord,
        active_windows: &[MaintenanceWindowRecord],
        now_ms: i64,
        ended: &mut Vec<String>,
    ) -> StoreResult<()> {
        // A '*' window covers every agent of its own tenant only (ADR-0018).
        let window: Option<&MaintenanceWindowRecord> = active_windows.iter().find(|candidate| {
            candidate.tenant_id == agent.tenant_id
                && (candidate.agent_id == "*" || candidate.agent_id == agent.agent_id)
        });

        // #45: timed manual maintenance ends when its until time passes. The
        // step carries on so an active window takes over without a gap.
        let expired = agent.maintenance && agent.maintenance_until > 0 && now_ms >= agent.maintenance_until;
        if expired {
            self.exit_maintenance(&agent.agent_id)?;
            log::info!("Timed maintenance expired agent_id={}", agent.agent_id);
            agent.maintenance = false;
            agent.maintenance_reason.clear();
            agent.maintenance_until = 0;
            if window.is_none() {
                ended.push(agent.agent_id.clone());
            }
        }

        if let (Some(window), false) = (window, agent.maintenance) {
            self.enter_maintenance(&agent.agent_id, &format!("mw:{}", window.reason), 0, now_ms)?;
            log::info!(
                "Scheduled maintenance started agent_id={} reason={}",
                agent.agent_id,
                window.reason
            );
        } else if window.is_none() && agent.maintenance && agent.maintenance_reason.starts_with("mw:") {
            // Only maintenance started by a window (prefix "mw:") ends with it.
            self.exit_maintenance(&agent.agent_id)?;
            log::info!("Scheduled maintenance ended agent_id={}", agent.agent_id);
            ended.push(agent.agent_id.clone());
        } else if agent.maintenance && !self.maintenance_marked.contains(&agent.agent_id) {
            // Maintenance set outside the engine (API, restart), or entered
            // here with the marking failed: mark indicators once. The agent
            // counts as marked only when that worked, so a failure is
            // retried on the next pass.
            self.mark_indicators_blue(&agent.agent_id, now_ms)?;
            self.maintenance_marked.insert(agent.agent_id.clone());
        } else if !agent.maintenance {
            self.maintenance_marked.remove(&agent.agent_id);
        }
        Ok(())
    }

    /// The status the readings so far confirm, and whether the caller must
    /// clear the pending count once that status is recorded. A worsening
    /// confirmed by the count keeps its pending row until then: if recording
    /// the transition fails, the next reading confirms it again at once
    /// instead of counting from one.
    fn confirm_numeric_status(
        &self,
        agent_id: &str,
        indicator: &str,
        previous: IndicatorStatus,
        raw: IndicatorStatus,
        required_readings: i32,
    ) -> StoreResult<(IndicatorStatus, bool)> {
        let required = required_readings.max(1);
        if raw == IndicatorStatus::Green || raw == IndicatorStatus::Grey || !is_worse_status(previous, raw) {
            self.store.clear_pending_status(agent_id, indicator)?;
            return Ok((raw, false));
        }

        // Every reading worse than `previous` counts towards one confirmation,
        // whatever its level: readings that alternate between Amber and Red
        // are still consecutive bad readings. The run confirms the least
        // severe level it saw, the one every reading in it reached.
        let pending = self.store.get_pending_status(agent_id, indicator)?;
        let (count, confirmed) = match pending {
            Some(pending) => {
                let pending_target = status_from_string(&pending.target_status);
                if is_worse_status(previous, pending_target) {
                    let least = if (pending_target as i32) < (raw as i32) {
                        pending_target
                    } else {
                        raw
                    };
                    // Saturates: a stored count at i32::MAX stays there.
                    (pending.count.saturating_add(1), least)
                } else {
                    (1, raw)
                }
            }
            None => (1, raw),
        };
        let target = status_to_string(confirmed);
        // Stored before the status is confirmed too: if recording the
        // transition fails, the next reading must go on from this run's level,
        // not from an older, more severe target the run has since left.
        self.store.set_pending_status(agent_id, indicator, target, count)?;
        if count < required {
            log::debug!(
                "Pending status confirmation agent_id={agent_id} indicator={indicator} target={target} count={count} required={required}"
            );
            // Grey/Blue carry no state worth keeping while the reading is unconfirmed.
            return Ok((
                if previous == IndicatorStatus::Grey || previous == IndicatorStatus::Blue {
                    IndicatorStatus::Green
                } else {
                    previous
                },
                false,
            ));
        }

        Ok((confirmed, true))
    }

    fn compute_metric_mean(
        store: &dyn Store,
        agent_id: &str,
        indicator: &str,
        baseline_hours: i32,
        now_ms: i64,
    ) -> StoreResult<f64> {
        let since_ms = now_ms - i64::from(baseline_hours) * 3_600_000;
        let rows = store.get_metrics_in_window(agent_id, since_ms, now_ms, METRICS_WINDOW_LIMIT)?;

        if rows.len() < 10 {
            return Ok(-1.0);
        }

        let disk_mount = indicator.strip_prefix("disk:");
        let network_interface = indicator.strip_prefix("network:");

        let mut sum = 0.0;
        let mut count = 0;
        for row in &rows {
            // Skip corrupt rows.
            let Ok(metrics) = proto::unpack::<SystemMetrics>(&row.metrics_cbor) else {
                continue;
            };
            let mut value = -1.0;
            if indicator == "cpu" {
                value = metrics.cpu.usage_percent;
            } else if indicator == "memory" {
                value = metrics.memory.usage_percent;
            } else if let Some(mount) = disk_mount {
                if let Some(disk) = metrics.disks.iter().find(|disk| disk.mount_point == mount) {
                    value = disk.usage_percent;
                }
            } else if let Some(interface) = network_interface
                && let Some(network) = metrics.networks.iter().find(|net| net.interface_name == interface)
            {
                value = network_mbps(network);
            }
            if value >= 0.0 && value.is_finite() {
                sum += value;
                count += 1;
            }
        }

        Ok(if count >= 10 { sum / f64::from(count) } else { -1.0 })
    }

    fn maybe_anomaly_status(
        &mut self,
        threshold_status: IndicatorStatus,
        agent_id: &str,
        indicator: &str,
        current_value: f64,
        anomaly_cfg: &AnomalyConfig,
        now_ms: i64,
    ) -> StoreResult<IndicatorStatus> {
        if anomaly_cfg.multiplier <= 0.0 || !current_value.is_finite() || current_value < 0.0 {
            return Ok(threshold_status);
        }

        let entry = self
            .baseline_cache
            .entry(agent_id.to_string())
            .or_default()
            .entry(indicator.to_string())
            .or_default();
        if now_ms - entry.computed_at >= BASELINE_CACHE_TTL_MS {
            let mean = Self::compute_metric_mean(
                self.store.as_ref(),
                agent_id,
                indicator,
                anomaly_cfg.baseline_window_hours,
                now_ms,
            )?;
            entry.mean = mean;
            entry.computed_at = now_ms;
        }
        let mean = entry.mean;

        if mean <= 0.0 {
            return Ok(threshold_status);
        }

        if current_value >= mean * anomaly_cfg.multiplier {
            log::debug!(
                "Anomaly detected agent_id={agent_id} indicator={indicator} value={current_value:.2} mean={mean:.2} multiplier={:.2}",
                anomaly_cfg.multiplier
            );
            // Upgrade at least to Yellow; don't downgrade if threshold already says worse
            if (threshold_status as i32) < IndicatorStatus::Yellow as i32 {
                return Ok(IndicatorStatus::Yellow);
            }
        }

        Ok(threshold_status)
    }

    fn maybe_stale_status(
        &mut self,
        threshold_status: IndicatorStatus,
        agent_id: &str,
        indicator: &str,
        current_value: f64,
        stale_after_seconds: i32,
        now_ms: i64,
    ) -> IndicatorStatus {
        if stale_after_seconds <= 0 || !current_value.is_finite() {
            return threshold_status;
        }

        let entry = self
            .staleness_cache
            .entry(agent_id.to_string())
            .or_default()
            .entry(indicator.to_string())
            .or_default();

        const EPSILON: f64 = 0.01;
        if entry.value_since_ms == 0 || (current_value - entry.last_value).abs() > EPSILON {
            entry.last_value = current_value;
            entry.value_since_ms = now_ms;
            return threshold_status;
        }

        let stale_ms = now_ms - entry.value_since_ms;
        if stale_ms >= i64::from(stale_after_seconds) * 1000 {
            log::debug!(
                "Stale metric agent_id={agent_id} indicator={indicator} unchanged_seconds={}",
                stale_ms / 1000
            );
            if (threshold_status as i32) < IndicatorStatus::Yellow as i32 {
                return IndicatorStatus::Yellow;
            }
        }

        threshold_status
    }

    fn record_transition(
        &self,
        agent_id: &str,
        indicator: &str,
        next: IndicatorStatus,
        message: &str,
        timestamp_ms: i64,
    ) -> StoreResult<()> {
        let previous_row = self.store.latest_status_for_indicator(agent_id, indicator)?;
        let previous = previous_row
            .as_ref()
            .map_or(IndicatorStatus::Grey, |row| status_from_string(&row.new_status));
        if previous_row.is_some() && previous == next {
            return Ok(());
        }

        let final_message = if message.is_empty() {
            format!("{indicator} initial status {}", status_to_string(next))
        } else {
            message.to_string()
        };
        let history = StatusHistoryRow {
            id: 0,
            agent_id: agent_id.to_string(),
            indicator: indicator.to_string(),
            old_status: status_to_string(previous).to_string(),
            new_status: status_to_string(next).to_string(),
            message: final_message.clone(),
            created_at: timestamp_ms,
        };

        // No history reads as Grey, so a first status that is already a
        // problem (a new agent's full disk, a watched process already down)
        // is a worsening and alerts like any other.
        if is_worse_status(previous, next) {
            // Maintenance, silences, runbook and webhook are applied by the
            // pipeline, which stores the history row with the alert: if the
            // alert cannot be stored, neither is the transition, and the next
            // reading raises it again.
            self.pipeline.raise_for_transition(
                &history,
                &AlertRequest {
                    agent_id: agent_id.to_string(),
                    indicator: indicator.to_string(),
                    old_status: status_to_string(previous).to_string(),
                    new_status: status_to_string(next).to_string(),
                    message: final_message,
                    created_at: timestamp_ms,
                    deduplicate: false,
                    single_open_heartbeat: false,
                },
            )?;
        } else {
            self.store.insert_status_history(&history)?;
        }
        Ok(())
    }
}
