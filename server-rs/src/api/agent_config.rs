//! Validation and versioning of an agent's configuration, shared by the agent
//! and settings routes (`validate_*`, `apply_threshold_payload` and
//! `agent_config_revision` of `server/api.cpp`; its `mask_webhook_url` is in
//! [`crate::webhook`], where the logging code can use it too).

use serde_json::{Value, json};
use thewatcher::collector_config::{
    CollectorConfig, LogMonitorConfig, LogSource, LoginMonitorConfig, NetworkThresholds, PercentThresholds,
};
use thewatcher::log_target::check_log_target;

use crate::json::{self, ToJson};
use crate::sodium;
use crate::store::AgentRecord;
use crate::validation::{self, limits};

use super::error::ApiError;

fn invalid(message: String) -> ApiError {
    ApiError::BadRequest(message)
}

pub fn validate_thresholds(warning: f64, degraded: f64, critical: f64, indicator: &str) -> Result<(), ApiError> {
    if !warning.is_finite() || !degraded.is_finite() || !critical.is_finite() {
        return Err(invalid(format!("{indicator} thresholds must be finite numbers")));
    }
    if warning <= 0.0 || degraded <= 0.0 || critical <= 0.0 {
        return Err(invalid(format!("{indicator} thresholds must be greater than zero")));
    }
    if !(warning < degraded && degraded < critical) {
        return Err(invalid(format!(
            "{indicator} thresholds must be ordered warning < degraded < critical"
        )));
    }
    Ok(())
}

pub fn validate_percent_thresholds(thresholds: &PercentThresholds, label: &str) -> Result<(), ApiError> {
    validate_thresholds(
        thresholds.warning_percent,
        thresholds.degraded_percent,
        thresholds.critical_percent,
        label,
    )?;
    if thresholds.critical_percent > 100.0 {
        return Err(invalid(format!(
            "{label} critical threshold must be less than or equal to 100"
        )));
    }
    Ok(())
}

pub fn validate_network_thresholds(thresholds: &NetworkThresholds, label: &str) -> Result<(), ApiError> {
    validate_thresholds(
        thresholds.warning_mbps,
        thresholds.degraded_mbps,
        thresholds.critical_mbps,
        label,
    )
}

/// The login monitor's user limits: 0 turns a status off, and those that are
/// on must be ordered warning < degraded < critical.
fn validate_login_monitor(logins: &LoginMonitorConfig) -> Result<(), ApiError> {
    let user_limits = [logins.warning_users, logins.degraded_users, logins.critical_users];
    if user_limits
        .iter()
        .any(|limit| !(0..=limits::MAX_LOGIN_USERS).contains(limit))
    {
        return Err(invalid(format!(
            "logins user limits must be between 0 and {}",
            limits::MAX_LOGIN_USERS
        )));
    }
    let on: Vec<i32> = user_limits.into_iter().filter(|limit| *limit > 0).collect();
    if !on.is_sorted_by(|a, b| a < b) {
        return Err(invalid(
            "logins user limits must be ordered warning < degraded < critical".to_string(),
        ));
    }
    Ok(())
}

/// Rejects an invalid collector config with a 400. Checks thresholds, reading
/// counts and required names. SEC-10: log monitors need a known source; a
/// file monitor a path (<= 4096 chars) and no target, a journal or Event Log
/// monitor a valid unit or channel name in target and no path; and every
/// monitor a pattern (<= 256), an indicator name (<= 64) and a severity of
/// yellow, amber or red.
///
/// A log monitor identical to one in `stored_logs` (the agent's saved config),
/// each saved monitor matched once, is not checked again: it is admitted already, and a check this release
/// added (a pattern refused by the ReDoS check, a built-in indicator name)
/// must not block a save of unrelated settings, nor an operator who may not
/// edit log monitors at all. The agent refuses such a pattern itself.
pub fn validate_collector_config(config: &CollectorConfig, stored_logs: &[LogMonitorConfig]) -> Result<(), ApiError> {
    validate_percent_thresholds(&config.cpu, "cpu")?;
    validate_percent_thresholds(&config.memory, "memory")?;
    for readings in [
        config.cpu_readings,
        config.memory_readings,
        config.disk_readings,
        config.network_readings,
        config.process_readings,
        config.logins.readings,
    ] {
        if readings <= 0 || readings > limits::MAX_READINGS {
            return Err(invalid(format!(
                "collector readings must be between 1 and {}",
                limits::MAX_READINGS
            )));
        }
    }
    validate_login_monitor(&config.logins)?;
    let count = |field: &str, len: usize| {
        validation::require_valid(validation::check_count(field, len, limits::MAX_COLLECTOR_ENTRIES))
    };
    count("disks", config.disks.len())?;
    count("networks", config.networks.len())?;
    count("processes", config.processes.len())?;
    count("logs", config.logs.len())?;

    // Every text the config stores and sends to the agent: a NUL would be kept
    // by SQLite, fail PostgreSQL's bind, and end a C string early on the agent.
    let no_nul = |field: &str, value: &str| validation::require_valid(validation::check_no_nul(field, value));
    for disk in &config.disks {
        no_nul("mount_point", &disk.mount_point)?;
        no_nul("device", &disk.device)?;
        if disk.mount_point.is_empty() {
            return Err(invalid("disk mount_point is required".to_string()));
        }
        validate_percent_thresholds(&disk.thresholds, &format!("disk {}", disk.mount_point))?;
    }
    for network in &config.networks {
        no_nul("interface_name", &network.interface_name)?;
        if network.interface_name.is_empty() {
            return Err(invalid("network interface_name is required".to_string()));
        }
        validate_network_thresholds(&network.thresholds, &format!("network {}", network.interface_name))?;
    }
    for process in &config.processes {
        no_nul("process name", &process.name)?;
        if process.name.is_empty() {
            return Err(invalid("process name is required".to_string()));
        }
        if process.expected_count <= 0 || process.expected_count > limits::MAX_EXPECTED_PROCESSES {
            return Err(invalid(format!(
                "process expected_count must be between 1 and {}",
                limits::MAX_EXPECTED_PROCESSES
            )));
        }
    }
    // SEC-10: log-monitor entries name files, journal units and Event Log
    // channels the agent will read whose contents then surface on the
    // dashboard: validate them strictly.
    // Each saved monitor excuses one identical monitor, or the same monitor
    // turned off, so a saved monitor that newer checks refuse can still be
    // turned off in place. A second copy of a saved monitor is new and is
    // checked, and so is one turned back on.
    let mut unmatched: Vec<&LogMonitorConfig> = stored_logs.iter().collect();
    let same_or_turned_off = |saved: &LogMonitorConfig, log: &LogMonitorConfig| {
        saved == log
            || (!log.enabled
                && *log
                    == LogMonitorConfig {
                        enabled: false,
                        ..saved.clone()
                    })
    };
    let mut is_saved = |log: &LogMonitorConfig| match unmatched.iter().position(|saved| same_or_turned_off(saved, log))
    {
        Some(at) => {
            unmatched.swap_remove(at);
            true
        }
        None => false,
    };
    for log in config.logs.iter().filter(|log| !is_saved(log)) {
        no_nul("log path", &log.path)?;
        no_nul("log pattern", &log.pattern)?;
        no_nul("log indicator_name", &log.indicator_name)?;
        no_nul("log source", &log.source)?;
        no_nul("log target", &log.target)?;
        let Some(source) = log.log_source() else {
            return Err(invalid("log source must be file, journal, or eventlog".to_string()));
        };
        if source == LogSource::File {
            if log.path.is_empty() {
                return Err(invalid("log path is required".to_string()));
            }
            if log.path.len() > 4096 {
                return Err(invalid("log path is too long".to_string()));
            }
        } else if !log.path.is_empty() {
            // Agents that predate `source` skip a monitor with an empty path;
            // given a path they would tail it as a file instead.
            return Err(invalid(format!(
                "log path must be empty for a {} monitor; name the {} in target",
                source.as_str(),
                if source == LogSource::Journal {
                    "unit"
                } else {
                    "channel"
                }
            )));
        }
        if let Some(reason) = check_log_target(source, &log.target) {
            return Err(invalid(format!("log target rejected: {reason}")));
        }
        if log.pattern.is_empty() || log.pattern.len() > 256 {
            return Err(invalid("log pattern must be 1-256 characters".to_string()));
        }
        if let Some(reason) = thewatcher::log_pattern::check_log_pattern(&log.pattern) {
            return Err(invalid(format!("log pattern rejected: {reason}")));
        }
        if log.indicator_name.is_empty() || log.indicator_name.len() > 64 {
            return Err(invalid("log indicator_name must be 1-64 characters".to_string()));
        }
        if crate::indicators::is_built_in(&log.indicator_name) {
            return Err(invalid(
                "log indicator_name must not be a built-in indicator (cpu, memory, disk, network, process, logins, Heartbeat)"
                    .to_string(),
            ));
        }
        if !matches!(log.severity.as_str(), "yellow" | "amber" | "red") {
            return Err(invalid("log severity must be yellow, amber, or red".to_string()));
        }
    }
    Ok(())
}

fn read_indicator_thresholds(thresholds: &Value, indicator: &str) -> Result<(f64, f64, f64), ApiError> {
    let value = json::at(thresholds, indicator)?;
    let warning: f64 = json::get_at(value, "warning_pct_of_avg")?;
    let degraded: f64 = json::get_at(value, "degraded_pct_of_avg")?;
    let critical: f64 = json::get_at(value, "critical_pct_of_avg")?;
    validate_thresholds(warning, degraded, critical, indicator)?;
    Ok((warning, degraded, critical))
}

/// The agent record with the `thresholds` of a request body applied.
pub fn apply_threshold_payload(mut rec: AgentRecord, body: &Value) -> Result<AgentRecord, ApiError> {
    let thresholds = json::at(body, "thresholds")?;
    (
        rec.cpu_warning_pct_of_avg,
        rec.cpu_degraded_pct_of_avg,
        rec.cpu_critical_pct_of_avg,
    ) = read_indicator_thresholds(thresholds, "cpu")?;
    (
        rec.memory_warning_pct_of_avg,
        rec.memory_degraded_pct_of_avg,
        rec.memory_critical_pct_of_avg,
    ) = read_indicator_thresholds(thresholds, "memory")?;
    (
        rec.disk_warning_pct_of_avg,
        rec.disk_degraded_pct_of_avg,
        rec.disk_critical_pct_of_avg,
    ) = read_indicator_thresholds(thresholds, "disk")?;
    (
        rec.network_warning_pct_of_avg,
        rec.network_degraded_pct_of_avg,
        rec.network_critical_pct_of_avg,
    ) = read_indicator_thresholds(thresholds, "network")?;
    Ok(rec)
}

/// A version of everything the Configure modal saves, so a save made from a
/// stale snapshot can be refused (issue #112). It is a hash of the saved
/// fields rather than a stored counter: liveness updates (last_seen,
/// connected) must not count as a conflicting edit.
pub fn agent_config_revision(rec: &AgentRecord) -> Result<String, ApiError> {
    let fields = json!({
        "collection_interval": rec.collection_interval,
        "heartbeat_interval": rec.heartbeat_interval,
        "process_limit": rec.process_limit,
        "collector_config": rec.collector_config.to_json(),
        "runbook_markdown": rec.runbook_markdown,
    });
    Ok(sodium::sha256_hex(json::dump(&fields).as_bytes())?)
}

/// The two settings that hold a webhook URL: request key and store key.
pub const WEBHOOK_SETTINGS: [(&str, &str); 2] = [
    ("webhook_url", "notifications.webhook_url"),
    ("reports_webhook_url", "reports.webhook_url"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_login_monitors_when_validated_then_limits_that_are_on_must_rise_and_stay_in_range() {
        // GIVEN login monitors with these warning, degraded and critical limits
        let with = |warning_users, degraded_users, critical_users, readings| CollectorConfig {
            logins: LoginMonitorConfig {
                warning_users,
                degraded_users,
                critical_users,
                readings,
                ..LoginMonitorConfig::default()
            },
            ..CollectorConfig::default()
        };

        // WHEN each is validated
        // THEN limits of 0 are left out of the order, and the rest is checked
        for (warning, degraded, critical) in [(0, 0, 1), (0, 0, 0), (1, 0, 2), (1, 2, 3), (3, 0, 0)] {
            assert_eq!(
                validate_collector_config(&with(warning, degraded, critical, 1), &[]),
                Ok(())
            );
        }
        for config in [
            with(2, 0, 1, 1),
            with(1, 1, 2, 1),
            with(-1, 0, 1, 1),
            with(0, 0, limits::MAX_LOGIN_USERS + 1, 1),
            with(0, 0, 1, 0),
            with(0, 0, 1, limits::MAX_READINGS + 1),
        ] {
            assert!(validate_collector_config(&config, &[]).is_err(), "{:?}", config.logins);
        }
    }

    #[test]
    fn given_unordered_thresholds_when_validated_then_the_message_names_the_indicator() {
        // GIVEN thresholds that are not ascending
        // WHEN they are validated
        // THEN the 400 message is the C++ one
        assert_eq!(
            validate_thresholds(90.0, 80.0, 95.0, "cpu"),
            Err(ApiError::bad_request(
                "cpu thresholds must be ordered warning < degraded < critical"
            ))
        );
    }
}
