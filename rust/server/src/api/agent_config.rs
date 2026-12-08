//! Validation and versioning of an agent's configuration, shared by the agent
//! and settings routes (`validate_*`, `apply_threshold_payload`,
//! `agent_config_revision` and `mask_webhook_url` of `server/api.cpp`).

use serde_json::{Value, json};
use thewatcher::collector_config::{CollectorConfig, NetworkThresholds, PercentThresholds};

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

/// Rejects an invalid collector config with a 400. Checks thresholds, reading
/// counts and required names. SEC-10: log monitors need a path (<= 4096
/// chars), a pattern (<= 256), an indicator name (<= 64) and a severity of
/// yellow, amber or red.
pub fn validate_collector_config(config: &CollectorConfig) -> Result<(), ApiError> {
    validate_percent_thresholds(&config.cpu, "cpu")?;
    validate_percent_thresholds(&config.memory, "memory")?;
    for readings in [
        config.cpu_readings,
        config.memory_readings,
        config.disk_readings,
        config.network_readings,
        config.process_readings,
    ] {
        if readings <= 0 || readings > limits::MAX_READINGS {
            return Err(invalid(format!(
                "collector readings must be between 1 and {}",
                limits::MAX_READINGS
            )));
        }
    }
    let count = |field: &str, len: usize| {
        validation::require_valid(validation::check_count(field, len, limits::MAX_COLLECTOR_ENTRIES))
    };
    count("disks", config.disks.len())?;
    count("networks", config.networks.len())?;
    count("processes", config.processes.len())?;
    count("logs", config.logs.len())?;

    for disk in &config.disks {
        if disk.mount_point.is_empty() {
            return Err(invalid("disk mount_point is required".to_string()));
        }
        validate_percent_thresholds(&disk.thresholds, &format!("disk {}", disk.mount_point))?;
    }
    for network in &config.networks {
        if network.interface_name.is_empty() {
            return Err(invalid("network interface_name is required".to_string()));
        }
        validate_network_thresholds(&network.thresholds, &format!("network {}", network.interface_name))?;
    }
    for process in &config.processes {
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
    // SEC-10: log-monitor entries name files the agent will read whose
    // contents then surface on the dashboard: validate them strictly.
    for log in &config.logs {
        if log.path.is_empty() {
            return Err(invalid("log path is required".to_string()));
        }
        if log.path.len() > 4096 {
            return Err(invalid("log path is too long".to_string()));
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
pub fn agent_config_revision(rec: &AgentRecord, mut group_ids: Vec<i64>) -> Result<String, ApiError> {
    group_ids.sort_unstable();
    let fields = json!({
        "collection_interval": rec.collection_interval,
        "heartbeat_interval": rec.heartbeat_interval,
        "process_limit": rec.process_limit,
        "collector_config": rec.collector_config.to_json(),
        "runbook_markdown": rec.runbook_markdown,
        "group_ids": group_ids,
    });
    Ok(sodium::sha256_hex(json::dump(&fields).as_bytes())?)
}

/// The two settings that hold a webhook URL: request key and store key.
pub const WEBHOOK_SETTINGS: [(&str, &str); 2] = [
    ("webhook_url", "notifications.webhook_url"),
    ("reports_webhook_url", "reports.webhook_url"),
];

/// Webhook URLs usually carry a secret in the path or query, so only a global
/// admin sees or changes them. The mask keeps scheme and host (and port) and
/// drops credentials, path and query: "https://hooks.slack.com/…". An empty URL
/// stays empty.
pub fn mask_webhook_url(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    let Some(scheme_end) = url.find("://") else {
        return "\u{2026}".to_string();
    };
    let authority_start = scheme_end + 3;
    let authority_end = url[authority_start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |offset| authority_start + offset);
    let mut authority = &url[authority_start..authority_end];
    if let Some(at) = authority.rfind('@') {
        authority = &authority[at + 1..];
    }
    format!("{}{authority}/\u{2026}", &url[..authority_start])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_webhook_urls_when_masked_then_credentials_path_and_query_are_dropped() {
        // GIVEN urls with credentials, a path and a query
        // WHEN they are masked
        // THEN scheme, host and port stay
        assert_eq!(
            mask_webhook_url("https://user:pw@hooks.slack.com:8443/services/T0/B0?x=1"),
            "https://hooks.slack.com:8443/\u{2026}"
        );
        assert_eq!(mask_webhook_url(""), "");
        assert_eq!(mask_webhook_url("not a url"), "\u{2026}");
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
