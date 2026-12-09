//! Deletes rows past their retention period (port of
//! `server/retention.{hpp,cpp}`).

use crate::stdlib_parse::stoi;
use crate::store::{Store, StoreResult};

const DAY_MS: i64 = 86_400_000;

/// Reads a retention setting in days; defaults on missing or invalid values.
fn retention_days(store: &dyn Store, key: &str, default_days: i32) -> StoreResult<i32> {
    let value = store.get_setting(key, "")?;
    if value.is_empty() {
        return Ok(default_days);
    }
    match stoi(&value) {
        Some(days) if days >= 1 => Ok(days),
        Some(_) => Ok(default_days),
        None => {
            log::warn!("Ignoring invalid retention setting {key}='{value}'");
            Ok(default_days)
        }
    }
}

fn cutoff_for(now_ms: i64, days: i32) -> i64 {
    now_ms - i64::from(days) * DAY_MS
}

/// Deletes rows past their retention period from every table that grows
/// without bound (#76). Runs from the server's periodic maintenance tick, so it
/// does not depend on agents sending metrics. Settings (server_settings, whole
/// days; invalid or non-positive values fall back to the default):
///   metrics_retention_days         default 30  metrics
///   status_history_retention_days  default 90  status history (the newest row per
///                                              indicator is always kept)
///   alerts_retention_days          default 90  acknowledged or deleted alerts, plus
///                                              expired silences and finished
///                                              maintenance windows
///   log_matches_retention_days     default 30  log matches
///
/// Store errors propagate and stop the run; the next run starts again.
pub fn run_retention(store: &dyn Store, now_ms: i64) -> StoreResult<()> {
    let metrics_days = retention_days(store, "metrics_retention_days", 30)?;
    let history_days = retention_days(store, "status_history_retention_days", 90)?;
    let alerts_days = retention_days(store, "alerts_retention_days", 90)?;
    let log_days = retention_days(store, "log_matches_retention_days", 30)?;

    store.prune_metrics_before(cutoff_for(now_ms, metrics_days))?;
    store.prune_status_history_before(cutoff_for(now_ms, history_days))?;
    store.prune_alerts_before(cutoff_for(now_ms, alerts_days))?;
    store.prune_log_matches_before(cutoff_for(now_ms, log_days))?;
    store.prune_silences_before(cutoff_for(now_ms, alerts_days))?;
    store.prune_maintenance_windows_before(cutoff_for(now_ms, alerts_days))?;
    log::debug!(
        "Retention run complete metrics={metrics_days}d history={history_days}d alerts={alerts_days}d log_matches={log_days}d"
    );
    Ok(())
}
