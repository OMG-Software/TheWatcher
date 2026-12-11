//! Records as JSON (the `*_to_json` functions of `server/api.cpp`). Keys come
//! out sorted, like nlohmann's `std::map`.

use serde_json::{Value, json};
use thewatcher::metrics::SystemMetrics;

use crate::json::{ToJson, float};
use crate::store::{
    AgentRecord, AlertRecord, GroupRecord, MaintenanceWindowRecord, MetricsRow, RunbookRecord, SilenceRecord,
    StatusHistoryRow, TenantRecord, UserRecord,
};

pub fn agent_to_json(a: &AgentRecord) -> Value {
    json!({
        "agent_id": a.agent_id,
        "hostname": a.hostname,
        "platform": a.platform,
        "curve_public_key_z85": a.curve_public_key_z85,
        "ip_address": a.ip_address,
        "approved": a.approved,
        "rejected": a.rejected,
        "connected": a.connected,
        "maintenance": a.maintenance,
        "maintenance_reason": a.maintenance_reason,
        "maintenance_until": a.maintenance_until,
        "collection_interval": a.collection_interval,
        "heartbeat_interval": a.heartbeat_interval,
        "process_limit": a.process_limit,
        "first_seen": a.first_seen,
        "last_seen": a.last_seen,
        "description": a.description,
        "runbook_markdown": a.runbook_markdown,
        "collector_config": a.collector_config.to_json(),
        "thresholds": {
            "cpu": thresholds(a.cpu_warning_pct_of_avg, a.cpu_degraded_pct_of_avg, a.cpu_critical_pct_of_avg),
            "memory": thresholds(a.memory_warning_pct_of_avg, a.memory_degraded_pct_of_avg, a.memory_critical_pct_of_avg),
            "disk": thresholds(a.disk_warning_pct_of_avg, a.disk_degraded_pct_of_avg, a.disk_critical_pct_of_avg),
            "network": thresholds(a.network_warning_pct_of_avg, a.network_degraded_pct_of_avg, a.network_critical_pct_of_avg),
        },
    })
}

fn thresholds(warning: f64, degraded: f64, critical: f64) -> Value {
    json!({
        "warning_pct_of_avg": float(warning),
        "degraded_pct_of_avg": float(degraded),
        "critical_pct_of_avg": float(critical),
    })
}

/// A tenant, with how many agents and users it has.
pub fn tenant_to_json(tenant: &TenantRecord) -> Value {
    json!({
        "tenant_id": tenant.tenant_id,
        "name": tenant.name,
        "global": tenant.is_global,
        "suspended": tenant.suspended,
        "created_at": tenant.created_at,
        "agent_count": tenant.agent_count,
        "user_count": tenant.user_count,
    })
}

/// A group: its id and its name, which is the level it gives.
pub fn group_to_json(group: &GroupRecord) -> Value {
    json!({
        "group_id": group.group_id,
        "name": group.name(),
    })
}

/// A user, with the highest of their groups as `level` and the groups' ids.
pub fn user_to_json(user: &UserRecord, group_ids: &[i64]) -> Value {
    json!({
        "user_id": user.user_id,
        "login": user.login,
        "level": user.level.name(),
        "built_in": user.built_in,
        "disabled": user.disabled,
        "group_ids": group_ids,
    })
}

pub fn alert_to_json(alert: &AlertRecord) -> Value {
    json!({
        "alert_id": alert.alert_id,
        "agent_id": alert.agent_id,
        "indicator": alert.indicator,
        "old_status": alert.old_status,
        "new_status": alert.new_status,
        "message": alert.message,
        "created_at": alert.created_at,
        "acknowledged_by": alert.acknowledged_by,
        "acknowledged_at": alert.acknowledged_at,
        "deleted_at": alert.deleted_at,
        "note": alert.note,
        "escalated_at": alert.escalated_at,
        "runbook_url": alert.runbook_url,
        "runbook_markdown": alert.runbook_markdown,
    })
}

pub fn runbook_to_json(r: &RunbookRecord) -> Value {
    json!({
        "runbook_id": r.runbook_id,
        "agent_id": r.agent_id,
        "indicator": r.indicator,
        "status": r.status,
        "url": r.url,
        "markdown": r.markdown,
        "notes": r.notes,
        "created_by": r.created_by,
        "created_at": r.created_at,
    })
}

pub fn maintenance_window_to_json(w: &MaintenanceWindowRecord) -> Value {
    json!({
        "window_id": w.window_id,
        "agent_id": w.agent_id,
        "start_ms": w.start_ms,
        "end_ms": w.end_ms,
        "reason": w.reason,
        "created_by": w.created_by,
        "created_at": w.created_at,
    })
}

pub fn silence_to_json(s: &SilenceRecord) -> Value {
    json!({
        "silence_id": s.silence_id,
        "agent_id": s.agent_id,
        "indicator": s.indicator,
        "reason": s.reason,
        "until_ms": s.until_ms,
        "created_by": s.created_by,
        "created_at": s.created_at,
    })
}

pub fn status_history_to_json(h: &StatusHistoryRow) -> Value {
    json!({
        "id": h.id,
        "agent_id": h.agent_id,
        "indicator": h.indicator,
        "old_status": h.old_status,
        "new_status": h.new_status,
        "message": h.message,
        "created_at": h.created_at,
    })
}

/// Row -> JSON for the metrics endpoints. An undecodable CBOR payload yields
/// `None` (logged) so one corrupt row cannot fail the whole response.
pub fn metrics_row_to_json(row: &MetricsRow) -> Option<Value> {
    match thewatcher::proto::unpack::<SystemMetrics>(&row.metrics_cbor) {
        Ok(metrics) => Some(json!({
            "agent_id": row.agent_id,
            "timestamp_ms": row.timestamp_ms,
            "metrics": metrics.to_json(),
        })),
        Err(error) => {
            log::warn!(
                "Skipping undecodable metrics row agent_id={} timestamp_ms={}: {error}",
                row.agent_id,
                row.timestamp_ms
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn given_a_user_when_rendered_then_the_keys_are_the_api_ones_in_sorted_order() {
        // GIVEN an operator in two groups
        let user = UserRecord {
            user_id: 7,
            login: "ann@example.com".into(),
            level: crate::access::Level::Operator,
            ..UserRecord::default()
        };
        // WHEN it is rendered
        let text = crate::json::dump(&user_to_json(&user, &[1, 2]));
        // THEN the keys are sorted like nlohmann's
        assert_eq!(
            text,
            r#"{"built_in":false,"disabled":false,"group_ids":[1,2],"level":"operator","login":"ann@example.com","user_id":7}"#
        );
    }
}
