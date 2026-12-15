//! Reading column values and rows (the `text_col` and `row_to_*` helpers of
//! `server/store_sqlite.cpp`).
//!
//! TEXT read from the database may hold invalid UTF-8 written by older
//! versions (issue #147): a read never fails on it, the text goes through
//! `replace_invalid_utf8`. Numbers are read the way `sqlite3_column_int64` and
//! `sqlite3_column_double` do: NULL and unreadable values are 0.

use rusqlite::types::ValueRef;
use rusqlite::{Result, Row};
use thewatcher::collector_config::CollectorConfig;
use thewatcher::text_safety::replace_invalid_utf8;

use crate::access::Level;
use crate::json::{self, ToJson};
use crate::store::{
    AgentRecord, AlertRecord, GroupRecord, LogMatchRecord, MaintenanceWindowRecord, MetricsRow, PendingStatusRecord,
    RunbookRecord, SessionRecord, SilenceRecord, StatusHistoryRow, TenantRecord, UserRecord, ViewRecord,
};

/// `sqlite3_column_text`: NULL is "", numbers are their text, invalid UTF-8 is
/// replaced one U+FFFD per bad byte (#147).
pub(super) fn text(row: &Row<'_>, idx: usize) -> Result<String> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Null => String::new(),
        ValueRef::Integer(value) => value.to_string(),
        ValueRef::Real(value) => value.to_string(),
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => replace_invalid_utf8(bytes),
    })
}

fn leading_text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok().map(str::trim)
}

/// `sqlite3_column_int64`.
pub(super) fn int(row: &Row<'_>, idx: usize) -> Result<i64> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Integer(value) => value,
        ValueRef::Real(value) => value as i64,
        ValueRef::Text(bytes) => leading_text(bytes).and_then(|s| s.parse().ok()).unwrap_or(0),
        ValueRef::Null | ValueRef::Blob(_) => 0,
    })
}

/// `sqlite3_column_double`.
fn real(row: &Row<'_>, idx: usize) -> Result<f64> {
    Ok(match row.get_ref(idx)? {
        ValueRef::Integer(value) => value as f64,
        ValueRef::Real(value) => value,
        ValueRef::Text(bytes) => leading_text(bytes).and_then(|s| s.parse().ok()).unwrap_or(0.0),
        ValueRef::Null | ValueRef::Blob(_) => 0.0,
    })
}

/// `sqlite3_column_int`: the low 32 bits.
fn int32(row: &Row<'_>, idx: usize) -> Result<i32> {
    Ok(int(row, idx)? as i32)
}

pub(super) fn flag(row: &Row<'_>, idx: usize) -> Result<bool> {
    Ok(int32(row, idx)? != 0)
}

/// The columns `row_to_agent` reads, in order.
pub(super) const AGENT_COLUMNS: &str = "agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,maintenance,\
maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,\
cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,\
memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,\
disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,\
network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,\
collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address,tenant_id";

pub(super) fn row_to_agent(row: &Row<'_>) -> Result<AgentRecord> {
    let mut r = AgentRecord {
        agent_id: text(row, 0)?,
        hostname: text(row, 1)?,
        platform: text(row, 2)?,
        curve_public_key_z85: text(row, 3)?,
        approved: flag(row, 4)?,
        rejected: flag(row, 5)?,
        connected: flag(row, 6)?,
        maintenance: flag(row, 7)?,
        maintenance_reason: text(row, 8)?,
        maintenance_until: int(row, 9)?,
        collection_interval: int32(row, 10)?,
        process_limit: int32(row, 11)?,
        first_seen: int(row, 12)?,
        last_seen: int(row, 13)?,
        cpu_warning_pct_of_avg: real(row, 14)?,
        cpu_degraded_pct_of_avg: real(row, 15)?,
        cpu_critical_pct_of_avg: real(row, 16)?,
        memory_warning_pct_of_avg: real(row, 17)?,
        memory_degraded_pct_of_avg: real(row, 18)?,
        memory_critical_pct_of_avg: real(row, 19)?,
        disk_warning_pct_of_avg: real(row, 20)?,
        disk_degraded_pct_of_avg: real(row, 21)?,
        disk_critical_pct_of_avg: real(row, 22)?,
        network_warning_pct_of_avg: real(row, 23)?,
        network_degraded_pct_of_avg: real(row, 24)?,
        network_critical_pct_of_avg: real(row, 25)?,
        ..AgentRecord::default()
    };
    let collector_config_json = text(row, 26)?;
    if !collector_config_json.is_empty() {
        let parsed =
            json::parse(collector_config_json.as_bytes()).and_then(|value| json::get::<CollectorConfig>(&value));
        r.collector_config = parsed.unwrap_or_else(|error| {
            log::warn!("Invalid collector config for agent_id={} error={error}", r.agent_id);
            CollectorConfig::default()
        });
    }
    r.description = text(row, 27)?;
    r.heartbeat_interval = int32(row, 28)?;
    r.runbook_markdown = text(row, 29)?;
    r.ip_address = text(row, 30)?;
    r.tenant_id = int(row, 31)?;
    Ok(r)
}

/// A collector config as the JSON text stored in `collector_config_json`.
pub(super) fn collector_config_json(config: &CollectorConfig) -> String {
    json::dump(&config.to_json())
}

pub(super) fn row_to_pending_status(row: &Row<'_>) -> Result<PendingStatusRecord> {
    Ok(PendingStatusRecord {
        agent_id: text(row, 0)?,
        indicator: text(row, 1)?,
        target_status: text(row, 2)?,
        count: int32(row, 3)?,
    })
}

pub(super) fn row_to_metrics(row: &Row<'_>) -> Result<MetricsRow> {
    let metrics_cbor = match row.get_ref(2)? {
        ValueRef::Blob(bytes) | ValueRef::Text(bytes) => bytes.to_vec(),
        _ => Vec::new(),
    };
    Ok(MetricsRow {
        agent_id: text(row, 0)?,
        timestamp_ms: int(row, 1)?,
        metrics_cbor,
    })
}

/// A stored level rank; one no level has (never written by the store) reads
/// as the lowest level.
fn level(row: &Row<'_>, idx: usize) -> Result<Level> {
    Ok(Level::from_rank(int(row, idx)?).unwrap_or_default())
}

/// `tenant_id,name,is_global,suspended,created_at`.
/// The columns of `row_to_tenant`, read `FROM tenants`, with the tenant's
/// agent and user counts.
pub(super) const TENANT_COLUMNS: &str = "tenant_id,name,is_global,suspended,created_at,\
    (SELECT COUNT(*) FROM agents a WHERE a.tenant_id=tenants.tenant_id),\
    (SELECT COUNT(*) FROM users u WHERE u.tenant_id=tenants.tenant_id)";

pub(super) fn row_to_tenant(row: &Row<'_>) -> Result<TenantRecord> {
    Ok(TenantRecord {
        tenant_id: int(row, 0)?,
        name: text(row, 1)?,
        is_global: flag(row, 2)?,
        suspended: flag(row, 3)?,
        created_at: int(row, 4)?,
        agent_count: int(row, 5)?,
        user_count: int(row, 6)?,
    })
}

/// `group_id,tenant_id,level`.
pub(super) fn row_to_group(row: &Row<'_>) -> Result<GroupRecord> {
    Ok(GroupRecord {
        group_id: int(row, 0)?,
        tenant_id: int(row, 1)?,
        level: level(row, 2)?,
    })
}

/// A user and the highest of their groups (viewer when they have none, which
/// the store never leaves them with), read by `row_to_user` from `users u`.
pub(super) const USER_SELECT: &str = "SELECT u.user_id,u.tenant_id,u.login,u.password_hash,COALESCE((SELECT MAX(g.level) FROM user_groups ug JOIN groups g ON g.group_id=ug.group_id WHERE ug.user_id=u.user_id),1),u.built_in,u.disabled,u.password_change_required FROM users u";

pub(super) fn row_to_user(row: &Row<'_>) -> Result<UserRecord> {
    Ok(UserRecord {
        user_id: int(row, 0)?,
        tenant_id: int(row, 1)?,
        login: text(row, 2)?,
        password_hash: text(row, 3)?,
        level: level(row, 4)?,
        built_in: flag(row, 5)?,
        disabled: flag(row, 6)?,
        password_change_required: flag(row, 7)?,
    })
}

/// `token,user_id,login,tenant_id,is_global,level,created_at,expires_at`.
pub(super) fn row_to_session(row: &Row<'_>) -> Result<SessionRecord> {
    Ok(SessionRecord {
        token: text(row, 0)?,
        user_id: int(row, 1)?,
        login: text(row, 2)?,
        tenant_id: int(row, 3)?,
        user_tenant_id: int(row, 3)?,
        global: flag(row, 4)?,
        level: level(row, 5)?,
        created_at: int(row, 6)?,
        expires_at: int(row, 7)?,
    })
}

pub(super) fn row_to_status(row: &Row<'_>) -> Result<StatusHistoryRow> {
    Ok(StatusHistoryRow {
        id: int(row, 0)?,
        agent_id: text(row, 1)?,
        indicator: text(row, 2)?,
        old_status: text(row, 3)?,
        new_status: text(row, 4)?,
        message: text(row, 5)?,
        created_at: int(row, 6)?,
    })
}

/// Reads the alert columns; the runbook markdown (column 13) only when the
/// query joined it in.
pub(super) fn row_to_alert(row: &Row<'_>) -> Result<AlertRecord> {
    Ok(AlertRecord {
        alert_id: int(row, 0)?,
        agent_id: text(row, 1)?,
        indicator: text(row, 2)?,
        old_status: text(row, 3)?,
        new_status: text(row, 4)?,
        message: text(row, 5)?,
        created_at: int(row, 6)?,
        acknowledged_by: text(row, 7)?,
        acknowledged_at: int(row, 8)?,
        deleted_at: int(row, 9)?,
        note: text(row, 10)?,
        escalated_at: int(row, 11)?,
        runbook_url: text(row, 12)?,
        runbook_markdown: if row.as_ref().column_count() > 13 {
            text(row, 13)?
        } else {
            String::new()
        },
    })
}

pub(super) fn row_to_maintenance_window(row: &Row<'_>) -> Result<MaintenanceWindowRecord> {
    Ok(MaintenanceWindowRecord {
        window_id: int(row, 0)?,
        agent_id: text(row, 1)?,
        start_ms: int(row, 2)?,
        end_ms: int(row, 3)?,
        reason: text(row, 4)?,
        created_by: text(row, 5)?,
        created_at: int(row, 6)?,
        tenant_id: int(row, 7)?,
    })
}

pub(super) fn row_to_silence(row: &Row<'_>) -> Result<SilenceRecord> {
    Ok(SilenceRecord {
        silence_id: int(row, 0)?,
        agent_id: text(row, 1)?,
        indicator: text(row, 2)?,
        reason: text(row, 3)?,
        until_ms: int(row, 4)?,
        created_by: text(row, 5)?,
        created_at: int(row, 6)?,
        tenant_id: int(row, 7)?,
    })
}

pub(super) fn row_to_log_match(row: &Row<'_>) -> Result<LogMatchRecord> {
    Ok(LogMatchRecord {
        match_id: int(row, 0)?,
        agent_id: text(row, 1)?,
        indicator_name: text(row, 2)?,
        path: text(row, 3)?,
        matched_line: text(row, 4)?,
        severity: text(row, 5)?,
        created_at: int(row, 6)?,
    })
}

pub(super) fn row_to_runbook(row: &Row<'_>) -> Result<RunbookRecord> {
    Ok(RunbookRecord {
        runbook_id: int(row, 0)?,
        agent_id: text(row, 1)?,
        indicator: text(row, 2)?,
        status: text(row, 3)?,
        url: text(row, 4)?,
        markdown: text(row, 5)?,
        notes: text(row, 6)?,
        created_by: text(row, 7)?,
        created_at: int(row, 8)?,
        tenant_id: int(row, 9)?,
    })
}

/// The JSON kept in `views.config_json`.
pub(super) fn view_config_json(rec: &ViewRecord) -> String {
    json::dump(&serde_json::json!({
        "agent_ids": rec.agent_ids,
    }))
}

pub(super) fn row_to_view(row: &Row<'_>) -> Result<ViewRecord> {
    let mut r = ViewRecord {
        view_id: int(row, 0)?,
        name: text(row, 1)?,
        owner_user_id: int(row, 2)?,
        owner_login: text(row, 3)?,
        is_public: flag(row, 4)?,
        tenant_id: int(row, 5)?,
        created_at: int(row, 6)?,
        agent_ids: Vec::new(),
    };
    // A config that cannot be read leaves the view without agents, as before.
    let config = json::parse(text(row, 7)?.as_bytes());
    if let Ok(cfg) = config {
        let agents = match cfg.get("agent_ids").filter(|list| list.is_array()) {
            Some(list) => json::get::<Vec<String>>(list).map(Some),
            None => Ok(None),
        };
        let Ok(agents) = agents else { return Ok(r) };
        if let Some(agents) = agents {
            r.agent_ids = agents;
        }
    }
    Ok(r)
}
