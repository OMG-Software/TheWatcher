//! The PostgreSQL store (port of `server/store_postgres.cpp`, `server/store_postgres.hpp`
//! and `server/postgres_raii.hpp`), through libpq (`pq-sys`), built with the `postgres` feature.
//!
//! `raii` holds the connection, result and transaction guards over the raw
//! libpq API; `schema` the schema and the bootstrap of the global tenant and
//! the built-in admin; this file the queries behind [`Backend`].

/// The parameter list of a statement: every argument rendered as libpq's text
/// form (`None`, written by hand, is SQL NULL).
macro_rules! params {
    ($($value:expr),* $(,)?) => {
        &[$(Some(($value).to_string())),*]
    };
}

pub mod raii;
mod schema;

use serde_json::json;
use thewatcher::collector_config::CollectorConfig;

use crate::access::{Level, login_key};
use crate::dsn_redaction::redact_dsn;
use crate::indicators;
use crate::json::{self, ToJson};
use crate::session_token::{hash_kept_session_token, hash_session_token};
use crate::sodium;
use crate::store::{
    AgentConfigUpdate, AgentRecord, AlertQuery, AlertRecord, BUILT_IN_ADMIN, BUILT_IN_TENANT, Backend,
    EnrollmentTenant, EnrollmentToken, ExistingSchema, GroupRecord, IndicatorStatusRow, InitialAdminPassword,
    LAST_ADMIN, LogMatchRecord, MaintenanceWindowRecord, MetricsRow, NAME_TAKEN, NewTenant, ONLY_GROUP, OUT_OF_SCOPE,
    PRUNE_BATCH_ROWS, PasswordChangeResult, PasswordChangeStatus, PendingStatusRecord, PendingWrite, RunbookRecord,
    SessionRecord, SilenceRecord, StatusHistoryRow, StoreError, StoreResult, TENANT_IN_USE, TenantRecord,
    UNSET_DATABASE, UserRecord, ViewRecord, WallClock, enrollment_token_hash, new_enrollment_token,
};
use crate::view_config::remove_agent_from_view_config;
use raii::{Connection, PgResult, StatementHook, Transaction};

/// Arbitrary application-wide key for the schema migration advisory lock.
const MIGRATION_LOCK_KEY: i64 = 0x7477_6D69_6772_6174;

/// Inserts or replaces one server setting (`set_setting`, `set_settings`).
const SET_SETTING_SQL: &str =
    "INSERT INTO server_settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=$2;";

/// Statements shared by a single-call store method and the transaction that
/// combines it with another (`enter_agent_maintenance`,
/// `insert_status_history_with_alert`).
const SET_MAINTENANCE_SQL: &str =
    "UPDATE agents SET maintenance=$1::boolean,maintenance_reason=$2,maintenance_until=$3 WHERE agent_id=$4;";
const CLEAR_ACTIVE_ALERTS_SQL: &str = "UPDATE alerts SET acknowledged_by='maintenance',acknowledged_at=$1 \
     WHERE agent_id=$2 AND acknowledged_at=0 AND deleted_at=0;";

fn insert_status_history_row(conn: &mut Connection, row: &StatusHistoryRow) -> StoreResult<()> {
    conn.exec_params(
        "insert_status_history",
        "INSERT INTO status_history(agent_id,indicator,old_status,new_status,message,created_at) \
         VALUES($1,$2,$3,$4,$5,$6);",
        params![
            row.agent_id,
            row.indicator,
            row.old_status,
            row.new_status,
            row.message,
            row.created_at
        ],
    )?;
    Ok(())
}

fn insert_alert_row(conn: &mut Connection, alert: &AlertRecord) -> StoreResult<i64> {
    let res = conn.exec_params(
        "insert_alert",
        r"
        INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,
            acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
        RETURNING alert_id;
    ",
        params![
            alert.agent_id,
            alert.indicator,
            alert.old_status,
            alert.new_status,
            alert.message,
            alert.created_at,
            alert.acknowledged_by,
            alert.acknowledged_at,
            alert.deleted_at,
            alert.note,
            alert.escalated_at,
            alert.runbook_url,
        ],
    )?;
    res.int64(0, 0)
}

// ── Row conversion ────────────────────────────────────────────────────────────

/// Every row of a result, converted.
fn collect<T>(res: &PgResult, convert: impl Fn(&PgResult, usize) -> StoreResult<T>) -> StoreResult<Vec<T>> {
    (0..res.rows()).map(|row| convert(res, row)).collect()
}

fn hashed_token(token: &str) -> StoreResult<String> {
    hash_session_token(token).map_err(|error| StoreError::failed(error.to_string()))
}

fn hashed_kept_token(token: &str) -> StoreResult<String> {
    hash_kept_session_token(token).map_err(|error| StoreError::failed(error.to_string()))
}

fn row_to_agent(r: &PgResult, row: usize) -> StoreResult<AgentRecord> {
    let mut a = AgentRecord {
        agent_id: r.text(row, 0),
        hostname: r.text(row, 1),
        platform: r.text(row, 2),
        curve_public_key_z85: r.text(row, 3),
        approved: r.boolean(row, 4),
        rejected: r.boolean(row, 5),
        connected: r.boolean(row, 6),
        maintenance: r.boolean(row, 7),
        maintenance_reason: r.text(row, 8),
        maintenance_until: r.int64(row, 9)?,
        collection_interval: r.int(row, 10)?,
        process_limit: r.int(row, 11)?,
        first_seen: r.int64(row, 12)?,
        last_seen: r.int64(row, 13)?,
        cpu_warning_pct_of_avg: r.double(row, 14)?,
        cpu_degraded_pct_of_avg: r.double(row, 15)?,
        cpu_critical_pct_of_avg: r.double(row, 16)?,
        memory_warning_pct_of_avg: r.double(row, 17)?,
        memory_degraded_pct_of_avg: r.double(row, 18)?,
        memory_critical_pct_of_avg: r.double(row, 19)?,
        disk_warning_pct_of_avg: r.double(row, 20)?,
        disk_degraded_pct_of_avg: r.double(row, 21)?,
        disk_critical_pct_of_avg: r.double(row, 22)?,
        network_warning_pct_of_avg: r.double(row, 23)?,
        network_degraded_pct_of_avg: r.double(row, 24)?,
        network_critical_pct_of_avg: r.double(row, 25)?,
        description: r.text(row, 27),
        heartbeat_interval: r.int(row, 28)?,
        runbook_markdown: r.text(row, 29),
        ip_address: r.text(row, 30),
        tenant_id: r.int64(row, 31)?,
        ..AgentRecord::default()
    };
    let cfg_json = r.text(row, 26);
    if !cfg_json.is_empty() {
        // A stored config that does not parse falls back to the default.
        a.collector_config = json::parse(cfg_json.as_bytes())
            .and_then(|value| json::get::<CollectorConfig>(&value))
            .unwrap_or_default();
    }
    Ok(a)
}

fn row_to_alert(r: &PgResult, row: usize) -> StoreResult<AlertRecord> {
    Ok(AlertRecord {
        alert_id: r.int64(row, 0)?,
        agent_id: r.text(row, 1),
        indicator: r.text(row, 2),
        old_status: r.text(row, 3),
        new_status: r.text(row, 4),
        message: r.text(row, 5),
        created_at: r.int64(row, 6)?,
        acknowledged_by: r.text(row, 7),
        acknowledged_at: r.int64(row, 8)?,
        deleted_at: r.int64(row, 9)?,
        note: r.text(row, 10),
        escalated_at: r.int64(row, 11)?,
        runbook_url: r.text(row, 12),
        // Joined from agents by the queries that select a 14th column.
        runbook_markdown: if r.columns() > 13 {
            r.text(row, 13)
        } else {
            String::new()
        },
    })
}

fn row_to_metrics(r: &PgResult, row: usize) -> StoreResult<MetricsRow> {
    Ok(MetricsRow {
        agent_id: r.text(row, 0),
        timestamp_ms: r.int64(row, 1)?,
        metrics_cbor: r.bytea(row, 2)?,
    })
}

fn row_to_status_history(r: &PgResult, row: usize) -> StoreResult<StatusHistoryRow> {
    Ok(StatusHistoryRow {
        id: r.int64(row, 0)?,
        agent_id: r.text(row, 1),
        indicator: r.text(row, 2),
        old_status: r.text(row, 3),
        new_status: r.text(row, 4),
        message: r.text(row, 5),
        created_at: r.int64(row, 6)?,
    })
}

/// A stored level rank; one no level has (never written by the store) reads
/// as the lowest level.
fn level_at(r: &PgResult, row: usize, column: usize) -> StoreResult<Level> {
    Ok(Level::from_rank(r.int64(row, column)?).unwrap_or_default())
}

/// `tenant_id,name,is_global,suspended,created_at`.
/// The columns of `row_to_tenant`, read `FROM tenants`, with the tenant's
/// agent and user counts.
const TENANT_COLUMNS: &str = "tenant_id,name,is_global,suspended,created_at,\
    (SELECT COUNT(*) FROM agents a WHERE a.tenant_id=tenants.tenant_id),\
    (SELECT COUNT(*) FROM users u WHERE u.tenant_id=tenants.tenant_id)";

fn row_to_tenant(r: &PgResult, row: usize) -> StoreResult<TenantRecord> {
    Ok(TenantRecord {
        tenant_id: r.int64(row, 0)?,
        name: r.text(row, 1),
        is_global: r.boolean(row, 2),
        suspended: r.boolean(row, 3),
        created_at: r.int64(row, 4)?,
        agent_count: r.int64(row, 5)?,
        user_count: r.int64(row, 6)?,
    })
}

/// `group_id,tenant_id,level`.
const GROUP_COLUMNS: &str = "group_id,tenant_id,level";

fn row_to_group(r: &PgResult, row: usize) -> StoreResult<GroupRecord> {
    Ok(GroupRecord {
        group_id: r.int64(row, 0)?,
        tenant_id: r.int64(row, 1)?,
        level: level_at(r, row, 2)?,
    })
}

/// A user and the highest of their groups (viewer when they have none, which
/// the store never leaves them with), read by `row_to_user` from `users u`.
const USER_SELECT: &str = "SELECT u.user_id,u.tenant_id,u.login,u.password_hash,\
    COALESCE((SELECT MAX(g.level) FROM user_groups ug JOIN groups g ON g.group_id=ug.group_id \
    WHERE ug.user_id=u.user_id),1),u.built_in,u.disabled,u.password_change_required FROM users u";

fn row_to_user(r: &PgResult, row: usize) -> StoreResult<UserRecord> {
    Ok(UserRecord {
        user_id: r.int64(row, 0)?,
        tenant_id: r.int64(row, 1)?,
        login: r.text(row, 2),
        password_hash: r.text(row, 3),
        level: level_at(r, row, 4)?,
        built_in: r.boolean(row, 5),
        disabled: r.boolean(row, 6),
        password_change_required: r.boolean(row, 7),
    })
}

fn row_to_maintenance_window(r: &PgResult, row: usize) -> StoreResult<MaintenanceWindowRecord> {
    Ok(MaintenanceWindowRecord {
        window_id: r.int64(row, 0)?,
        agent_id: r.text(row, 1),
        start_ms: r.int64(row, 2)?,
        end_ms: r.int64(row, 3)?,
        reason: r.text(row, 4),
        created_by: r.text(row, 5),
        created_at: r.int64(row, 6)?,
        tenant_id: r.int64(row, 7)?,
    })
}

fn row_to_silence(r: &PgResult, row: usize) -> StoreResult<SilenceRecord> {
    Ok(SilenceRecord {
        silence_id: r.int64(row, 0)?,
        agent_id: r.text(row, 1),
        indicator: r.text(row, 2),
        reason: r.text(row, 3),
        until_ms: r.int64(row, 4)?,
        created_by: r.text(row, 5),
        created_at: r.int64(row, 6)?,
        tenant_id: r.int64(row, 7)?,
    })
}

fn row_to_runbook(r: &PgResult, row: usize) -> StoreResult<RunbookRecord> {
    Ok(RunbookRecord {
        runbook_id: r.int64(row, 0)?,
        agent_id: r.text(row, 1),
        indicator: r.text(row, 2),
        status: r.text(row, 3),
        url: r.text(row, 4),
        markdown: r.text(row, 5),
        notes: r.text(row, 6),
        created_by: r.text(row, 7),
        created_at: r.int64(row, 8)?,
        tenant_id: r.int64(row, 9)?,
    })
}

fn row_to_view(r: &PgResult, row: usize) -> StoreResult<ViewRecord> {
    let mut v = ViewRecord {
        view_id: r.int64(row, 0)?,
        name: r.text(row, 1),
        owner_user_id: r.int64(row, 2)?,
        owner_login: r.text(row, 3),
        is_public: r.boolean(row, 4),
        tenant_id: r.int64(row, 5)?,
        created_at: r.int64(row, 6)?,
        ..ViewRecord::default()
    };
    // A config that is not readable leaves the view without agents.
    if let Ok(cfg) = json::parse(r.text(row, 7).as_bytes()) {
        let _ = apply_view_config(&mut v, &cfg);
    }
    Ok(v)
}

fn apply_view_config(v: &mut ViewRecord, cfg: &serde_json::Value) -> Result<(), json::JsonError> {
    if json::contains(cfg, "agent_ids") && cfg["agent_ids"].is_array() {
        v.agent_ids = json::get_at::<Vec<String>>(cfg, "agent_ids")?;
    }
    Ok(())
}

/// The JSON kept in views.config_json.
fn view_config_json(rec: &ViewRecord) -> String {
    json::dump(&json!({"agent_ids": rec.agent_ids}))
}

// ── Statements shared by several methods ──────────────────────────────────────

const AGENT_SELECT: &str = "SELECT agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,\
    maintenance,maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,\
    cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,\
    memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,\
    disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,\
    network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,\
    collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address,tenant_id FROM agents";

const ALERT_SELECT: &str = "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,\
    acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url FROM alerts";

/// Alert columns plus the agent's runbook, read by row_to_alert.
const ALERT_JOIN_SELECT: &str = "SELECT a.alert_id,a.agent_id,a.indicator,a.old_status,a.new_status,a.message,\
    a.created_at,a.acknowledged_by,a.acknowledged_at,a.deleted_at,a.note,a.escalated_at,a.runbook_url,\
    COALESCE(g.runbook_markdown,'') FROM alerts a LEFT JOIN agents g ON g.agent_id=a.agent_id";

const VIEW_SELECT: &str = "SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.login,''),v.is_public,v.tenant_id,\
    v.created_at,v.config_json FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id";

const WINDOW_SELECT: &str =
    "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at,tenant_id FROM maintenance_windows";

const SILENCE_SELECT: &str =
    "SELECT silence_id,agent_id,indicator,reason,until_ms,created_by,created_at,tenant_id FROM silences";

const RUNBOOK_SELECT: &str =
    "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at,tenant_id FROM runbooks";

/// A row when the user is an enabled member of their tenant's admin group and
/// no other enabled user is (ADR-0019): disabling, deleting or taking them out
/// of the group would leave the tenant without an admin. Read inside the write
/// transaction and after `lock_admin_group`, so the check and the change are
/// one atomic step.
const LAST_ADMIN_CHECK: &str = "SELECT 1 FROM users u JOIN user_groups ug ON ug.user_id=u.user_id \
    JOIN groups g ON g.group_id=ug.group_id WHERE u.user_id=$1 AND u.disabled=FALSE AND g.level=3 AND \
    (SELECT COUNT(*) FROM user_groups m JOIN users mu ON mu.user_id=m.user_id \
    WHERE m.group_id=g.group_id AND mu.disabled=FALSE) <= 1;";

/// Creates a tenant, its three groups and its enrollment token (ADR-0021); the
/// caller owns the transaction. `tenant_id` fixes the id (the global
/// tenant's); `None` lets the database choose. Returns `None`, creating
/// nothing, when the name is taken.
pub(crate) fn create_tenant_rows(
    conn: &mut Connection,
    tenant_id: Option<i64>,
    name: &str,
    is_global: bool,
    created_at: i64,
) -> StoreResult<Option<i64>> {
    // ON CONFLICT DO NOTHING returns no row when the name exists, so one
    // statement decides who inserted, even when two connections race on a name:
    // the second waits for the first's transaction and then finds the name taken.
    let (token, token_hash) = new_enrollment_token()?;
    let res = match tenant_id {
        Some(tenant_id) => conn.exec_params(
            "create_tenant",
            "INSERT INTO tenants(tenant_id,name,is_global,created_at,\
             enrollment_token,enrollment_token_hash,enrollment_token_created_at) \
             VALUES($1,$2,$3::boolean,$4,$5,$6,$4) ON CONFLICT(name) DO NOTHING RETURNING tenant_id;",
            params![tenant_id, name, is_global, created_at, token, token_hash],
        )?,
        None => conn.exec_params(
            "create_tenant",
            "INSERT INTO tenants(name,is_global,created_at,\
             enrollment_token,enrollment_token_hash,enrollment_token_created_at) \
             VALUES($1,$2::boolean,$3,$4,$5,$3) ON CONFLICT(name) DO NOTHING RETURNING tenant_id;",
            params![name, is_global, created_at, token, token_hash],
        )?,
    };
    if res.rows() == 0 {
        return Ok(None);
    }
    let tenant_id = res.int64(0, 0)?;
    for level in Level::ALL {
        conn.exec_params(
            "create_tenant groups",
            "INSERT INTO groups(tenant_id,level) VALUES($1,$2);",
            params![tenant_id, level.rank()],
        )?;
    }
    Ok(Some(tenant_id))
}

/// Creates a user of `tenant_id` in the group of `level`; the caller owns the
/// transaction. Returns `None`, creating nothing, when the login's key is
/// taken (the UNIQUE `login_key`, so two connections creating the same login
/// cannot both succeed). An unknown tenant fails (foreign key).
pub(crate) fn create_user_row(
    conn: &mut Connection,
    tenant_id: i64,
    login: &str,
    password_hash: &str,
    level: Level,
) -> StoreResult<Option<i64>> {
    let res = conn.exec_params(
        "create_user",
        "INSERT INTO users(tenant_id,login,login_key,password_hash) VALUES($1,$2,$3,$4) \
         ON CONFLICT(login_key) DO NOTHING RETURNING user_id;",
        params![tenant_id, login, login_key(login), password_hash],
    )?;
    if res.rows() == 0 {
        return Ok(None);
    }
    let user_id = res.int64(0, 0)?;
    let added = conn.exec_params(
        "create_user group",
        "INSERT INTO user_groups(user_id,group_id) SELECT $1::bigint,group_id FROM groups \
         WHERE tenant_id=$2::bigint AND level=$3::integer;",
        params![user_id, tenant_id, level.rank()],
    )?;
    if added.affected() != 1 {
        return Err(StoreError::failed(format!(
            "tenant {tenant_id} has no {} group",
            level.name()
        )));
    }
    Ok(Some(user_id))
}

/// Serialises every change that can take an enabled member out of the tenant's
/// admin group (taking them out of it, disabling or deleting them) by locking
/// the admin group's row until the transaction ends. READ COMMITTED gives each
/// statement a fresh snapshot, so the check that runs after the lock sees what
/// the transaction that held it committed: of two concurrent removals of two
/// different admins, the second finds the first already gone and is refused as
/// the last. FOR NO KEY UPDATE does not conflict with the FOR KEY SHARE that
/// adding a member (the foreign key of `user_groups`) takes, so it only makes
/// the removals wait for each other. It is always the first lock a transaction
/// takes, before any `users` row, so no pair of them can deadlock.
fn lock_admin_group(conn: &mut Connection, tenant_id: i64) -> StoreResult<()> {
    conn.exec_params(
        "lock admin group",
        "SELECT 1 FROM groups WHERE tenant_id=$1 AND level=3 FOR NO KEY UPDATE;",
        params![tenant_id],
    )?;
    Ok(())
}

fn is_last_admin(conn: &mut Connection, user_id: i64) -> StoreResult<bool> {
    let res = conn.exec_params("is_last_admin", LAST_ADMIN_CHECK, params![user_id])?;
    Ok(res.rows() > 0)
}

/// The tenant and built-in flag of a user, or `None` for an unknown id. With
/// `lock` the row is held (FOR NO KEY UPDATE) until the transaction ends, so
/// what is read cannot change before the write that follows.
fn user_tenant(conn: &mut Connection, user_id: i64, lock: bool) -> StoreResult<Option<(i64, bool)>> {
    let sql = if lock {
        "SELECT tenant_id,built_in FROM users WHERE user_id=$1 FOR NO KEY UPDATE;"
    } else {
        "SELECT tenant_id,built_in FROM users WHERE user_id=$1;"
    };
    let res = conn.exec_params("user_tenant", sql, params![user_id])?;
    if res.rows() == 0 {
        return Ok(None);
    }
    Ok(Some((res.int64(0, 0)?, res.boolean(0, 1))))
}

/// The checks shared by adding and removing a group member, run inside the
/// write transaction: `Err(0)` when the group or user is unknown,
/// `Err(OUT_OF_SCOPE)` when either belongs to another tenant than `tenant_id`,
/// otherwise the group's level and whether the user is built in.
///
/// The user's row stays locked to the end of the transaction: FOR NO KEY UPDATE
/// when `removing` (two concurrent removals of a user's last two groups must
/// not both pass the "never in no group" check), FOR KEY SHARE otherwise (the
/// user cannot be deleted between the check and the insert). A removal from
/// the admin group first takes `lock_admin_group`.
fn check_membership(
    conn: &mut Connection,
    tenant_id: i64,
    group_id: i64,
    user_id: i64,
    removing: bool,
) -> StoreResult<Result<(Level, bool), i32>> {
    // A tenant deletion locks the tenant's groups (admin, operator, viewer)
    // and then its users, so a membership change locks what it needs of
    // them in that order, to wait for a deletion instead of deadlocking with
    // it. Adding locks the group row before the user row (FOR KEY SHARE,
    // which the insert's foreign-key check takes anyway). Removing takes no
    // key lock on the group it removes from: it locks the admin group below
    // when it needs to, and two removals that both held a key lock would
    // deadlock upgrading it.
    let group_lock = if removing { "" } else { " FOR KEY SHARE" };
    let res = conn.exec_params(
        "check_membership group",
        &format!("SELECT {GROUP_COLUMNS} FROM groups WHERE group_id=$1{group_lock};"),
        params![group_id],
    )?;
    if res.rows() == 0 {
        return Ok(Err(0));
    }
    let group = row_to_group(&res, 0)?;
    if group.tenant_id != tenant_id {
        return Ok(Err(OUT_OF_SCOPE));
    }
    if removing {
        if group.level == Level::Admin {
            lock_admin_group(conn, tenant_id)?;
        }
        // Removing a user's last group puts them in the viewer group, and that
        // insert's foreign-key check takes a key lock on the viewer group row:
        // take it now, after the admin group and before the user.
        conn.exec_params(
            "check_membership viewer group",
            "SELECT 1 FROM groups WHERE tenant_id=$1::bigint AND level=$2::integer FOR KEY SHARE;",
            params![tenant_id, Level::Viewer.rank()],
        )?;
    }
    let sql = if removing {
        "SELECT tenant_id,built_in FROM users WHERE user_id=$1 FOR NO KEY UPDATE;"
    } else {
        "SELECT tenant_id,built_in FROM users WHERE user_id=$1 FOR KEY SHARE;"
    };
    let user = conn.exec_params("check_membership user", sql, params![user_id])?;
    if user.rows() == 0 {
        return Ok(Err(0));
    }
    if user.int64(0, 0)? != tenant_id {
        return Ok(Err(OUT_OF_SCOPE));
    }
    Ok(Ok((group.level, user.boolean(0, 1))))
}

/// The checks shared by disabling and deleting an account, run inside the
/// write transaction: 0 for an unknown or built-in user, [`OUT_OF_SCOPE`] for
/// a user of another tenant than `tenant_id`, [`LAST_ADMIN`] for the tenant's
/// last enabled admin, 1 to go ahead. The tenant's admin group is locked
/// before the last-admin check, which the write that follows then holds to the
/// end of the transaction (see `lock_admin_group`).
fn check_account_removal(conn: &mut Connection, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
    Ok(match user_tenant(conn, user_id, false)? {
        None => 0,
        Some((owner, _)) if owner != tenant_id => OUT_OF_SCOPE,
        Some((_, true)) => 0,
        Some(_) => {
            lock_admin_group(conn, tenant_id)?;
            if is_last_admin(conn, user_id)? { LAST_ADMIN } else { 1 }
        }
    })
}

/// Deletes every session of the user. A plain statement: the caller owns the
/// transaction.
fn delete_user_sessions(conn: &mut Connection, user_id: i64) -> StoreResult<()> {
    conn.exec_params(
        "delete_user_sessions",
        "DELETE FROM sessions WHERE user_id=$1::bigint;",
        params![user_id],
    )?;
    Ok(())
}

/// Disables the user as `Backend::disable_user` documents and, when
/// `revoke_sessions`, deletes the user's sessions in the same transaction
/// (#145): the users row first, then the sessions rows, the same two-statement
/// order as the password reset. The checks run in the transaction that does
/// the write.
fn disable_account(conn: &mut Connection, user_id: i64, tenant_id: i64, revoke_sessions: bool) -> StoreResult<i32> {
    // Rolls back unless commit() ran, whichever way this returns.
    let mut tx = Transaction::begin(conn)?;
    let verdict = check_account_removal(&mut tx, user_id, tenant_id)?;
    if verdict != 1 {
        return Ok(verdict);
    }
    // SEC-13/14: report affected rows so the API can reject no-ops.
    let changed = tx
        .exec_params(
            "disable_user",
            "UPDATE users SET disabled=TRUE WHERE user_id=$1::bigint AND built_in=FALSE;",
            params![user_id],
        )?
        .affected();
    if changed > 0 && revoke_sessions {
        delete_user_sessions(&mut tx, user_id)?;
    }
    tx.commit()?;
    Ok(changed)
}

/// Runs one UPDATE agents SET <column>=$1 WHERE agent_id=$2 with an int value.
fn update_agent_int(conn: &mut Connection, sql: &str, ctx: &str, agent_id: &str, value: i32) -> StoreResult<()> {
    conn.exec_params(ctx, sql, params![value, agent_id])?;
    Ok(())
}

fn acknowledge(
    conn: &mut Connection,
    alert_id: i64,
    username: &str,
    acknowledged_at: i64,
    note: &str,
) -> StoreResult<()> {
    conn.exec_params(
        "acknowledge_alert",
        "UPDATE alerts SET acknowledged_by=$1,acknowledged_at=$2,note=$3 WHERE alert_id=$4 AND deleted_at=0;",
        params![username, acknowledged_at, note, alert_id],
    )?;
    Ok(())
}

fn soft_delete(conn: &mut Connection, alert_id: i64, deleted_at: i64) -> StoreResult<()> {
    conn.exec_params(
        "soft_delete_alert",
        "UPDATE alerts SET deleted_at=$1 WHERE alert_id=$2;",
        params![deleted_at, alert_id],
    )?;
    Ok(())
}

// ── The store ─────────────────────────────────────────────────────────────────

pub struct PostgresStore {
    /// Owned handle: closed when the store is dropped, even if `connect` fails.
    conn: Connection,
}

impl PostgresStore {
    /// Connects, then creates the schema and bootstraps the global tenant and
    /// the built-in admin. Refuses a database an earlier release made.
    pub fn connect(dsn: &str, initial_admin_password: InitialAdminPassword<'_>) -> anyhow::Result<Self> {
        let mut conn = Connection::open(dsn)?;
        log::debug!("Opened PostgreSQL store dsn={}", redact_dsn(dsn));
        sodium::init().map_err(|_| anyhow::anyhow!("libsodium initialization failed"))?;
        // Several server nodes may start together (HA pair, rolling restart). One
        // transaction holds a transaction-scoped advisory lock while it creates
        // the schema and bootstraps, so the second node waits for the first instead of racing
        // it on CREATE or on the admin user, and a failed start leaves nothing half
        // done. The lock is transaction-scoped so it also works behind pgBouncer in
        // transaction pooling mode, where a session lock would not.
        let mut tx = Transaction::begin(&mut conn)?;
        tx.exec_params(
            "migration lock",
            "SELECT pg_advisory_xact_lock($1::bigint)",
            params![MIGRATION_LOCK_KEY],
        )?;
        schema::init_schema(&mut tx)?;
        schema::bootstrap_defaults(&mut tx, initial_admin_password)?;
        tx.commit()?;
        Ok(Self { conn })
    }

    /// Connects to a database a server has set up, to read it: no table or
    /// row is created and nothing is migrated. One with no tables
    /// ([`UNSET_DATABASE`]) and one this build refuses (ADR-0023) are errors.
    pub fn open_existing(dsn: &str) -> anyhow::Result<Self> {
        let mut conn = Connection::open(dsn)?;
        sodium::init().map_err(|_| anyhow::anyhow!("libsodium initialization failed"))?;
        if schema::existing_schema(&mut conn)? == ExistingSchema::Empty {
            anyhow::bail!(UNSET_DATABASE);
        }
        log::debug!("Opened the existing PostgreSQL store dsn={}", redact_dsn(dsn));
        Ok(Self { conn })
    }

    /// Process ID of the server backend serving this store's connection
    /// (PQbackendPID). For diagnostics and for tests that must name exactly
    /// which backend is waiting on a lock (pg_blocking_pids). Not part of Store.
    pub fn backend_pid(&self) -> i32 {
        self.conn.backend_pid()
    }

    /// Test seam, see [`raii::StatementHook`]. Unset in production.
    pub fn set_statement_hook(&mut self, hook: StatementHook) {
        self.conn.set_statement_hook(Some(hook));
    }
}

impl Drop for PostgresStore {
    fn drop(&mut self) {
        log::debug!("Closing PostgreSQL store");
    }
}

/// Limits a pending write's update to a record that is still a pending record of the same tenant, with
/// no key or the same key (`Backend::upsert_pending_agent`). Otherwise the update changes no row.
const PENDING_ONLY: &str = "
    WHERE agents.tenant_id=EXCLUDED.tenant_id AND NOT agents.approved AND NOT agents.rejected
      AND (agents.curve_public_key_z85='' OR agents.curve_public_key_z85=EXCLUDED.curve_public_key_z85)";

/// Inserts or updates the agent record `rec`: the body of `Backend::upsert_agent`, on `conn`, so a
/// transaction can run it too (`Backend::upsert_pending_agent`). With `pending_only`, an existing record
/// is updated only as [`PENDING_ONLY`] allows. The number of rows written: 0 or 1.
fn upsert_agent_on(conn: &mut Connection, rec: &AgentRecord, pending_only: bool) -> StoreResult<i32> {
    let cfg_json = json::dump(&rec.collector_config.to_json());
    let guard = if pending_only { PENDING_ONLY } else { "" };
    let res = conn.exec_params(
        "upsert_agent",
        &format!(
            r"
    INSERT INTO agents(agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,
        maintenance,maintenance_reason,maintenance_until,collection_interval,process_limit,
        first_seen,last_seen,cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,
        memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,
        disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,
        network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,
        collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address,tenant_id)
    VALUES($1,$2,$3,$4,$5::boolean,$6::boolean,$7::boolean,$8::boolean,$9,$10,$11,$12,$13,$14,
           $15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32)
    -- tenant_id is set once, when the agent enrolls (ADR-0021).
    ON CONFLICT(agent_id) DO UPDATE SET
        hostname=EXCLUDED.hostname,
        platform=EXCLUDED.platform,
        curve_public_key_z85=EXCLUDED.curve_public_key_z85,
        connected=EXCLUDED.connected,
        maintenance=EXCLUDED.maintenance,
        maintenance_reason=EXCLUDED.maintenance_reason,
        maintenance_until=EXCLUDED.maintenance_until,
        collection_interval=EXCLUDED.collection_interval,
        process_limit=EXCLUDED.process_limit,
        collector_config_json=EXCLUDED.collector_config_json,
        heartbeat_interval=EXCLUDED.heartbeat_interval,
        runbook_markdown=EXCLUDED.runbook_markdown,
        ip_address=CASE WHEN EXCLUDED.ip_address<>'' THEN EXCLUDED.ip_address ELSE agents.ip_address END,
        last_seen=EXCLUDED.last_seen{guard};
"
        ),
        params![
            rec.agent_id,
            rec.hostname,
            rec.platform,
            rec.curve_public_key_z85,
            rec.approved,
            rec.rejected,
            rec.connected,
            rec.maintenance,
            rec.maintenance_reason,
            rec.maintenance_until,
            rec.collection_interval,
            rec.process_limit,
            rec.first_seen,
            rec.last_seen,
            rec.cpu_warning_pct_of_avg,
            rec.cpu_degraded_pct_of_avg,
            rec.cpu_critical_pct_of_avg,
            rec.memory_warning_pct_of_avg,
            rec.memory_degraded_pct_of_avg,
            rec.memory_critical_pct_of_avg,
            rec.disk_warning_pct_of_avg,
            rec.disk_degraded_pct_of_avg,
            rec.disk_critical_pct_of_avg,
            rec.network_warning_pct_of_avg,
            rec.network_degraded_pct_of_avg,
            rec.network_critical_pct_of_avg,
            cfg_json,
            rec.description,
            rec.heartbeat_interval,
            rec.runbook_markdown,
            rec.ip_address,
            rec.tenant_id,
        ],
    )?;
    Ok(res.affected())
}

impl Backend for PostgresStore {
    // ── Agents ──────────────────────────────────────────────────────────────

    fn upsert_agent(&mut self, rec: &AgentRecord) -> StoreResult<()> {
        upsert_agent_on(&mut self.conn, rec, false).map(|_| ())
    }

    fn get_agent(&mut self, agent_id: &str) -> StoreResult<Option<AgentRecord>> {
        let res = self.conn.exec_params(
            "get_agent",
            &format!("{AGENT_SELECT} WHERE agent_id=$1;"),
            params![agent_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_agent(&res, 0).map(Some)
    }

    fn list_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let res = self.conn.exec(
            "list_agents",
            &format!("{AGENT_SELECT} ORDER BY last_seen DESC,agent_id COLLATE \"C\";"),
        )?;
        collect(&res, row_to_agent)
    }

    fn list_approved_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let res = self.conn.exec(
            "list_approved_agents",
            &format!(
                "{AGENT_SELECT} WHERE approved=TRUE AND rejected=FALSE ORDER BY last_seen DESC,agent_id COLLATE \"C\";"
            ),
        )?;
        collect(&res, row_to_agent)
    }

    fn list_pending_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let res = self.conn.exec(
            "list_pending_agents",
            &format!("{AGENT_SELECT} WHERE approved=FALSE AND rejected=FALSE ORDER BY first_seen DESC,agent_id COLLATE \"C\";"),
        )?;
        collect(&res, row_to_agent)
    }

    fn count_pending_agents(&mut self, tenant_id: i64) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "count_pending_agents",
            "SELECT COUNT(*) FROM agents WHERE tenant_id=$1 AND approved=FALSE AND rejected=FALSE;",
            params![tenant_id],
        )?;
        res.int64(0, 0)
    }

    fn approve_agent(&mut self, agent_id: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "approve_agent",
            "UPDATE agents SET approved=TRUE,rejected=FALSE WHERE agent_id=$1;",
            params![agent_id],
        )?;
        Ok(())
    }

    fn reject_agent(&mut self, agent_id: &str) -> StoreResult<bool> {
        let res = self.conn.exec_params(
            "reject_agent",
            "UPDATE agents SET approved=FALSE,rejected=TRUE WHERE agent_id=$1 AND approved=FALSE AND rejected=FALSE;",
            params![agent_id],
        )?;
        Ok(res.affected() != 0)
    }

    fn approve_pending_agent(&mut self, agent_id: &str) -> StoreResult<bool> {
        // Unknown, approved or rejected agents fail the guard and change nothing.
        let res = self.conn.exec_params(
            "approve_pending_agent",
            "UPDATE agents SET approved=TRUE,rejected=FALSE WHERE agent_id=$1 AND approved=FALSE AND rejected=FALSE;",
            params![agent_id],
        )?;
        Ok(res.affected() != 0)
    }

    fn delete_agent(&mut self, agent_id: &str) -> StoreResult<()> {
        // Rolls back unless commit() ran, so a failure part-way leaves the agent
        // and its silences, windows, runbooks and views all in place.
        let mut tx = Transaction::begin(&mut self.conn)?;
        // silences, maintenance_windows and runbooks have no foreign key to agents.
        for sql in [
            "DELETE FROM silences WHERE agent_id=$1;",
            "DELETE FROM maintenance_windows WHERE agent_id=$1;",
            "DELETE FROM runbooks WHERE agent_id=$1;",
            "DELETE FROM agents WHERE agent_id=$1;",
        ] {
            tx.exec_params("delete_agent", sql, params![agent_id])?;
        }

        // Views keep their agent ids inside config_json: drop the deleted id and
        // rewrite the row. A config that cannot be decoded and mentions the id
        // fails, which rolls the whole delete back (see remove_agent_from_view_config).
        let mut rewritten: Vec<(String, String)> = Vec::new();
        {
            // FOR UPDATE: a view saved by another node between this read and
            // the rewrite below would otherwise lose that save.
            let res = tx.exec(
                "delete_agent views",
                "SELECT view_id,config_json FROM views FOR UPDATE;",
            )?;
            for i in 0..res.rows() {
                if let Some(updated) =
                    remove_agent_from_view_config(&res.text(i, 1), agent_id).map_err(StoreError::Failed)?
                {
                    rewritten.push((res.text(i, 0), updated));
                }
            }
        }
        for (view_id, config_json) in &rewritten {
            tx.exec_params(
                "delete_agent view update",
                "UPDATE views SET config_json=$1 WHERE view_id=$2::bigint;",
                params![config_json, view_id],
            )?;
        }

        tx.commit()
    }

    fn mark_agents_offline_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "mark_agents_offline_before",
            "UPDATE agents SET connected=FALSE WHERE approved=TRUE AND connected=TRUE \
             AND last_seen>0 AND last_seen<$1 AND maintenance=FALSE;",
            params![cutoff_ms],
        )?;
        Ok(())
    }

    fn mark_agent_offline(&mut self, agent_id: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "mark_agent_offline",
            "UPDATE agents SET connected=FALSE WHERE agent_id=$1;",
            params![agent_id],
        )?;
        Ok(())
    }

    fn set_agent_maintenance(
        &mut self,
        agent_id: &str,
        maintenance: bool,
        reason: &str,
        until_ms: i64,
    ) -> StoreResult<()> {
        self.conn.exec_params(
            "set_agent_maintenance",
            SET_MAINTENANCE_SQL,
            params![maintenance, reason, until_ms, agent_id],
        )?;
        Ok(())
    }

    fn enter_agent_maintenance(
        &mut self,
        agent_id: &str,
        reason: &str,
        until_ms: i64,
        cleared_at: i64,
    ) -> StoreResult<()> {
        // Rolls back unless commit() ran: the agent is not left in maintenance
        // with its alerts still open.
        let mut tx = Transaction::begin(&mut self.conn)?;
        tx.exec_params(
            "enter_agent_maintenance",
            SET_MAINTENANCE_SQL,
            params![true, reason, until_ms, agent_id],
        )?;
        tx.exec_params(
            "enter_agent_maintenance clear",
            CLEAR_ACTIVE_ALERTS_SQL,
            params![cleared_at, agent_id],
        )?;
        tx.commit()
    }

    fn set_agent_thresholds(&mut self, rec: &AgentRecord) -> StoreResult<()> {
        self.conn.exec_params(
            "set_agent_thresholds",
            r"
        UPDATE agents SET
            cpu_warning_pct_of_avg=$1,cpu_degraded_pct_of_avg=$2,cpu_critical_pct_of_avg=$3,
            memory_warning_pct_of_avg=$4,memory_degraded_pct_of_avg=$5,memory_critical_pct_of_avg=$6,
            disk_warning_pct_of_avg=$7,disk_degraded_pct_of_avg=$8,disk_critical_pct_of_avg=$9,
            network_warning_pct_of_avg=$10,network_degraded_pct_of_avg=$11,network_critical_pct_of_avg=$12
        WHERE agent_id=$13;
    ",
            params![
                rec.cpu_warning_pct_of_avg,
                rec.cpu_degraded_pct_of_avg,
                rec.cpu_critical_pct_of_avg,
                rec.memory_warning_pct_of_avg,
                rec.memory_degraded_pct_of_avg,
                rec.memory_critical_pct_of_avg,
                rec.disk_warning_pct_of_avg,
                rec.disk_degraded_pct_of_avg,
                rec.disk_critical_pct_of_avg,
                rec.network_warning_pct_of_avg,
                rec.network_degraded_pct_of_avg,
                rec.network_critical_pct_of_avg,
                rec.agent_id,
            ],
        )?;
        Ok(())
    }

    fn set_agent_collector_config(&mut self, agent_id: &str, config: &CollectorConfig) -> StoreResult<()> {
        let cfg_json = json::dump(&config.to_json());
        self.conn.exec_params(
            "set_agent_collector_config",
            "UPDATE agents SET collector_config_json=$1 WHERE agent_id=$2;",
            params![cfg_json, agent_id],
        )?;
        Ok(())
    }

    fn touch_agent(&mut self, agent_id: &str, last_seen_ms: i64, connected: bool, ip_address: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "touch_agent",
            "UPDATE agents SET last_seen=$1,connected=$2::boolean,\
             ip_address=CASE WHEN $3::text<>'' THEN $3::text ELSE ip_address END WHERE agent_id=$4;",
            params![last_seen_ms, connected, ip_address, agent_id],
        )?;
        Ok(())
    }

    fn set_agent_collection_interval(&mut self, agent_id: &str, seconds: i32) -> StoreResult<()> {
        update_agent_int(
            &mut self.conn,
            "UPDATE agents SET collection_interval=$1 WHERE agent_id=$2;",
            "set_agent_collection_interval",
            agent_id,
            seconds,
        )
    }

    fn set_agent_heartbeat_interval(&mut self, agent_id: &str, seconds: i32) -> StoreResult<()> {
        update_agent_int(
            &mut self.conn,
            "UPDATE agents SET heartbeat_interval=$1 WHERE agent_id=$2;",
            "set_agent_heartbeat_interval",
            agent_id,
            seconds,
        )
    }

    fn set_agent_process_limit(&mut self, agent_id: &str, limit: i32) -> StoreResult<()> {
        update_agent_int(
            &mut self.conn,
            "UPDATE agents SET process_limit=$1 WHERE agent_id=$2;",
            "set_agent_process_limit",
            agent_id,
            limit,
        )
    }

    fn save_agent_configuration(&mut self, agent_id: &str, update: &AgentConfigUpdate) -> StoreResult<bool> {
        let cfg_json = json::dump(&update.collector_config.to_json());
        // A null runbook parameter keeps the stored runbook. One statement:
        // every part changes together or not at all.
        let params = [
            Some(update.collection_interval.to_string()),
            Some(update.heartbeat_interval.to_string()),
            Some(update.process_limit.to_string()),
            Some(cfg_json),
            update.runbook_markdown.clone(),
            Some(agent_id.to_string()),
        ];
        let res = self.conn.exec_params(
            "save_agent_configuration",
            "UPDATE agents SET collection_interval=$1,heartbeat_interval=$2,process_limit=$3,             collector_config_json=$4,runbook_markdown=COALESCE($5::text,runbook_markdown)              WHERE agent_id=$6;",
            &params,
        )?;
        Ok(res.affected() > 0)
    }

    fn set_agent_description(&mut self, agent_id: &str, description: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "set_agent_description",
            "UPDATE agents SET description=$1 WHERE agent_id=$2;",
            params![description, agent_id],
        )?;
        Ok(())
    }

    fn set_agent_runbook(&mut self, agent_id: &str, markdown: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "set_agent_runbook",
            "UPDATE agents SET runbook_markdown=$1 WHERE agent_id=$2;",
            params![markdown, agent_id],
        )?;
        Ok(())
    }

    // ── Tenants, groups and users ───────────────────────────────────────────

    fn create_tenant(&mut self, name: &str, created_at: i64) -> StoreResult<Option<i64>> {
        // Rolls back unless commit() ran: the tenant and its groups come together.
        let mut tx = Transaction::begin(&mut self.conn)?;
        let Some(tenant_id) = create_tenant_rows(&mut tx, None, name, false, created_at)? else {
            return Ok(None);
        };
        tx.commit()?;
        Ok(Some(tenant_id))
    }

    fn get_tenant(&mut self, tenant_id: i64) -> StoreResult<Option<TenantRecord>> {
        let res = self.conn.exec_params(
            "get_tenant",
            &format!("SELECT {TENANT_COLUMNS} FROM tenants WHERE tenant_id=$1;"),
            params![tenant_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_tenant(&res, 0).map(Some)
    }

    fn tenant_suspended(&mut self, tenant_id: i64) -> StoreResult<Option<bool>> {
        let res = self.conn.exec_params(
            "tenant_suspended",
            "SELECT suspended FROM tenants WHERE tenant_id=$1;",
            params![tenant_id],
        )?;
        Ok((res.rows() > 0).then(|| res.boolean(0, 0)))
    }

    fn list_tenants(&mut self) -> StoreResult<Vec<TenantRecord>> {
        let res = self.conn.exec(
            "list_tenants",
            &format!("SELECT {TENANT_COLUMNS} FROM tenants ORDER BY tenant_id;"),
        )?;
        collect(&res, row_to_tenant)
    }

    fn create_tenant_with_admin(
        &mut self,
        name: &str,
        admin_login: &str,
        password_hash: &str,
        created_at: i64,
    ) -> StoreResult<NewTenant> {
        // Rolls back unless commit() ran: the tenant, its groups and its admin
        // come together or not at all.
        let mut tx = Transaction::begin(&mut self.conn)?;
        let Some(tenant_id) = create_tenant_rows(&mut tx, None, name, false, created_at)? else {
            return Ok(NewTenant::NameTaken);
        };
        let Some(admin_user_id) = create_user_row(&mut tx, tenant_id, admin_login, password_hash, Level::Admin)? else {
            return Ok(NewTenant::LoginTaken);
        };
        tx.exec_params(
            "create_tenant_with_admin",
            "UPDATE users SET password_change_required=TRUE WHERE user_id=$1;",
            params![admin_user_id],
        )?;
        tx.commit()?;
        Ok(NewTenant::Created {
            tenant_id,
            admin_user_id,
        })
    }

    fn rename_tenant(&mut self, tenant_id: i64, name: &str) -> StoreResult<i32> {
        // One statement: the unique name decides a race with another rename or
        // a creation, and the loser's statement changes nothing.
        match self.conn.exec_params(
            "rename_tenant",
            "UPDATE tenants SET name=$1 WHERE tenant_id=$2;",
            params![name, tenant_id],
        ) {
            Ok(res) => Ok(i32::from(res.affected() > 0)),
            Err(StoreError::UniqueViolation(_)) => Ok(NAME_TAKEN),
            Err(error) => Err(error),
        }
    }

    fn get_enrollment_token(&mut self, tenant_id: i64) -> StoreResult<Option<EnrollmentToken>> {
        let res = self.conn.exec_params(
            "get_enrollment_token",
            "SELECT enrollment_token,enrollment_token_created_at FROM tenants WHERE tenant_id=$1;",
            params![tenant_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        Ok(Some(EnrollmentToken {
            token: res.text(0, 0),
            created_at: res.int64(0, 1)?,
        }))
    }

    fn replace_enrollment_token(&mut self, tenant_id: i64, created_at: i64) -> StoreResult<Option<EnrollmentToken>> {
        let (token, token_hash) = new_enrollment_token()?;
        let res = self.conn.exec_params(
            "replace_enrollment_token",
            "UPDATE tenants SET enrollment_token=$1,enrollment_token_hash=$2,enrollment_token_created_at=$3 \
             WHERE tenant_id=$4 RETURNING tenant_id;",
            params![token.as_str(), token_hash, created_at, tenant_id],
        )?;
        Ok((res.rows() > 0).then_some(EnrollmentToken { token, created_at }))
    }

    fn upsert_pending_agent(&mut self, rec: &AgentRecord, token: &str) -> StoreResult<PendingWrite> {
        let token_hash = enrollment_token_hash(token)?;
        let mut tx = Transaction::begin(&mut self.conn)?;
        // FOR SHARE conflicts with the UPDATE that replaces the token or
        // suspends the tenant: that one commits first, and the row read again
        // no longer matches, or it waits for this transaction.
        let current = tx.exec_params(
            "upsert_pending_agent tenant",
            "SELECT 1 FROM tenants WHERE tenant_id=$1 AND enrollment_token_hash=$2 AND NOT suspended FOR SHARE;",
            params![rec.tenant_id, token_hash],
        )?;
        if current.rows() == 0 {
            return Ok(PendingWrite::TokenChanged);
        }
        // ON CONFLICT DO UPDATE locks the agent's row, so the guard reads the
        // record as committed, not as this request saw it before.
        if upsert_agent_on(&mut tx, rec, true)? == 0 {
            return Ok(PendingWrite::RecordChanged);
        }
        tx.commit()?;
        Ok(PendingWrite::Stored)
    }

    fn find_enrollment_tenant(&mut self, token: &str) -> StoreResult<Option<EnrollmentTenant>> {
        let token_hash = enrollment_token_hash(token)?;
        let res = self.conn.exec_params(
            "find_enrollment_tenant",
            "SELECT tenant_id,suspended FROM tenants WHERE enrollment_token_hash=$1;",
            params![token_hash],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        Ok(Some(EnrollmentTenant {
            tenant_id: res.int64(0, 0)?,
            suspended: res.boolean(0, 1),
        }))
    }

    fn set_tenant_suspended(&mut self, tenant_id: i64, suspended: bool) -> StoreResult<i32> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        // The row lock conflicts with a sign-in's FOR SHARE of the tenant: a
        // sign-in that started first commits before this goes on, and its
        // session is deleted below; one that starts later sees the suspension.
        let row = tx.exec_params(
            "set_tenant_suspended",
            "SELECT is_global FROM tenants WHERE tenant_id=$1 FOR UPDATE;",
            params![tenant_id],
        )?;
        if row.rows() == 0 {
            return Ok(0);
        }
        if row.boolean(0, 0) {
            return Ok(BUILT_IN_TENANT);
        }
        tx.exec_params(
            "set_tenant_suspended",
            "UPDATE tenants SET suspended=$1::boolean WHERE tenant_id=$2;",
            params![suspended, tenant_id],
        )?;
        if suspended {
            // Its users are signed out; a resume does not bring them back.
            tx.exec_params(
                "set_tenant_suspended sessions",
                "DELETE FROM sessions WHERE user_id IN (SELECT user_id FROM users WHERE tenant_id=$1);",
                params![tenant_id],
            )?;
        }
        tx.commit()?;
        Ok(1)
    }

    fn delete_tenant(&mut self, tenant_id: i64) -> StoreResult<i32> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        // FOR UPDATE conflicts with the FOR KEY SHARE an agent's insert takes
        // on its tenant (foreign key), so an agent joining now either commits
        // first and is counted below, or waits and then fails on the deleted
        // tenant.
        let row = tx.exec_params(
            "delete_tenant",
            "SELECT is_global,suspended FROM tenants WHERE tenant_id=$1 FOR UPDATE;",
            params![tenant_id],
        )?;
        if row.rows() == 0 {
            return Ok(0);
        }
        if row.boolean(0, 0) {
            return Ok(BUILT_IN_TENANT);
        }
        let suspended = row.boolean(0, 1);
        let agents = tx
            .exec_params(
                "delete_tenant agents",
                "SELECT COUNT(*) FROM agents WHERE tenant_id=$1;",
                params![tenant_id],
            )?
            .int64(0, 0)?;
        if !suspended || agents > 0 {
            return Ok(TENANT_IN_USE);
        }
        // The membership and account changes lock the admin group row, then
        // the user, then sessions: take them in that order before the cascade,
        // so a change still in flight finishes first instead of deadlocking.
        tx.exec_params(
            "delete_tenant groups",
            "SELECT 1 FROM groups WHERE tenant_id=$1 ORDER BY level DESC FOR UPDATE;",
            params![tenant_id],
        )?;
        tx.exec_params(
            "delete_tenant users",
            "SELECT 1 FROM users WHERE tenant_id=$1 ORDER BY user_id FOR UPDATE;",
            params![tenant_id],
        )?;
        // Groups, users (and so memberships and sessions), views, silences,
        // maintenance windows and runbooks cascade.
        tx.exec_params(
            "delete_tenant",
            "DELETE FROM tenants WHERE tenant_id=$1;",
            params![tenant_id],
        )?;
        tx.commit()?;
        Ok(1)
    }

    fn list_groups(&mut self, tenant_id: i64) -> StoreResult<Vec<GroupRecord>> {
        let res = self.conn.exec_params(
            "list_groups",
            &format!("SELECT {GROUP_COLUMNS} FROM groups WHERE tenant_id=$1 ORDER BY level;"),
            params![tenant_id],
        )?;
        collect(&res, row_to_group)
    }

    fn get_group(&mut self, group_id: i64) -> StoreResult<Option<GroupRecord>> {
        let res = self.conn.exec_params(
            "get_group",
            &format!("SELECT {GROUP_COLUMNS} FROM groups WHERE group_id=$1;"),
            params![group_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_group(&res, 0).map(Some)
    }

    fn get_user_by_login(&mut self, login: &str) -> StoreResult<Option<UserRecord>> {
        let res = self.conn.exec_params(
            "get_user_by_login",
            &format!("{USER_SELECT} WHERE u.login_key=$1;"),
            params![login_key(login)],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_user(&res, 0).map(Some)
    }

    fn get_user(&mut self, user_id: i64) -> StoreResult<Option<UserRecord>> {
        let res = self.conn.exec_params(
            "get_user",
            &format!("{USER_SELECT} WHERE u.user_id=$1;"),
            params![user_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_user(&res, 0).map(Some)
    }

    fn list_users(&mut self, tenant_id: i64) -> StoreResult<Vec<UserRecord>> {
        // "C" collation keeps the order the same as SQLite's.
        let res = self.conn.exec_params(
            "list_users",
            &format!("{USER_SELECT} WHERE u.tenant_id=$1 ORDER BY u.login_key COLLATE \"C\";"),
            params![tenant_id],
        )?;
        collect(&res, row_to_user)
    }

    fn list_all_users(&mut self) -> StoreResult<Vec<UserRecord>> {
        // "C" collation keeps the order the same as SQLite's.
        let res = self.conn.exec(
            "list_all_users",
            &format!("{USER_SELECT} ORDER BY u.tenant_id, u.login_key COLLATE \"C\";"),
        )?;
        collect(&res, row_to_user)
    }

    fn create_user(
        &mut self,
        tenant_id: i64,
        login: &str,
        password_hash: &str,
        level: Level,
    ) -> StoreResult<Option<i64>> {
        // Rolls back unless commit() ran: the user and its group come together,
        // and an unknown tenant (a foreign-key error) leaves nothing.
        let mut tx = Transaction::begin(&mut self.conn)?;
        let Some(user_id) = create_user_row(&mut tx, tenant_id, login, password_hash, level)? else {
            return Ok(None);
        };
        tx.commit()?;
        Ok(Some(user_id))
    }

    fn get_user_groups(&mut self, user_id: i64) -> StoreResult<Vec<i64>> {
        let res = self.conn.exec_params(
            "get_user_groups",
            "SELECT group_id FROM user_groups WHERE user_id=$1 ORDER BY group_id;",
            params![user_id],
        )?;
        collect(&res, |r, row| r.int64(row, 0))
    }

    fn add_group_member(&mut self, tenant_id: i64, group_id: i64, user_id: i64) -> StoreResult<i32> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        if let Err(verdict) = check_membership(&mut tx, tenant_id, group_id, user_id, false)? {
            return Ok(verdict);
        }
        tx.exec_params(
            "add_group_member",
            "INSERT INTO user_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
            params![user_id, group_id],
        )?;
        tx.commit()?;
        Ok(1)
    }

    fn remove_group_member(&mut self, tenant_id: i64, group_id: i64, user_id: i64) -> StoreResult<i32> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        let (level, built_in) = match check_membership(&mut tx, tenant_id, group_id, user_id, true)? {
            Ok(found) => found,
            Err(verdict) => return Ok(verdict),
        };
        let res = tx.exec_params(
            "remove_group_member groups",
            "SELECT group_id FROM user_groups WHERE user_id=$1;",
            params![user_id],
        )?;
        let groups = collect(&res, |r, row| r.int64(row, 0))?;
        if !groups.contains(&group_id) {
            return Ok(1); // not a member: nothing to take away
        }
        let last_group = groups.len() == 1;
        if last_group && level == Level::Viewer {
            return Ok(ONLY_GROUP);
        }
        if level == Level::Admin && built_in {
            return Ok(BUILT_IN_ADMIN);
        }
        if level == Level::Admin && is_last_admin(&mut tx, user_id)? {
            return Ok(LAST_ADMIN);
        }
        tx.exec_params(
            "remove_group_member",
            "DELETE FROM user_groups WHERE user_id=$1 AND group_id=$2;",
            params![user_id, group_id],
        )?;
        if last_group {
            // A user is never in no group: the last one gone, they view.
            tx.exec_params(
                "remove_group_member viewer",
                "INSERT INTO user_groups(user_id,group_id) SELECT $1::bigint,group_id FROM groups \
                 WHERE tenant_id=$2::bigint AND level=$3::integer ON CONFLICT DO NOTHING;",
                params![user_id, tenant_id, Level::Viewer.rank()],
            )?;
        }
        tx.commit()?;
        Ok(1)
    }

    /// Disables a non-built-in user. Returns the affected row count, so 0 means
    /// an unknown id or a built-in user, [`OUT_OF_SCOPE`] a user of another
    /// tenant, and [`LAST_ADMIN`] the tenant's only enabled admin.
    fn disable_user(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        disable_account(&mut self.conn, user_id, tenant_id, false)
    }

    fn enable_user(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        match user_tenant(&mut tx, user_id, true)? {
            None => return Ok(0),
            Some((owner, _)) if owner != tenant_id => return Ok(OUT_OF_SCOPE),
            Some(_) => {}
        }
        let changed = tx
            .exec_params(
                "enable_user",
                "UPDATE users SET disabled=FALSE WHERE user_id=$1;",
                params![user_id],
            )?
            .affected();
        tx.commit()?;
        Ok(changed)
    }

    /// Deletes a non-built-in user. Returns the affected row count, so 0 means
    /// an unknown id or a built-in user, [`OUT_OF_SCOPE`] a user of another
    /// tenant, and [`LAST_ADMIN`] the tenant's only enabled admin.
    fn delete_user(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        let verdict = check_account_removal(&mut tx, user_id, tenant_id)?;
        if verdict != 1 {
            return Ok(verdict);
        }
        // Sessions and memberships go with the row (ON DELETE CASCADE).
        let changed = tx
            .exec_params(
                "delete_user",
                "DELETE FROM users WHERE user_id=$1 AND built_in=FALSE;",
                params![user_id],
            )?
            .affected();
        // A private view is its owner's alone: nobody else can see, edit or
        // delete it, so it goes with the user. Public views stay with the
        // tenant.
        if changed > 0 {
            tx.exec_params(
                "delete_user_private_views",
                "DELETE FROM views WHERE owner_user_id=$1 AND is_public=FALSE;",
                params![user_id],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    fn update_user_password(&mut self, user_id: i64, password_hash: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "update_user_password",
            "UPDATE users SET password_hash=$1,password_change_required=FALSE WHERE user_id=$2;",
            params![password_hash, user_id],
        )?;
        Ok(())
    }

    // ── Sessions ────────────────────────────────────────────────────────────

    fn create_session(&mut self, session: &SessionRecord) -> StoreResult<()> {
        let token_hash = hashed_token(&session.token)?;
        self.conn.exec_params(
            "create_session",
            "INSERT INTO sessions(token,user_id,created_at,expires_at) VALUES($1,$2,$3,$4) \
             ON CONFLICT(token) DO UPDATE SET user_id=EXCLUDED.user_id,created_at=EXCLUDED.created_at,\
             expires_at=EXCLUDED.expires_at;",
            params![token_hash, session.user_id, session.created_at, session.expires_at],
        )?;
        Ok(())
    }

    /// Returns the session only while it is unexpired, its user is enabled and
    /// its tenant is not suspended; otherwise `None`.
    fn get_session(&mut self, token: &str, now_ms: i64) -> StoreResult<Option<SessionRecord>> {
        let token_hash = hashed_token(token)?;
        let res = self.conn.exec_params(
            "get_session",
            r"
        SELECT s.token,u.user_id,u.login,u.tenant_id,t.is_global,
               COALESCE((SELECT MAX(g.level) FROM user_groups ug JOIN groups g ON g.group_id=ug.group_id
                         WHERE ug.user_id=u.user_id),1),
               s.created_at,s.expires_at
        FROM sessions s JOIN users u ON u.user_id=s.user_id JOIN tenants t ON t.tenant_id=u.tenant_id
        WHERE s.token=$1 AND s.expires_at>$2 AND u.disabled=FALSE AND t.suspended=FALSE;
    ",
            params![token_hash, now_ms],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        // The row holds the hash; the caller's own token goes back out so that
        // passing it to another store call hashes it only once.
        Ok(Some(SessionRecord {
            token: token.to_string(),
            user_id: res.int64(0, 1)?,
            login: res.text(0, 2),
            tenant_id: res.int64(0, 3)?,
            user_tenant_id: res.int64(0, 3)?,
            global: res.boolean(0, 4),
            level: level_at(&res, 0, 5)?,
            created_at: res.int64(0, 6)?,
            expires_at: res.int64(0, 7)?,
        }))
    }

    fn delete_session(&mut self, token: &str) -> StoreResult<()> {
        let token_hash = hashed_token(token)?;
        self.conn.exec_params(
            "delete_session",
            "DELETE FROM sessions WHERE token=$1;",
            params![token_hash],
        )?;
        Ok(())
    }

    /// Revokes all of a user's sessions except keep_token (empty keeps none).
    fn delete_sessions_for_user(&mut self, user_id: i64, keep_token: &str) -> StoreResult<i32> {
        let kept_hash = hashed_kept_token(keep_token)?;
        let res = self.conn.exec_params(
            "delete_sessions_for_user",
            "DELETE FROM sessions WHERE user_id=$1 AND token<>$2;",
            params![user_id, kept_hash],
        )?;
        Ok(res.affected())
    }

    fn delete_expired_sessions(&mut self, now_ms: i64) -> StoreResult<i32> {
        // SKIP LOCKED: an expired row that another transaction holds (a password
        // change holds the caller's session FOR SHARE while it deletes the user's
        // other sessions) is left for a later purge instead of waited for, so the
        // purge can never hold some of a user's rows while waiting on another.
        let res = self.conn.exec_params(
            "delete_expired_sessions",
            "DELETE FROM sessions WHERE token IN \
             (SELECT token FROM sessions WHERE expires_at<=$1::bigint FOR UPDATE SKIP LOCKED);",
            params![now_ms],
        )?;
        Ok(res.affected())
    }

    fn create_session_if_credentials_current(
        &mut self,
        session: &SessionRecord,
        password_hash: &str,
    ) -> StoreResult<bool> {
        let token_hash = hashed_token(&session.token)?;
        // Under READ COMMITTED a plain INSERT ... SELECT reads users from the
        // statement's snapshot without locking the row, so a reset or disable that
        // commits (and deletes the user's sessions) in between would leave this
        // new session behind. FOR SHARE locks the row first: it conflicts with the
        // reset's UPDATE (FOR NO KEY UPDATE; FOR KEY SHARE would not), so a login
        // that arrives during a change waits for it and then re-checks the updated
        // row (and inserts nothing), while a login that wins commits before the
        // change's UPDATE can proceed. The change then deletes the sessions in a
        // later statement, with a fresh snapshot that sees this row. The tenant
        // row is locked the same way against a suspension, which updates it and
        // then deletes the tenant's sessions.
        let res = self.conn.exec_params(
            "create_session_if_credentials_current",
            "WITH u AS (SELECT usr.user_id FROM users usr JOIN tenants t ON t.tenant_id=usr.tenant_id \
             WHERE usr.user_id=$2::bigint AND usr.password_hash=$5 AND usr.disabled=FALSE AND t.suspended=FALSE \
             FOR SHARE OF usr, t) \
             INSERT INTO sessions(token,user_id,created_at,expires_at) \
             SELECT $1::text,user_id,$3::bigint,$4::bigint FROM u \
             ON CONFLICT DO NOTHING;",
            params![
                token_hash,
                session.user_id,
                session.created_at,
                session.expires_at,
                password_hash
            ],
        )?;
        Ok(res.affected() > 0)
    }

    fn update_user_password_and_revoke_sessions(
        &mut self,
        user_id: i64,
        password_hash: &str,
        keep_token: &str,
    ) -> StoreResult<Option<i32>> {
        // UPDATE first, then DELETE as a separate statement in the same
        // transaction: the DELETE gets a new snapshot after the UPDATE holds the
        // row lock, so it sees every session a concurrent login committed first.
        let mut tx = Transaction::begin(&mut self.conn)?;
        let upd = tx.exec_params(
            "update_user_password_and_revoke_sessions update",
            "UPDATE users SET password_hash=$1,password_change_required=TRUE WHERE user_id=$2::bigint;",
            params![password_hash, user_id],
        )?;
        if upd.affected() == 0 {
            tx.commit()?;
            return Ok(None); // no such user
        }
        let kept_hash = hashed_kept_token(keep_token)?;
        let revoked = tx
            .exec_params(
                "update_user_password_and_revoke_sessions delete",
                "DELETE FROM sessions WHERE user_id=$1::bigint AND token<>$2;",
                params![user_id, kept_hash],
            )?
            .affected();
        tx.commit()?;
        Ok(Some(revoked))
    }

    fn update_user_password_if_current_and_revoke_sessions(
        &mut self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
        caller_token: &str,
        clock: WallClock<'_>,
    ) -> StoreResult<PasswordChangeResult> {
        // An empty caller_token hashes to "" and matches no session.
        let caller_hash = hashed_kept_token(caller_token)?;
        let result = |status| PasswordChangeResult { status, revoked: 0 };
        let mut tx = Transaction::begin(&mut self.conn)?;
        // The statements below can wait for row locks, and time passes while they
        // do, so expiry is judged on a fresh reading again before the commit.
        let now = clock();
        // Every condition is in the one statement. If an admin reset or a disable
        // holds the row lock, this waits for it and re-evaluates the WHERE against
        // the committed row (READ COMMITTED), so a changed hash or a disabled
        // user updates nothing. A disable also deletes the caller's session, and a
        // later enable does not bring it back, so the EXISTS still fails after a
        // disable and enable that both committed before this statement started.
        // A session is valid while expires_at > now, the same test get_session
        // applies, so an expired session cannot finish a change either.
        let upd = tx.exec_params(
            "update_user_password_if_current update",
            "UPDATE users SET password_hash=$1,password_change_required=FALSE \
             WHERE user_id=$2::bigint AND password_hash=$3 AND disabled=FALSE \
             AND EXISTS (SELECT 1 FROM sessions \
             WHERE sessions.token=$4 AND sessions.user_id=users.user_id \
             AND sessions.expires_at>$5::bigint);",
            params![new_hash, user_id, expected_hash, caller_hash, now],
        )?;
        if upd.affected() == 0 {
            // Nothing written; the guard rolls back. A changed hash is reported
            // before an ended session, because an admin reset also revokes the
            // caller's session and the conflict is the more useful answer.
            let stored = tx.exec_params(
                "update_user_password_if_current stored hash",
                "SELECT password_hash FROM users WHERE user_id=$1::bigint;",
                params![user_id],
            )?;
            if stored.rows() == 0 {
                return Ok(result(PasswordChangeStatus::UserNotFound));
            }
            if expected_hash != stored.text(0, 0) {
                return Ok(result(PasswordChangeStatus::PasswordChanged));
            }
            return Ok(result(PasswordChangeStatus::SessionEnded));
        }
        // The EXISTS above reads the caller's session without locking it, so a
        // sign-out on another node could delete that row and commit before this
        // transaction does. Locking the row FOR SHARE closes that gap: a delete
        // already in flight makes this wait, and READ COMMITTED re-checks the row
        // once it commits, so a committed sign-out returns no row and the change
        // is refused; a delete that starts later waits for this commit. The lock
        // order is the users row (taken by the UPDATE) and then the sessions row,
        // the same order a disable or an admin reset uses; a sign-out locks only
        // the sessions row, and the expired-session purge skips locked rows. No
        // pair of these can deadlock. The lock also keeps expires_at fixed, so it
        // is read here and compared with the clock just before the commit.
        let lock = tx.exec_params(
            "update_user_password_if_current lock session",
            "SELECT expires_at FROM sessions WHERE token=$1 AND user_id=$2::bigint FOR SHARE;",
            params![caller_hash, user_id],
        )?;
        if lock.rows() == 0 {
            return Ok(result(PasswordChangeStatus::SessionEnded)); // the guard rolls back the UPDATE
        }
        let caller_expires_at = lock.int64(0, 0)?;
        let del = tx.exec_params(
            "update_user_password_if_current delete",
            "DELETE FROM sessions WHERE user_id=$1::bigint AND token<>$2;",
            params![user_id, caller_hash],
        )?;
        // Final check, after every statement that could wait: the caller's
        // session must still be valid now (expires_at > now, as get_session
        // checks). Otherwise the guard rolls back the UPDATE and the DELETE.
        if caller_expires_at <= clock() {
            return Ok(result(PasswordChangeStatus::SessionEnded));
        }
        let revoked = del.affected();
        tx.commit()?;
        Ok(PasswordChangeResult {
            status: PasswordChangeStatus::Changed,
            revoked,
        })
    }

    fn update_user_password_if_current_and_create_session(
        &mut self,
        session: &SessionRecord,
        expected_hash: &str,
        new_hash: &str,
    ) -> StoreResult<Option<i32>> {
        let token_hash = hashed_token(&session.token)?;
        let mut tx = Transaction::begin(&mut self.conn)?;
        // The tenant row first, FOR SHARE, as a plain sign-in takes it: a
        // suspension (which updates the row, then ends the tenant's sessions)
        // that started first is waited for and then seen, and one that starts
        // later waits for this to commit and then ends the session started
        // here. A suspended tenant's user signs in no more with a new password
        // than without one.
        let tenant = tx.exec_params(
            "update_user_password_if_current_and_create_session tenant",
            "SELECT t.suspended FROM tenants t JOIN users u ON u.tenant_id=t.tenant_id \
             WHERE u.user_id=$1::bigint FOR SHARE OF t;",
            params![session.user_id],
        )?;
        if tenant.rows() == 0 || tenant.boolean(0, 0) {
            return Ok(None); // the guard rolls back
        }
        // Every other condition is in the one statement. If a reset or a disable
        // holds the row lock, this waits for it and re-evaluates the WHERE
        // against the committed row (READ COMMITTED), so a changed hash or a
        // disabled user updates nothing.
        let upd = tx.exec_params(
            "update_user_password_if_current_and_create_session update",
            "UPDATE users SET password_hash=$1,password_change_required=FALSE              WHERE user_id=$2::bigint AND password_hash=$3 AND disabled=FALSE;",
            params![new_hash, session.user_id, expected_hash],
        )?;
        if upd.affected() == 0 {
            return Ok(None); // the guard rolls back
        }
        // A separate statement, so its snapshot is taken after the UPDATE holds
        // the row lock: it sees every session a concurrent sign-in committed
        // first, and a later sign-in waits on the row lock (FOR SHARE) and then
        // finds the new hash.
        let revoked = tx
            .exec_params(
                "update_user_password_if_current_and_create_session delete",
                "DELETE FROM sessions WHERE user_id=$1::bigint;",
                params![session.user_id],
            )?
            .affected();
        tx.exec_params(
            "update_user_password_if_current_and_create_session insert",
            "INSERT INTO sessions(token,user_id,created_at,expires_at)              VALUES($1,$2::bigint,$3::bigint,$4::bigint);",
            params![token_hash, session.user_id, session.created_at, session.expires_at],
        )?;
        tx.commit()?;
        Ok(Some(revoked))
    }

    fn enable_user_and_revoke_sessions(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<Option<i32>> {
        // One transaction covers the tenant check, the enable and the revocation:
        // the users row first (held from the check on), then the sessions rows,
        // in the order every other session-revoking change uses.
        let mut tx = Transaction::begin(&mut self.conn)?;
        match user_tenant(&mut tx, user_id, true)? {
            None => return Ok(None),
            Some((owner, _)) if owner != tenant_id => return Ok(Some(OUT_OF_SCOPE)),
            Some(_) => {}
        }
        // Only a disabled user changes, so a retried enable is not a transition.
        let changed = tx
            .exec_params(
                "enable_user_and_revoke_sessions update",
                "UPDATE users SET disabled=FALSE WHERE user_id=$1::bigint AND disabled=TRUE;",
                params![user_id],
            )?
            .affected();
        let revoked = if changed > 0 {
            tx.exec_params(
                "enable_user_and_revoke_sessions delete",
                "DELETE FROM sessions WHERE user_id=$1::bigint;",
                params![user_id],
            )?
            .affected()
        } else {
            0 // already enabled: success, nothing revoked, nothing written
        };
        tx.commit()?;
        Ok(Some(revoked))
    }

    fn disable_user_and_revoke_sessions(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        // Same order as disable_user (admin group lock, checks, guarded UPDATE of the users row), then the
        // sessions rows: the same two-statement order as the password reset, for the same reason.
        disable_account(&mut self.conn, user_id, tenant_id, true)
    }

    // ── Metrics ─────────────────────────────────────────────────────────────

    fn insert_metrics(&mut self, row: &MetricsRow) -> StoreResult<()> {
        // A BYTEA parameter in its hex text form.
        let hex = format!("\\x{}", sodium::to_hex(&row.metrics_cbor));
        self.conn.exec_params(
            "insert_metrics",
            "INSERT INTO metrics(agent_id,timestamp_ms,metrics_cbor) VALUES($1,$2,$3);",
            params![row.agent_id, row.timestamp_ms, hex],
        )?;
        Ok(())
    }

    fn get_metrics(&mut self, agent_id: &str, limit: i32) -> StoreResult<Vec<MetricsRow>> {
        if limit <= 0 {
            return Ok(Vec::new()); // same on every backend: a non-positive limit returns nothing
        }
        let res = self.conn.exec_params(
            "get_metrics",
            "SELECT agent_id,timestamp_ms,metrics_cbor FROM metrics WHERE agent_id=$1 \
             ORDER BY timestamp_ms DESC,id DESC LIMIT $2;",
            params![agent_id, limit],
        )?;
        collect(&res, row_to_metrics)
    }

    fn get_metrics_in_window(
        &mut self,
        agent_id: &str,
        since_ms: i64,
        until_ms: i64,
        limit: i32,
    ) -> StoreResult<Vec<MetricsRow>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        // The newest `limit` rows (a baseline built from stale data is wrong),
        // returned oldest first: identical to SqliteStore.
        let res = self.conn.exec_params(
            "get_metrics_in_window",
            "SELECT agent_id,timestamp_ms,metrics_cbor FROM (\
             SELECT id,agent_id,timestamp_ms,metrics_cbor FROM metrics \
             WHERE agent_id=$1 AND timestamp_ms>=$2 AND timestamp_ms<=$3 \
             ORDER BY timestamp_ms DESC,id DESC LIMIT $4) newest \
             ORDER BY timestamp_ms ASC,id ASC;",
            params![agent_id, since_ms, until_ms, limit],
        )?;
        collect(&res, row_to_metrics)
    }

    fn sample_metrics(
        &mut self,
        agent_id: &str,
        since_ms: i64,
        until_ms: i64,
        step_ms: i64,
    ) -> StoreResult<Vec<MetricsRow>> {
        if step_ms <= 0 {
            return Ok(Vec::new());
        }
        let res = self.conn.exec_params(
            "sample_metrics",
            "WITH RECURSIVE picked(ts) AS (\
             SELECT MIN(timestamp_ms) FROM metrics \
             WHERE agent_id=$1 AND timestamp_ms>=$2 AND timestamp_ms<=$3 \
             UNION ALL \
             SELECT (SELECT MIN(timestamp_ms) FROM metrics \
             WHERE agent_id=$1 AND timestamp_ms>=(picked.ts/$4+1)*$4 AND timestamp_ms<=$3) \
             FROM picked WHERE picked.ts IS NOT NULL) \
             SELECT m.agent_id,m.timestamp_ms,m.metrics_cbor FROM picked \
             JOIN metrics m ON m.id=(SELECT MAX(id) FROM metrics WHERE agent_id=$1 AND timestamp_ms=picked.ts) \
             ORDER BY m.timestamp_ms ASC;",
            params![agent_id, since_ms, until_ms, step_ms],
        )?;
        collect(&res, row_to_metrics)
    }

    fn latest_metrics(&mut self) -> StoreResult<Vec<MetricsRow>> {
        let res = self.conn.exec(
            "latest_metrics",
            r#"
        SELECT agent_id, timestamp_ms, metrics_cbor FROM (
            SELECT DISTINCT ON (m.agent_id) m.agent_id, m.timestamp_ms, m.metrics_cbor
            FROM metrics m
            ORDER BY m.agent_id, m.timestamp_ms DESC, m.id DESC
        ) latest
        ORDER BY agent_id COLLATE "C";
    "#,
        )?;
        collect(&res, row_to_metrics)
    }

    fn prune_metrics_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        // Batches keep each statement (and its locks and WAL) bounded on a large table.
        loop {
            let res = self.conn.exec_params(
                "prune_metrics_before",
                "DELETE FROM metrics WHERE id IN \
                 (SELECT id FROM metrics WHERE timestamp_ms<$1 LIMIT $2);",
                params![cutoff_ms, PRUNE_BATCH_ROWS],
            )?;
            if res.affected() < PRUNE_BATCH_ROWS {
                return Ok(());
            }
        }
    }

    fn prune_status_history_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        // The newest row per indicator is the indicator's current state: keep it.
        self.conn.exec_params(
            "prune_status_history_before",
            "DELETE FROM status_history WHERE created_at<$1 AND id NOT IN \
             (SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator);",
            params![cutoff_ms],
        )?;
        Ok(())
    }

    fn prune_alerts_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        // Open alerts (not acknowledged, not soft-deleted) are never pruned.
        self.conn.exec_params(
            "prune_alerts_before",
            "DELETE FROM alerts WHERE created_at<$1 AND (acknowledged_at>0 OR deleted_at>0);",
            params![cutoff_ms],
        )?;
        Ok(())
    }

    fn prune_log_matches_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "prune_log_matches_before",
            "DELETE FROM log_matches WHERE created_at<$1;",
            params![cutoff_ms],
        )?;
        Ok(())
    }

    fn prune_silences_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "prune_silences_before",
            "DELETE FROM silences WHERE until_ms<$1;",
            params![cutoff_ms],
        )?;
        Ok(())
    }

    fn prune_maintenance_windows_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "prune_maintenance_windows_before",
            "DELETE FROM maintenance_windows WHERE end_ms<$1;",
            params![cutoff_ms],
        )?;
        Ok(())
    }

    fn count_metrics_in_window(&mut self, agent_id: &str, since_ms: i64, until_ms: i64) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "count_metrics_in_window",
            "SELECT COUNT(*) FROM metrics WHERE agent_id=$1 AND timestamp_ms>=$2 AND timestamp_ms<=$3;",
            params![agent_id, since_ms, until_ms],
        )?;
        res.int64(0, 0)
    }

    // ── Status history ──────────────────────────────────────────────────────

    fn insert_status_history(&mut self, row: &StatusHistoryRow) -> StoreResult<()> {
        insert_status_history_row(&mut self.conn, row)
    }

    fn insert_status_history_with_alert(&mut self, row: &StatusHistoryRow, alert: &AlertRecord) -> StoreResult<i64> {
        // Rolls back unless commit() ran: no transition is recorded without
        // its alert.
        let mut tx = Transaction::begin(&mut self.conn)?;
        insert_status_history_row(&mut tx, row)?;
        let alert_id = insert_alert_row(&mut tx, alert)?;
        tx.commit()?;
        Ok(alert_id)
    }

    fn latest_status_for_indicator(
        &mut self,
        agent_id: &str,
        indicator: &str,
    ) -> StoreResult<Option<StatusHistoryRow>> {
        let res = self.conn.exec_params(
            "latest_status_for_indicator",
            "SELECT id,agent_id,indicator,old_status,new_status,message,created_at \
             FROM status_history WHERE agent_id=$1 AND indicator=$2 ORDER BY created_at DESC,id DESC LIMIT 1;",
            params![agent_id, indicator],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_status_history(&res, 0).map(Some)
    }

    fn list_status_history(&mut self, agent_id: &str, limit: i32) -> StoreResult<Vec<StatusHistoryRow>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let res = self.conn.exec_params(
            "list_status_history",
            "SELECT id,agent_id,indicator,old_status,new_status,message,created_at \
             FROM status_history WHERE agent_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2;",
            params![agent_id, limit],
        )?;
        collect(&res, row_to_status_history)
    }

    fn latest_status_per_indicator(&mut self, agent_id: &str) -> StoreResult<Vec<StatusHistoryRow>> {
        let res = self.conn.exec_params(
            "latest_status_per_indicator",
            "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM status_history \
             WHERE agent_id=$1 AND id IN (SELECT MAX(id) FROM status_history WHERE agent_id=$1 \
             GROUP BY indicator);",
            params![agent_id],
        )?;
        collect(&res, row_to_status_history)
    }

    fn first_status_per_indicator(&mut self, agent_id: &str) -> StoreResult<Vec<(String, i64)>> {
        let res = self.conn.exec_params(
            "first_status_per_indicator",
            "SELECT indicator,MIN(created_at) FROM status_history WHERE agent_id=$1 \
             GROUP BY indicator ORDER BY indicator COLLATE \"C\";",
            params![agent_id],
        )?;
        collect(&res, |r, row| Ok((r.text(row, 0), r.int64(row, 1)?)))
    }

    fn latest_indicator_status_all(&mut self) -> StoreResult<Vec<IndicatorStatusRow>> {
        // MAX(id) is the newest row of each (agent, indicator); "C" collation keeps the order the same as SQLite's.
        let res = self.conn.exec(
            "latest_indicator_status_all",
            "SELECT agent_id,indicator,new_status FROM status_history WHERE id IN \
             (SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator) \
             ORDER BY agent_id COLLATE \"C\", indicator COLLATE \"C\";",
        )?;
        collect(&res, |r, row| {
            Ok(IndicatorStatusRow {
                agent_id: r.text(row, 0),
                indicator: r.text(row, 1),
                new_status: r.text(row, 2),
            })
        })
    }

    // ── Pending status ──────────────────────────────────────────────────────

    fn get_pending_status(&mut self, agent_id: &str, indicator: &str) -> StoreResult<Option<PendingStatusRecord>> {
        let res = self.conn.exec_params(
            "get_pending_status",
            "SELECT agent_id,indicator,target_status,count FROM pending_status WHERE agent_id=$1 AND indicator=$2;",
            params![agent_id, indicator],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        Ok(Some(PendingStatusRecord {
            agent_id: res.text(0, 0),
            indicator: res.text(0, 1),
            target_status: res.text(0, 2),
            count: res.int(0, 3)?,
        }))
    }

    fn set_pending_status(
        &mut self,
        agent_id: &str,
        indicator: &str,
        target_status: &str,
        count: i32,
    ) -> StoreResult<()> {
        self.conn.exec_params(
            "set_pending_status",
            r"
        INSERT INTO pending_status(agent_id,indicator,target_status,count)
        VALUES($1,$2,$3,$4)
        ON CONFLICT(agent_id,indicator) DO UPDATE SET target_status=$3,count=$4;
    ",
            params![agent_id, indicator, target_status, count],
        )?;
        Ok(())
    }

    fn clear_pending_status(&mut self, agent_id: &str, indicator: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "clear_pending_status",
            "DELETE FROM pending_status WHERE agent_id=$1 AND indicator=$2;",
            params![agent_id, indicator],
        )?;
        Ok(())
    }

    // ── Alerts ──────────────────────────────────────────────────────────────

    fn insert_alert(&mut self, alert: &AlertRecord) -> StoreResult<i64> {
        insert_alert_row(&mut self.conn, alert)
    }

    fn insert_heartbeat_alert_if_absent(&mut self, alert: &AlertRecord) -> StoreResult<i64> {
        // READ COMMITTED lets two server nodes both see "no live alert" and both
        // insert. A transaction-scoped advisory lock keyed on the agent serialises
        // them: the second node waits, then its INSERT's fresh snapshot sees the
        // first node's committed row. No unique index, so this also works on a
        // database that already holds duplicates. (SQLite has a single writer, so
        // its single statement is enough.)
        let mut tx = Transaction::begin(&mut self.conn)?;
        let lock_key = format!("thewatcher:heartbeat:{}", alert.agent_id);
        tx.exec_params(
            "insert_heartbeat_alert_if_absent lock",
            "SELECT pg_advisory_xact_lock(hashtext($1));",
            params![lock_key],
        )?;
        let res = tx.exec_params(
            "insert_heartbeat_alert_if_absent",
            r"
        INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,
            acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url)
        SELECT $1::text,'Heartbeat',$2,$3,$4,$5::bigint,$6,$7::bigint,$8::bigint,$9,$10::bigint,$11
        WHERE NOT EXISTS (
            SELECT 1 FROM alerts WHERE agent_id=$1::text AND indicator='Heartbeat' AND deleted_at=0
        )
        RETURNING alert_id;
    ",
            params![
                alert.agent_id,
                alert.old_status,
                alert.new_status,
                alert.message,
                alert.created_at,
                alert.acknowledged_by,
                alert.acknowledged_at,
                alert.deleted_at,
                alert.note,
                alert.escalated_at,
                alert.runbook_url,
            ],
        )?;
        let alert_id = if res.rows() > 0 { res.int64(0, 0)? } else { 0 };
        tx.commit()?;
        Ok(alert_id)
    }

    fn list_alerts(&mut self, include_deleted: bool) -> StoreResult<Vec<AlertRecord>> {
        let sql = if include_deleted {
            format!("{ALERT_SELECT} ORDER BY created_at DESC,alert_id DESC;")
        } else {
            format!("{ALERT_SELECT} WHERE deleted_at=0 ORDER BY created_at DESC,alert_id DESC;")
        };
        let res = self.conn.exec("list_alerts", &sql)?;
        collect(&res, row_to_alert)
    }

    fn list_unacknowledged_alerts(&mut self) -> StoreResult<Vec<AlertRecord>> {
        let res = self.conn.exec(
            "list_unacknowledged_alerts",
            &format!("{ALERT_SELECT} WHERE deleted_at=0 AND acknowledged_at=0 ORDER BY created_at DESC,alert_id DESC;"),
        )?;
        collect(&res, row_to_alert)
    }

    fn query_alerts(&mut self, query: &AlertQuery) -> StoreResult<Vec<AlertRecord>> {
        let mut sql = format!("{ALERT_JOIN_SELECT} WHERE TRUE");
        // Parameters are collected in order; each placeholder gets the next number.
        let mut values: Vec<Option<String>> = Vec::new();
        let mut placeholder = |value: String| {
            values.push(Some(value));
            format!("${}", values.len())
        };
        if !query.include_deleted {
            sql += " AND a.deleted_at=0";
        }
        if query.unacknowledged_only {
            sql += " AND a.acknowledged_at=0";
        }
        if query.tenant_id > 0 {
            // `g` is the alert's agent (ALERT_JOIN_SELECT).
            sql += &format!(" AND g.tenant_id={}::bigint", placeholder(query.tenant_id.to_string()));
        }
        if !query.alert_ids.is_empty() {
            // A PostgreSQL array literal such as {1,2,3}.
            let ids: Vec<String> = query.alert_ids.iter().map(i64::to_string).collect();
            sql += &format!(
                " AND a.alert_id = ANY({}::bigint[])",
                placeholder(format!("{{{}}}", ids.join(",")))
            );
        }
        if let Some(before) = &query.before {
            sql += &format!(
                " AND (a.created_at,a.alert_id) < ({}::bigint,{}::bigint)",
                placeholder(before.created_at.to_string()),
                placeholder(before.alert_id.to_string())
            );
        }
        sql += " ORDER BY a.created_at DESC,a.alert_id DESC";
        if query.limit > 0 {
            sql += &format!(" LIMIT {}::bigint", placeholder(query.limit.to_string()));
        }
        if query.offset > 0 {
            sql += &format!(" OFFSET {}::bigint", placeholder(query.offset.to_string()));
        }
        sql += ";";

        let res = self.conn.exec_params("query_alerts", &sql, &values)?;
        collect(&res, row_to_alert)
    }

    fn get_alert(&mut self, alert_id: i64) -> StoreResult<Option<AlertRecord>> {
        let res = self.conn.exec_params(
            "get_alert",
            &format!("{ALERT_JOIN_SELECT} WHERE a.alert_id=$1;"),
            params![alert_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_alert(&res, 0).map(Some)
    }

    fn acknowledge_alert(
        &mut self,
        alert_id: i64,
        username: &str,
        acknowledged_at: i64,
        note: &str,
    ) -> StoreResult<()> {
        acknowledge(&mut self.conn, alert_id, username, acknowledged_at, note)
    }

    fn bulk_acknowledge_alerts(
        &mut self,
        alert_ids: &[i64],
        username: &str,
        acknowledged_at: i64,
        note: &str,
    ) -> StoreResult<()> {
        // All or nothing: a failure part-way must not leave half the alerts changed.
        let mut tx = Transaction::begin(&mut self.conn)?;
        for id in alert_ids {
            acknowledge(&mut tx, *id, username, acknowledged_at, note)?;
        }
        tx.commit()
    }

    fn soft_delete_alert(&mut self, alert_id: i64, deleted_at: i64) -> StoreResult<()> {
        soft_delete(&mut self.conn, alert_id, deleted_at)
    }

    fn bulk_soft_delete_alerts(&mut self, alert_ids: &[i64], deleted_at: i64) -> StoreResult<()> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        for id in alert_ids {
            soft_delete(&mut tx, *id, deleted_at)?;
        }
        tx.commit()
    }

    fn clear_active_alerts_for_agent(&mut self, agent_id: &str, cleared_at: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "clear_active_alerts_for_agent",
            CLEAR_ACTIVE_ALERTS_SQL,
            params![cleared_at, agent_id],
        )?;
        Ok(())
    }

    fn get_offline_unalerted_agent_ids(&mut self) -> StoreResult<Vec<String>> {
        let res = self.conn.exec(
            "get_offline_unalerted_agent_ids",
            r"
        SELECT a.agent_id FROM agents a WHERE a.approved=TRUE AND a.connected=FALSE
        AND a.maintenance=FALSE AND a.last_seen>0
        AND NOT EXISTS (
            SELECT 1 FROM tenants t WHERE t.tenant_id=a.tenant_id AND t.suspended
        )
        AND NOT EXISTS (
            SELECT 1 FROM alerts al WHERE al.agent_id=a.agent_id
            AND al.indicator='Heartbeat' AND al.deleted_at=0
        );
    ",
        )?;
        collect(&res, |r, row| Ok(r.text(row, 0)))
    }

    fn has_open_alert(&mut self, agent_id: &str, indicator: &str, new_status: &str) -> StoreResult<bool> {
        let res = self.conn.exec_params(
            "has_open_alert",
            "SELECT 1 FROM alerts WHERE agent_id=$1 AND indicator=$2 AND new_status=$3 \
             AND deleted_at=0 AND acknowledged_at=0 LIMIT 1;",
            params![agent_id, indicator, new_status],
        )?;
        Ok(res.rows() > 0)
    }

    fn archive_heartbeat_alerts_for_agent(&mut self, agent_id: &str, deleted_at: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "archive_heartbeat_alerts_for_agent",
            "UPDATE alerts SET deleted_at=$1 WHERE agent_id=$2 AND indicator='Heartbeat' AND deleted_at=0;",
            params![deleted_at, agent_id],
        )?;
        Ok(())
    }

    fn escalate_old_alerts(&mut self, tenant_id: i64, cutoff_ms: i64, now_ms: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "escalate_old_alerts",
            "UPDATE alerts SET escalated_at=$1 WHERE deleted_at=0 AND acknowledged_at=0 \
             AND escalated_at=0 AND created_at<$2 \
             AND agent_id IN (SELECT agent_id FROM agents WHERE tenant_id=$3);",
            params![now_ms, cutoff_ms, tenant_id],
        )?;
        Ok(())
    }

    // ── Maintenance windows ─────────────────────────────────────────────────

    fn create_maintenance_window(&mut self, rec: &MaintenanceWindowRecord) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "create_maintenance_window",
            "INSERT INTO maintenance_windows(tenant_id,agent_id,start_ms,end_ms,reason,created_by,created_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING window_id;",
            params![
                rec.tenant_id,
                rec.agent_id,
                rec.start_ms,
                rec.end_ms,
                rec.reason,
                rec.created_by,
                rec.created_at
            ],
        )?;
        res.int64(0, 0)
    }

    fn list_maintenance_windows(&mut self, tenant_id: i64) -> StoreResult<Vec<MaintenanceWindowRecord>> {
        let res = self.conn.exec_params(
            "list_maintenance_windows",
            &format!("{WINDOW_SELECT} WHERE tenant_id=$1 ORDER BY start_ms DESC,window_id DESC;"),
            params![tenant_id],
        )?;
        collect(&res, row_to_maintenance_window)
    }

    fn get_maintenance_window(&mut self, window_id: i64) -> StoreResult<Option<MaintenanceWindowRecord>> {
        let res = self.conn.exec_params(
            "get_maintenance_window",
            &format!("{WINDOW_SELECT} WHERE window_id=$1;"),
            params![window_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_maintenance_window(&res, 0).map(Some)
    }

    fn delete_maintenance_window(&mut self, window_id: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "delete_maintenance_window",
            "DELETE FROM maintenance_windows WHERE window_id=$1;",
            params![window_id],
        )?;
        Ok(())
    }

    fn active_maintenance_windows(&mut self, now_ms: i64) -> StoreResult<Vec<MaintenanceWindowRecord>> {
        let res = self.conn.exec_params(
            "active_maintenance_windows",
            &format!("{WINDOW_SELECT} WHERE start_ms<=$1 AND end_ms>$1 ORDER BY start_ms DESC,window_id DESC;"),
            params![now_ms],
        )?;
        collect(&res, row_to_maintenance_window)
    }

    // ── Settings ────────────────────────────────────────────────────────────

    fn get_setting(&mut self, key: &str, fallback: &str) -> StoreResult<String> {
        let res = self.conn.exec_params(
            "get_setting",
            "SELECT value FROM server_settings WHERE key=$1;",
            params![key],
        )?;
        if res.rows() == 0 {
            return Ok(fallback.to_string());
        }
        Ok(res.text(0, 0))
    }

    fn set_setting(&mut self, key: &str, value: &str) -> StoreResult<()> {
        self.conn
            .exec_params("set_setting", SET_SETTING_SQL, params![key, value])?;
        Ok(())
    }

    fn set_settings(&mut self, settings: &[(&str, &str)]) -> StoreResult<()> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        for &(key, value) in settings {
            tx.exec_params("set_settings", SET_SETTING_SQL, params![key, value])?;
        }
        tx.commit()
    }

    fn get_tenant_setting(&mut self, tenant_id: i64, key: &str, fallback: &str) -> StoreResult<String> {
        let res = self.conn.exec_params(
            "get_tenant_setting",
            "SELECT value FROM tenant_settings WHERE tenant_id=$1 AND key=$2;",
            params![tenant_id, key],
        )?;
        if res.rows() == 0 {
            return Ok(fallback.to_string());
        }
        Ok(res.text(0, 0))
    }

    fn list_tenant_setting(&mut self, key: &str) -> StoreResult<Vec<(i64, String)>> {
        let res = self.conn.exec_params(
            "list_tenant_setting",
            "SELECT tenant_id,value FROM tenant_settings WHERE key=$1 ORDER BY tenant_id;",
            params![key],
        )?;
        (0..res.rows())
            .map(|row| Ok((res.int64(row, 0)?, res.text(row, 1))))
            .collect()
    }

    fn set_tenant_settings(&mut self, tenant_id: i64, settings: &[(&str, &str)]) -> StoreResult<bool> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        // FOR KEY SHARE, as the foreign key would take: a tenant deletion
        // (FOR UPDATE) waits for these writes, or has already removed the
        // tenant and nothing is written.
        let tenant = tx.exec_params(
            "set_tenant_settings tenant",
            "SELECT 1 FROM tenants WHERE tenant_id=$1 FOR KEY SHARE;",
            params![tenant_id],
        )?;
        if tenant.rows() == 0 {
            return Ok(false);
        }
        for &(key, value) in settings {
            tx.exec_params(
                "set_tenant_settings",
                "INSERT INTO tenant_settings(tenant_id,key,value) VALUES($1,$2,$3) \
                 ON CONFLICT(tenant_id,key) DO UPDATE SET value=$3;",
                params![tenant_id, key, value],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    // ── Silences ────────────────────────────────────────────────────────────

    fn create_silence(&mut self, rec: &SilenceRecord) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "create_silence",
            "INSERT INTO silences(tenant_id,agent_id,indicator,reason,until_ms,created_by,created_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING silence_id;",
            params![
                rec.tenant_id,
                rec.agent_id,
                rec.indicator,
                rec.reason,
                rec.until_ms,
                rec.created_by,
                rec.created_at
            ],
        )?;
        res.int64(0, 0)
    }

    fn list_silences(&mut self, tenant_id: i64) -> StoreResult<Vec<SilenceRecord>> {
        let res = self.conn.exec_params(
            "list_silences",
            &format!("{SILENCE_SELECT} WHERE tenant_id=$1 ORDER BY created_at DESC,silence_id DESC;"),
            params![tenant_id],
        )?;
        collect(&res, row_to_silence)
    }

    fn get_silence(&mut self, silence_id: i64) -> StoreResult<Option<SilenceRecord>> {
        let res = self.conn.exec_params(
            "get_silence",
            &format!("{SILENCE_SELECT} WHERE silence_id=$1;"),
            params![silence_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_silence(&res, 0).map(Some)
    }

    fn delete_silence(&mut self, silence_id: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "delete_silence",
            "DELETE FROM silences WHERE silence_id=$1;",
            params![silence_id],
        )?;
        Ok(())
    }

    fn is_silenced(&mut self, agent_id: &str, indicator: &str, now_ms: i64) -> StoreResult<bool> {
        // Only a silence of the agent's own tenant counts, so a '*' silence of
        // another tenant never covers it. An unknown agent has no tenant: none.
        let res = self.conn.exec_params(
            "is_silenced",
            r"
        SELECT 1 FROM silences
        WHERE tenant_id=(SELECT tenant_id FROM agents WHERE agent_id=$1)
          AND (agent_id='*' OR agent_id=$1)
          AND (indicator='*' OR indicator=$2)
          AND until_ms>$3
        LIMIT 1;
    ",
            params![agent_id, indicator, now_ms],
        )?;
        Ok(res.rows() > 0)
    }

    // ── Log matches ─────────────────────────────────────────────────────────

    fn insert_log_match(&mut self, rec: &LogMatchRecord) -> StoreResult<()> {
        self.conn.exec_params(
            "insert_log_match",
            "INSERT INTO log_matches(agent_id,indicator_name,path,matched_line,severity,created_at) \
             VALUES($1,$2,$3,$4,$5,$6);",
            params![
                rec.agent_id,
                rec.indicator_name,
                rec.path,
                rec.matched_line,
                rec.severity,
                rec.created_at
            ],
        )?;
        Ok(())
    }

    fn list_log_matches(&mut self, agent_id: &str, limit: i32) -> StoreResult<Vec<LogMatchRecord>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let res = self.conn.exec_params(
            "list_log_matches",
            "SELECT match_id,agent_id,indicator_name,path,matched_line,severity,created_at \
             FROM log_matches WHERE agent_id=$1 ORDER BY created_at DESC,match_id DESC LIMIT $2;",
            params![agent_id, limit],
        )?;
        collect(&res, |r, row| {
            Ok(LogMatchRecord {
                match_id: r.int64(row, 0)?,
                agent_id: r.text(row, 1),
                indicator_name: r.text(row, 2),
                path: r.text(row, 3),
                matched_line: r.text(row, 4),
                severity: r.text(row, 5),
                created_at: r.int64(row, 6)?,
            })
        })
    }

    // ── Views ───────────────────────────────────────────────────────────────

    fn create_view(&mut self, rec: &ViewRecord) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "create_view",
            "INSERT INTO views(tenant_id,name,owner_user_id,is_public,config_json,created_at) \
             VALUES($1,$2,$3,$4::boolean,$5,$6) RETURNING view_id;",
            params![
                rec.tenant_id,
                rec.name,
                rec.owner_user_id,
                rec.is_public,
                view_config_json(rec),
                rec.created_at
            ],
        )?;
        res.int64(0, 0)
    }

    fn get_view(&mut self, view_id: i64) -> StoreResult<Option<ViewRecord>> {
        let res = self.conn.exec_params(
            "get_view",
            &format!("{VIEW_SELECT} WHERE v.view_id=$1;"),
            params![view_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_view(&res, 0).map(Some)
    }

    fn list_views(&mut self, tenant_id: i64, user_id: i64) -> StoreResult<Vec<ViewRecord>> {
        let res = self.conn.exec_params(
            "list_views",
            &format!(
                "{VIEW_SELECT} \
                 WHERE v.tenant_id=$1 AND (v.owner_user_id=$2 OR v.is_public=TRUE) \
                 ORDER BY v.created_at ASC,v.view_id ASC;"
            ),
            params![tenant_id, user_id],
        )?;
        collect(&res, row_to_view)
    }

    fn update_view(&mut self, rec: &ViewRecord) -> StoreResult<()> {
        self.conn.exec_params(
            "update_view",
            "UPDATE views SET name=$1,is_public=$2::boolean,config_json=$3 WHERE view_id=$4;",
            params![rec.name, rec.is_public, view_config_json(rec), rec.view_id],
        )?;
        Ok(())
    }

    fn delete_view(&mut self, view_id: i64) -> StoreResult<()> {
        self.conn
            .exec_params("delete_view", "DELETE FROM views WHERE view_id=$1;", params![view_id])?;
        Ok(())
    }

    // ── Runbooks ────────────────────────────────────────────────────────────

    fn create_runbook(&mut self, rec: &RunbookRecord) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "create_runbook",
            "INSERT INTO runbooks(tenant_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING runbook_id;",
            params![
                rec.tenant_id,
                rec.agent_id,
                rec.indicator,
                rec.status,
                rec.url,
                rec.markdown,
                rec.notes,
                rec.created_by,
                rec.created_at
            ],
        )?;
        res.int64(0, 0)
    }

    fn list_runbooks(&mut self, tenant_id: i64) -> StoreResult<Vec<RunbookRecord>> {
        let res = self.conn.exec_params(
            "list_runbooks",
            &format!("{RUNBOOK_SELECT} WHERE tenant_id=$1 ORDER BY created_at ASC,runbook_id ASC;"),
            params![tenant_id],
        )?;
        collect(&res, row_to_runbook)
    }

    fn get_runbook_by_id(&mut self, runbook_id: i64) -> StoreResult<Option<RunbookRecord>> {
        let res = self.conn.exec_params(
            "get_runbook_by_id",
            &format!("{RUNBOOK_SELECT} WHERE runbook_id=$1;"),
            params![runbook_id],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_runbook(&res, 0).map(Some)
    }

    fn delete_runbook(&mut self, runbook_id: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "delete_runbook",
            "DELETE FROM runbooks WHERE runbook_id=$1;",
            params![runbook_id],
        )?;
        Ok(())
    }

    fn get_runbook(&mut self, agent_id: &str, indicator: &str, status: &str) -> StoreResult<Option<RunbookRecord>> {
        Ok(self
            .get_runbook_candidates(agent_id, indicator, status)?
            .into_iter()
            .next())
    }

    fn get_runbook_candidates(
        &mut self,
        agent_id: &str,
        indicator: &str,
        status: &str,
    ) -> StoreResult<Vec<RunbookRecord>> {
        // SEC-11 and #53: same selection rules as SqliteStore::get_runbook_candidates,
        // among the runbooks of the agent's own tenant.
        let kind = indicators::kind_of(indicator);
        let kind_param = if indicators::is_known_kind(kind) {
            kind
        } else {
            indicator
        };
        let res = self.conn.exec_params(
            "get_runbook_candidates",
            r"
        SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at,tenant_id
        FROM runbooks
        WHERE tenant_id=(SELECT tenant_id FROM agents WHERE agent_id=$1)
          AND (agent_id=$1 OR agent_id='') AND (indicator=$2 OR indicator=$3 OR indicator='*') AND status=$4
        ORDER BY CASE WHEN agent_id='' THEN 1 ELSE 0 END,
                 CASE WHEN indicator=$2 THEN 0 WHEN indicator=$3 THEN 1 ELSE 2 END, runbook_id DESC;
    ",
            params![agent_id, indicator, kind_param, status],
        )?;
        collect(&res, row_to_runbook)
    }
}
