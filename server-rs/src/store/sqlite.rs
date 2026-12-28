//! The SQLite store (port of `server/store_sqlite.cpp`, `server/store_sqlite.hpp`
//! and `server/sqlite_raii.hpp`).
//!
//! `rusqlite` is the RAII layer the C++ wrote by hand: the connection closes on
//! drop, statements finalise on drop, and a [`Transaction`] rolls back unless it
//! is committed. A write transaction is `BEGIN IMMEDIATE`, which takes the write
//! lock up front so a later statement cannot fail with SQLITE_BUSY halfway
//! through.
//!
//! The store owns one connection and is used through `Synchronized`, so every
//! call, and every transaction inside it, runs alone.

mod rows;
mod schema;

use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Params, Row, Transaction, TransactionBehavior, ffi, params};
use thewatcher::collector_config::CollectorConfig;

use self::rows::{
    AGENT_COLUMNS, TENANT_COLUMNS, USER_SELECT, collector_config_json, row_to_agent, row_to_alert, row_to_group,
    row_to_log_match, row_to_maintenance_window, row_to_metrics, row_to_pending_status, row_to_runbook, row_to_session,
    row_to_silence, row_to_status, row_to_tenant, row_to_user, row_to_view, view_config_json,
};
use self::rows::{flag, int, text};
use super::{
    AgentConfigUpdate, AgentRecord, AlertQuery, AlertRecord, BUILT_IN_ADMIN, BUILT_IN_TENANT, Backend,
    EnrollmentTenant, EnrollmentToken, ExistingSchema, GroupRecord, IndicatorStatusRow, InitialAdminPassword,
    LAST_ADMIN, LogMatchRecord, MaintenanceWindowRecord, MetricsRow, NAME_TAKEN, NewTenant, ONLY_GROUP, OUT_OF_SCOPE,
    PRUNE_BATCH_ROWS, PasswordChangeResult, PasswordChangeStatus, PendingStatusRecord, PendingWrite, RunbookRecord,
    SessionRecord, SilenceRecord, StatusHistoryRow, StoreError, StoreResult, TENANT_IN_USE, TenantRecord,
    UNSET_DATABASE, UserRecord, ViewRecord, WallClock, enrollment_token_hash, new_enrollment_token,
};
use crate::access::{Level, login_key};
use crate::indicators;
use crate::session_token::{hash_kept_session_token, hash_session_token};
use crate::sodium;
use crate::view_config::remove_agent_from_view_config;

/// How long a statement waits for another connection's lock before SQLITE_BUSY
/// is reported (backup, WAL checkpoint, another process).
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// Inserts or replaces one server setting (`set_setting`, `set_settings`).
const SET_SETTING_SQL: &str =
    "INSERT INTO server_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value;";

/// The message SQLite gave for a failure.
fn sqlite_message(error: &rusqlite::Error) -> String {
    match error {
        rusqlite::Error::SqliteFailure(_, Some(message)) => message.clone(),
        other => other.to_string(),
    }
}

/// A failing result code as a [`StoreError`]. A UNIQUE or PRIMARY KEY violation
/// is `UniqueViolation` so the API can answer 409 instead of treating it as a
/// server fault; anything else is `Failed`. The message is "<context>: <what
/// SQLite said>".
fn store_error(what: &str, error: &rusqlite::Error) -> StoreError {
    let message = format!("{what}: {}", sqlite_message(error));
    if let rusqlite::Error::SqliteFailure(code, _) = error
        && (code.extended_code == ffi::SQLITE_CONSTRAINT_UNIQUE
            || code.extended_code == ffi::SQLITE_CONSTRAINT_PRIMARYKEY)
    {
        return StoreError::UniqueViolation(message);
    }
    StoreError::Failed(message)
}

/// Adds the context of a failing call to a `rusqlite` result (the C++ `check`).
pub(super) trait Ctx<T> {
    fn ctx(self, what: &str) -> StoreResult<T>;
}

impl<T> Ctx<T> for rusqlite::Result<T> {
    fn ctx(self, what: &str) -> StoreResult<T> {
        self.map_err(|error| store_error(what, &error))
    }
}

fn hashed(token: &str) -> StoreResult<String> {
    hash_session_token(token).map_err(|error| StoreError::failed(error.to_string()))
}

fn hashed_kept(token: &str) -> StoreResult<String> {
    hash_kept_session_token(token).map_err(|error| StoreError::failed(error.to_string()))
}

/// Starts a write transaction (`BEGIN IMMEDIATE`). It rolls back when dropped
/// without `tx_commit`, and a failing ROLLBACK never masks the error being
/// unwound.
pub(super) fn tx_begin<'c>(conn: &'c mut Connection, label: &str) -> StoreResult<Transaction<'c>> {
    Transaction::new(conn, TransactionBehavior::Immediate)
        .map_err(|error| StoreError::failed(format!("{label}: {}", sqlite_message(&error))))
}

/// COMMIT. If it fails the transaction stays open and is rolled back on drop.
pub(super) fn tx_commit(tx: Transaction<'_>, label: &str) -> StoreResult<()> {
    tx.commit()
        .map_err(|error| StoreError::failed(format!("{label}: {}", sqlite_message(&error))))
}

/// Runs `body` inside a write transaction when `use_tx`, otherwise directly on
/// the connection (a single guarded statement is atomic by itself). `body`
/// returns its result and whether to commit; returning `false` or an error
/// rolls the transaction back.
fn in_tx<T>(
    conn: &mut Connection,
    use_tx: bool,
    body: impl FnOnce(&Connection) -> StoreResult<(T, bool)>,
) -> StoreResult<T> {
    if !use_tx {
        return body(conn).map(|(value, _)| value);
    }
    let tx = tx_begin(conn, "begin immediate")?;
    let (value, commit) = body(&tx)?;
    if commit {
        tx_commit(tx, "commit")?;
    }
    Ok(value)
}

// ── Query helpers ────────────────────────────────────────────────────────────

/// Runs a write and returns the number of rows it changed (`sqlite3_changes`).
fn run(conn: &Connection, sql: &str, params: impl Params, what: &str) -> StoreResult<usize> {
    conn.prepare_cached(sql).ctx(what)?.execute(params).ctx(what)
}

/// The tenant's `(is_global, suspended)`, or None when there is no such tenant.
fn tenant_flags(conn: &Connection, tenant_id: i64) -> StoreResult<Option<(bool, bool)>> {
    first(
        conn,
        "SELECT is_global,suspended FROM tenants WHERE tenant_id=?;",
        params![tenant_id],
        "tenant flags",
        |row| Ok((flag(row, 0)?, flag(row, 1)?)),
    )
}

/// Every row of a read. A database error is an error, never "no rows".
fn all<T>(
    conn: &Connection,
    sql: &str,
    params: impl Params,
    what: &str,
    map: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
) -> StoreResult<Vec<T>> {
    let mut stmt = conn.prepare_cached(sql).ctx(what)?;
    let rows = stmt.query_map(params, map).ctx(what)?;
    rows.collect::<rusqlite::Result<Vec<T>>>().ctx(what)
}

/// The first row of a read, if any.
fn first<T>(
    conn: &Connection,
    sql: &str,
    params: impl Params,
    what: &str,
    map: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
) -> StoreResult<Option<T>> {
    conn.prepare_cached(sql)
        .ctx(what)?
        .query_row(params, map)
        .optional()
        .ctx(what)
}

/// True when the read returns at least one row.
fn exists(conn: &Connection, sql: &str, params: impl Params, what: &str) -> StoreResult<bool> {
    conn.prepare_cached(sql).ctx(what)?.exists(params).ctx(what)
}

fn count(changed: usize) -> i32 {
    i32::try_from(changed).unwrap_or(i32::MAX)
}

// ── Statements shared between methods ────────────────────────────────────────

/// A row when the user is an enabled member of their tenant's admin group and
/// no other enabled user is (ADR-0019): disabling, deleting or taking them out
/// of the group would leave the tenant without an admin. Read inside the write
/// transaction, so the check and the change are one atomic step.
const LAST_ADMIN_CHECK: &str = "SELECT 1 FROM users u JOIN user_groups ug ON ug.user_id=u.user_id \
JOIN groups g ON g.group_id=ug.group_id WHERE u.user_id=? AND u.disabled=0 AND g.level=3 AND \
(SELECT COUNT(*) FROM user_groups m JOIN users mu ON mu.user_id=m.user_id \
WHERE m.group_id=g.group_id AND mu.disabled=0) <= 1;";

/// Alert columns plus the agent's runbook, read by `row_to_alert`.
const ALERT_JOIN_SELECT: &str = "SELECT a.alert_id,a.agent_id,a.indicator,a.old_status,a.new_status,a.message,a.created_at,\
a.acknowledged_by,a.acknowledged_at,a.deleted_at,a.note,a.escalated_at,a.runbook_url,\
COALESCE(g.runbook_markdown,'') FROM alerts a LEFT JOIN agents g ON g.agent_id=a.agent_id";

const ALERT_COLUMNS: &str = "alert_id,agent_id,indicator,old_status,new_status,message,created_at,acknowledged_by,\
acknowledged_at,deleted_at,note,escalated_at,runbook_url";

fn is_last_admin(conn: &Connection, user_id: i64) -> StoreResult<bool> {
    exists(conn, LAST_ADMIN_CHECK, params![user_id], "is_last_admin")
}

/// The tenant and built-in flag of a user, or `None` for an unknown id.
fn user_tenant(conn: &Connection, user_id: i64) -> StoreResult<Option<(i64, bool)>> {
    first(
        conn,
        "SELECT tenant_id,built_in FROM users WHERE user_id=?;",
        params![user_id],
        "user_tenant",
        |row| Ok((int(row, 0)?, int(row, 1)? != 0)),
    )
}

/// The checks shared by adding and removing a group member, run inside the
/// write transaction: `Err(0)` when the group or user is unknown,
/// `Err(OUT_OF_SCOPE)` when either belongs to another tenant than
/// `tenant_id`, otherwise the group's level and whether the user is built in.
fn check_membership(
    conn: &Connection,
    tenant_id: i64,
    group_id: i64,
    user_id: i64,
) -> StoreResult<Result<(Level, bool), i32>> {
    let group = first(
        conn,
        "SELECT group_id,tenant_id,level FROM groups WHERE group_id=?;",
        params![group_id],
        "check_membership group",
        row_to_group,
    )?;
    let Some(group) = group else { return Ok(Err(0)) };
    if group.tenant_id != tenant_id {
        return Ok(Err(OUT_OF_SCOPE));
    }
    let Some((owner, built_in)) = user_tenant(conn, user_id)? else {
        return Ok(Err(0));
    };
    if owner != tenant_id {
        return Ok(Err(OUT_OF_SCOPE));
    }
    Ok(Ok((group.level, built_in)))
}

/// The checks shared by disabling and deleting an account, run inside the
/// write transaction: 0 for an unknown or built-in user, [`OUT_OF_SCOPE`] for
/// a user of another tenant than `tenant_id`, [`LAST_ADMIN`] for the tenant's
/// last enabled admin, 1 to go ahead.
fn check_account_removal(conn: &Connection, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
    Ok(match user_tenant(conn, user_id)? {
        None => 0,
        Some((owner, _)) if owner != tenant_id => OUT_OF_SCOPE,
        Some((_, true)) => 0,
        Some(_) if is_last_admin(conn, user_id)? => LAST_ADMIN,
        Some(_) => 1,
    })
}

/// Row writes without a transaction of their own, so the store methods that
/// combine them (`enter_agent_maintenance`, `insert_status_history_with_alert`)
/// can run them in one.
fn set_maintenance_row(
    conn: &Connection,
    agent_id: &str,
    maintenance: bool,
    reason: &str,
    until_ms: i64,
) -> StoreResult<()> {
    run(
        conn,
        "UPDATE agents SET maintenance=?,maintenance_reason=?,maintenance_until=? WHERE agent_id=?;",
        params![maintenance, reason, until_ms, agent_id],
        "step set_agent_maintenance",
    )
    .map(|_| ())
}

fn clear_active_alert_rows(conn: &Connection, agent_id: &str, cleared_at: i64) -> StoreResult<()> {
    run(
        conn,
        "UPDATE alerts SET acknowledged_by='maintenance',acknowledged_at=? WHERE agent_id=? \
         AND acknowledged_at=0 AND deleted_at=0;",
        params![cleared_at, agent_id],
        "step clear_active_alerts_for_agent",
    )
    .map(|_| ())
}

fn insert_status_history_row(conn: &Connection, row: &StatusHistoryRow) -> StoreResult<()> {
    run(
        conn,
        "INSERT INTO status_history(agent_id,indicator,old_status,new_status,message,created_at) \
         VALUES(?,?,?,?,?,?);",
        params![
            row.agent_id,
            row.indicator,
            row.old_status,
            row.new_status,
            row.message,
            row.created_at
        ],
        "step insert_status_history",
    )
    .map(|_| ())
}

fn insert_alert_row(conn: &Connection, alert: &AlertRecord) -> StoreResult<i64> {
    run(
        conn,
        "INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,\
         acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url) \
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?);",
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
            alert.runbook_url
        ],
        "step insert_alert",
    )?;
    Ok(conn.last_insert_rowid())
}

/// Creates a tenant, its three groups and its enrollment token (ADR-0021); the
/// caller owns the transaction. `tenant_id` fixes the id (the global
/// tenant's); `None` lets the database choose. Returns `None`, creating
/// nothing, when the name is taken.
pub(super) fn create_tenant_rows(
    conn: &Connection,
    tenant_id: Option<i64>,
    name: &str,
    is_global: bool,
    created_at: i64,
) -> StoreResult<Option<i64>> {
    let (token, token_hash) = new_enrollment_token()?;
    // RETURNING answers for this statement alone (last_insert_rowid would not
    // tell a skipped insert from a made one).
    let Some(tenant_id) = first(
        conn,
        "INSERT INTO tenants(tenant_id,name,is_global,created_at,\
         enrollment_token,enrollment_token_hash,enrollment_token_created_at) VALUES(?,?,?,?,?,?,?) \
         ON CONFLICT(name) DO NOTHING RETURNING tenant_id;",
        params![tenant_id, name, is_global, created_at, token, token_hash, created_at],
        "step create_tenant",
        |row| int(row, 0),
    )?
    else {
        return Ok(None);
    };
    for level in Level::ALL {
        run(
            conn,
            "INSERT INTO groups(tenant_id,level) VALUES(?,?);",
            params![tenant_id, level.rank()],
            "step create_tenant groups",
        )?;
    }
    Ok(Some(tenant_id))
}

/// Creates a user of `tenant_id` in the group of `level`; the caller owns the
/// transaction. Returns `None`, creating nothing, when the login's key is
/// taken. An unknown tenant fails (foreign key).
pub(super) fn create_user_row(
    conn: &Connection,
    tenant_id: i64,
    login: &str,
    password_hash: &str,
    level: Level,
) -> StoreResult<Option<i64>> {
    let Some(user_id) = first(
        conn,
        "INSERT INTO users(tenant_id,login,login_key,password_hash) VALUES(?,?,?,?) \
         ON CONFLICT(login_key) DO NOTHING RETURNING user_id;",
        params![tenant_id, login, login_key(login), password_hash],
        "step create_user",
        |row| int(row, 0),
    )?
    else {
        return Ok(None);
    };
    let added = run(
        conn,
        "INSERT INTO user_groups(user_id,group_id) SELECT ?,group_id FROM groups WHERE tenant_id=? AND level=?;",
        params![user_id, tenant_id, level.rank()],
        "step create_user group",
    )?;
    if added != 1 {
        return Err(StoreError::failed(format!(
            "tenant {tenant_id} has no {} group",
            level.name()
        )));
    }
    Ok(Some(user_id))
}

/// Deletes every session of the user. A plain statement: the caller owns the
/// transaction.
fn delete_user_sessions(conn: &Connection, user_id: i64) -> StoreResult<()> {
    run(
        conn,
        "DELETE FROM sessions WHERE user_id=?;",
        params![user_id],
        "step delete_user_sessions",
    )
    .map(|_| ())
}

/// Disables the user as `Backend::disable_user` documents and, when
/// `revoke_sessions`, deletes the user's sessions in the same transaction
/// (#145). The checks run in the transaction that does the write.
fn disable_account(conn: &mut Connection, user_id: i64, tenant_id: i64, revoke_sessions: bool) -> StoreResult<i32> {
    in_tx(conn, true, |c| {
        let verdict = check_account_removal(c, user_id, tenant_id)?;
        if verdict != 1 {
            return Ok((verdict, false));
        }
        // SEC-13/14: report affected rows so the API can reject no-ops.
        let changed = count(run(
            c,
            "UPDATE users SET disabled=1 WHERE user_id=? AND built_in=0;",
            params![user_id],
            "step disable_user",
        )?);
        if changed > 0 && revoke_sessions {
            delete_user_sessions(c, user_id)?;
        }
        Ok((changed, true))
    })
}

fn delete_sessions_for_user_in(conn: &Connection, user_id: i64, keep_token: &str) -> StoreResult<i32> {
    let kept_hash = hashed_kept(keep_token)?;
    run(
        conn,
        "DELETE FROM sessions WHERE user_id=? AND token<>?;",
        params![user_id, kept_hash],
        "step delete_sessions_for_user",
    )
    .map(count)
}

fn acknowledge_alert_in(
    conn: &Connection,
    alert_id: i64,
    username: &str,
    acknowledged_at: i64,
    note: &str,
) -> StoreResult<()> {
    run(
        conn,
        "UPDATE alerts SET acknowledged_by=?,acknowledged_at=?,note=? WHERE alert_id=? AND deleted_at=0;",
        params![username, acknowledged_at, note, alert_id],
        "step acknowledge_alert",
    )
    .map(|_| ())
}

fn soft_delete_alert_in(conn: &Connection, alert_id: i64, deleted_at: i64) -> StoreResult<()> {
    run(
        conn,
        "UPDATE alerts SET deleted_at=? WHERE alert_id=?;",
        params![deleted_at, alert_id],
        "step soft_delete_alert",
    )
    .map(|_| ())
}

fn delete_with_cutoff(conn: &Connection, sql: &str, cutoff_ms: i64, what: &str) -> StoreResult<()> {
    run(conn, sql, params![cutoff_ms], what).map(|_| ())
}

/// The SQLite backend: one connection, used by one thread at a time.
pub struct SqliteStore {
    /// Owned handle: closed on drop, even when `open` fails part-way.
    conn: Connection,
}

impl SqliteStore {
    /// Opens (creating when absent) the database at `path` (`":memory:"` for a
    /// private in-memory one), runs the schema migration and the default-admin
    /// bootstrap. A new database's admin gets the password
    /// `initial_admin_password` gives (ADR-0016).
    pub fn open(path: &str, initial_admin_password: InitialAdminPassword<'_>) -> anyhow::Result<SqliteStore> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn =
            Connection::open_with_flags(path, flags).map_err(|error| anyhow::anyhow!("sqlite3_open: {error}"))?;
        conn.busy_timeout(BUSY_TIMEOUT)
            .map_err(|error| anyhow::anyhow!("sqlite3_busy_timeout: {error}"))?;
        sodium::init().map_err(|_| anyhow::anyhow!("libsodium initialization failed"))?;
        log::debug!("Opened SQLite store path={path}");
        let mut store = SqliteStore { conn };
        store.init_schema()?;
        store.bootstrap_defaults(initial_admin_password)?;
        Ok(store)
    }

    /// Opens the database at `path` that a server has set up, to read it: no
    /// file, table or row is created, and no pragma is written. A missing
    /// file, one with no tables ([`UNSET_DATABASE`]) and one this build
    /// refuses (ADR-0023) are errors.
    pub fn open_existing(path: &str) -> anyhow::Result<SqliteStore> {
        // No SQLITE_OPEN_CREATE: a missing file is an error, not a new database.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|error| anyhow::anyhow!("Cannot open the database {path}: {error}"))?;
        conn.busy_timeout(BUSY_TIMEOUT)
            .map_err(|error| anyhow::anyhow!("sqlite3_busy_timeout: {error}"))?;
        sodium::init().map_err(|_| anyhow::anyhow!("libsodium initialization failed"))?;
        if schema::existing_schema(&conn)? == ExistingSchema::Empty {
            anyhow::bail!(UNSET_DATABASE);
        }
        log::debug!("Opened the existing SQLite store path={path}");
        Ok(SqliteStore { conn })
    }
}

/// Limits a pending write's update to a record that is still a pending record of the same tenant, with
/// no key or the same key (`Backend::upsert_pending_agent`). Otherwise the update changes no row.
const PENDING_ONLY: &str = "
    WHERE agents.tenant_id=excluded.tenant_id AND agents.approved=0 AND agents.rejected=0
      AND (agents.curve_public_key_z85='' OR agents.curve_public_key_z85=excluded.curve_public_key_z85)";

/// Inserts or updates the agent record `rec`: the body of `Backend::upsert_agent`, on `conn`, so a
/// transaction can run it too (`Backend::upsert_pending_agent`). With `pending_only`, an existing record
/// is updated only as [`PENDING_ONLY`] allows. The number of rows written: 0 or 1.
fn upsert_agent_on(conn: &Connection, rec: &AgentRecord, pending_only: bool) -> StoreResult<usize> {
    log::trace!(
        "Upserting agent id={} approved={} rejected={} connected={} maintenance={} interval={} process_limit={}",
        rec.agent_id,
        rec.approved,
        rec.rejected,
        rec.connected,
        rec.maintenance,
        rec.collection_interval,
        rec.process_limit
    );
    let guard = if pending_only { PENDING_ONLY } else { "" };
    let sql = format!(
        "
    INSERT INTO agents(agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,maintenance,maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address,tenant_id)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    -- tenant_id is set once, when the agent enrolls (ADR-0021).
    ON CONFLICT(agent_id) DO UPDATE SET
        hostname=excluded.hostname,
        platform=excluded.platform,
        curve_public_key_z85=excluded.curve_public_key_z85,
        connected=excluded.connected,
        maintenance=excluded.maintenance,
        maintenance_reason=excluded.maintenance_reason,
        maintenance_until=excluded.maintenance_until,
        collection_interval=excluded.collection_interval,
        process_limit=excluded.process_limit,
        collector_config_json=excluded.collector_config_json,
        heartbeat_interval=excluded.heartbeat_interval,
        runbook_markdown=excluded.runbook_markdown,
        -- An update that carries no address keeps the last known one.
        ip_address=CASE WHEN excluded.ip_address<>'' THEN excluded.ip_address ELSE agents.ip_address END,
        last_seen=excluded.last_seen{guard};
"
    );
    run(
        conn,
        &sql,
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
            collector_config_json(&rec.collector_config),
            rec.description,
            rec.heartbeat_interval,
            rec.runbook_markdown,
            rec.ip_address,
            rec.tenant_id,
        ],
        "step upsert_agent",
    )
}

impl Backend for SqliteStore {
    fn upsert_agent(&mut self, rec: &AgentRecord) -> StoreResult<()> {
        upsert_agent_on(&self.conn, rec, false).map(|_| ())
    }

    fn get_agent(&mut self, agent_id: &str) -> StoreResult<Option<AgentRecord>> {
        let sql = format!("SELECT {AGENT_COLUMNS} FROM agents WHERE agent_id=?;");
        first(&self.conn, &sql, params![agent_id], "get_agent", row_to_agent)
    }

    fn list_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let sql = format!("SELECT {AGENT_COLUMNS} FROM agents ORDER BY last_seen DESC,agent_id;");
        all(&self.conn, &sql, [], "list_agents", row_to_agent)
    }

    fn list_approved_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let sql = format!(
            "SELECT {AGENT_COLUMNS} FROM agents WHERE approved=1 AND rejected=0 ORDER BY last_seen DESC,agent_id;"
        );
        all(&self.conn, &sql, [], "list_approved_agents", row_to_agent)
    }

    fn list_pending_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let sql = format!(
            "SELECT {AGENT_COLUMNS} FROM agents WHERE approved=0 AND rejected=0 ORDER BY first_seen DESC,agent_id;"
        );
        all(&self.conn, &sql, [], "list_pending_agents", row_to_agent)
    }

    fn count_pending_agents(&mut self, tenant_id: i64) -> StoreResult<i64> {
        first(
            &self.conn,
            "SELECT COUNT(*) FROM agents WHERE tenant_id=? AND approved=0 AND rejected=0;",
            params![tenant_id],
            "count_pending_agents",
            |row| int(row, 0),
        )
        .map(Option::unwrap_or_default)
    }

    fn approve_agent(&mut self, agent_id: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET approved=1,rejected=0 WHERE agent_id=?;",
            params![agent_id],
            "step approve_agent",
        )
        .map(|_| ())
    }

    fn reject_agent(&mut self, agent_id: &str) -> StoreResult<bool> {
        run(
            &self.conn,
            "UPDATE agents SET approved=0,rejected=1 WHERE agent_id=? AND approved=0 AND rejected=0;",
            params![agent_id],
            "step reject_agent",
        )
        .map(|changed| changed > 0)
    }

    fn approve_pending_agent(&mut self, agent_id: &str) -> StoreResult<bool> {
        // Unknown, approved or rejected agents fail the guard and change nothing.
        run(
            &self.conn,
            "UPDATE agents SET approved=1,rejected=0 WHERE agent_id=? AND approved=0 AND rejected=0;",
            params![agent_id],
            "step approve_pending_agent",
        )
        .map(|changed| changed > 0)
    }

    fn delete_agent(&mut self, agent_id: &str) -> StoreResult<()> {
        // Rolls back unless committed, so a failure part-way leaves the agent
        // and its silences, windows, runbooks and views all in place.
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;

        // silences, maintenance_windows and runbooks have no foreign key to agents.
        for sql in [
            "DELETE FROM silences WHERE agent_id=?;",
            "DELETE FROM maintenance_windows WHERE agent_id=?;",
            "DELETE FROM runbooks WHERE agent_id=?;",
            "DELETE FROM agents WHERE agent_id=?;",
        ] {
            run(&tx, sql, params![agent_id], "step delete_agent")?;
        }

        // Views keep their agent ids inside config_json: drop the deleted id and
        // rewrite the row. A config that cannot be decoded and mentions the id
        // fails, which rolls the whole delete back (see
        // remove_agent_from_view_config).
        let mut rewritten: Vec<(i64, String)> = Vec::new();
        for (view_id, config) in all(
            &tx,
            "SELECT view_id,config_json FROM views;",
            [],
            "step delete_agent views",
            |row| Ok((int(row, 0)?, text(row, 1)?)),
        )? {
            if let Some(updated) = remove_agent_from_view_config(&config, agent_id).map_err(StoreError::Failed)? {
                rewritten.push((view_id, updated));
            }
        }
        for (view_id, config_json) in &rewritten {
            run(
                &tx,
                "UPDATE views SET config_json=? WHERE view_id=?;",
                params![config_json, view_id],
                "step delete_agent view update",
            )?;
        }

        tx_commit(tx, "sqlite exec")
    }

    fn mark_agents_offline_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET connected=0 WHERE approved=1 AND connected=1 AND last_seen>0 \
             AND last_seen<? AND maintenance=0;",
            params![cutoff_ms],
            "step mark_agents_offline_before",
        )
        .map(|_| ())
    }

    fn mark_agent_offline(&mut self, agent_id: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET connected=0 WHERE agent_id=?;",
            params![agent_id],
            "step mark_agent_offline",
        )
        .map(|_| ())
    }

    fn set_agent_maintenance(
        &mut self,
        agent_id: &str,
        maintenance: bool,
        reason: &str,
        until_ms: i64,
    ) -> StoreResult<()> {
        set_maintenance_row(&self.conn, agent_id, maintenance, reason, until_ms)
    }

    fn enter_agent_maintenance(
        &mut self,
        agent_id: &str,
        reason: &str,
        until_ms: i64,
        cleared_at: i64,
    ) -> StoreResult<()> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        set_maintenance_row(&tx, agent_id, true, reason, until_ms)?;
        clear_active_alert_rows(&tx, agent_id, cleared_at)?;
        tx_commit(tx, "sqlite exec")
    }

    fn set_agent_thresholds(&mut self, rec: &AgentRecord) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET
                cpu_warning_pct_of_avg=?,
                cpu_degraded_pct_of_avg=?,
                cpu_critical_pct_of_avg=?,
                memory_warning_pct_of_avg=?,
                memory_degraded_pct_of_avg=?,
                memory_critical_pct_of_avg=?,
                disk_warning_pct_of_avg=?,
                disk_degraded_pct_of_avg=?,
                disk_critical_pct_of_avg=?,
                network_warning_pct_of_avg=?,
                network_degraded_pct_of_avg=?,
                network_critical_pct_of_avg=?
             WHERE agent_id=?;",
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
            "step set_agent_thresholds",
        )
        .map(|_| ())
    }

    fn set_agent_collector_config(&mut self, agent_id: &str, config: &CollectorConfig) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET collector_config_json=? WHERE agent_id=?;",
            params![collector_config_json(config), agent_id],
            "step set_agent_collector_config",
        )
        .map(|_| ())
    }

    fn touch_agent(&mut self, agent_id: &str, last_seen_ms: i64, connected: bool, ip_address: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET last_seen=?1,connected=?2,\
             ip_address=CASE WHEN ?3<>'' THEN ?3 ELSE ip_address END WHERE agent_id=?4;",
            params![last_seen_ms, connected, ip_address, agent_id],
            "step touch_agent",
        )
        .map(|_| ())
    }

    fn set_agent_collection_interval(&mut self, agent_id: &str, seconds: i32) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET collection_interval=? WHERE agent_id=?;",
            params![seconds, agent_id],
            "set_agent_collection_interval",
        )
        .map(|_| ())
    }

    fn set_agent_heartbeat_interval(&mut self, agent_id: &str, seconds: i32) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET heartbeat_interval=? WHERE agent_id=?;",
            params![seconds, agent_id],
            "set_agent_heartbeat_interval",
        )
        .map(|_| ())
    }

    fn set_agent_process_limit(&mut self, agent_id: &str, limit: i32) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET process_limit=? WHERE agent_id=?;",
            params![limit, agent_id],
            "set_agent_process_limit",
        )
        .map(|_| ())
    }

    fn save_agent_configuration(&mut self, agent_id: &str, update: &AgentConfigUpdate) -> StoreResult<bool> {
        // One statement: every part changes together or not at all.
        run(
            &self.conn,
            "UPDATE agents SET collection_interval=?,heartbeat_interval=?,process_limit=?,\
             collector_config_json=?,runbook_markdown=COALESCE(?,runbook_markdown) \
             WHERE agent_id=?;",
            params![
                update.collection_interval,
                update.heartbeat_interval,
                update.process_limit,
                collector_config_json(&update.collector_config),
                update.runbook_markdown,
                agent_id,
            ],
            "step save_agent_configuration",
        )
        .map(|changed| changed > 0)
    }

    fn create_tenant(&mut self, name: &str, created_at: i64) -> StoreResult<Option<i64>> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let Some(tenant_id) = create_tenant_rows(&tx, None, name, false, created_at)? else {
            return Ok(None);
        };
        tx_commit(tx, "sqlite exec")?;
        Ok(Some(tenant_id))
    }

    fn get_tenant(&mut self, tenant_id: i64) -> StoreResult<Option<TenantRecord>> {
        let sql = format!("SELECT {TENANT_COLUMNS} FROM tenants WHERE tenant_id=?;");
        first(&self.conn, &sql, params![tenant_id], "get_tenant", row_to_tenant)
    }

    fn tenant_suspended(&mut self, tenant_id: i64) -> StoreResult<Option<bool>> {
        first(
            &self.conn,
            "SELECT suspended FROM tenants WHERE tenant_id=?;",
            params![tenant_id],
            "tenant_suspended",
            |row| flag(row, 0),
        )
    }

    fn list_tenants(&mut self) -> StoreResult<Vec<TenantRecord>> {
        let sql = format!("SELECT {TENANT_COLUMNS} FROM tenants ORDER BY tenant_id;");
        all(&self.conn, &sql, [], "list_tenants", row_to_tenant)
    }

    fn create_tenant_with_admin(
        &mut self,
        name: &str,
        admin_login: &str,
        password_hash: &str,
        created_at: i64,
    ) -> StoreResult<NewTenant> {
        // Rolls back unless committed: the tenant, its groups and its admin
        // come together or not at all.
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let Some(tenant_id) = create_tenant_rows(&tx, None, name, false, created_at)? else {
            return Ok(NewTenant::NameTaken);
        };
        let Some(admin_user_id) = create_user_row(&tx, tenant_id, admin_login, password_hash, Level::Admin)? else {
            return Ok(NewTenant::LoginTaken);
        };
        run(
            &tx,
            "UPDATE users SET password_change_required=1 WHERE user_id=?;",
            params![admin_user_id],
            "step create_tenant_with_admin",
        )?;
        tx_commit(tx, "sqlite exec")?;
        Ok(NewTenant::Created {
            tenant_id,
            admin_user_id,
        })
    }

    fn rename_tenant(&mut self, tenant_id: i64, name: &str) -> StoreResult<i32> {
        in_tx(&mut self.conn, true, |c| {
            if tenant_flags(c, tenant_id)?.is_none() {
                return Ok((0, false));
            }
            let taken = first(
                c,
                "SELECT 1 FROM tenants WHERE name=? AND tenant_id<>?;",
                params![name, tenant_id],
                "rename_tenant name",
                |row| int(row, 0),
            )?
            .is_some();
            if taken {
                return Ok((NAME_TAKEN, false));
            }
            run(
                c,
                "UPDATE tenants SET name=? WHERE tenant_id=?;",
                params![name, tenant_id],
                "step rename_tenant",
            )?;
            Ok((1, true))
        })
    }

    fn get_enrollment_token(&mut self, tenant_id: i64) -> StoreResult<Option<EnrollmentToken>> {
        first(
            &self.conn,
            "SELECT enrollment_token,enrollment_token_created_at FROM tenants WHERE tenant_id=?;",
            params![tenant_id],
            "get_enrollment_token",
            |row| {
                Ok(EnrollmentToken {
                    token: text(row, 0)?,
                    created_at: int(row, 1)?,
                })
            },
        )
    }

    fn replace_enrollment_token(&mut self, tenant_id: i64, created_at: i64) -> StoreResult<Option<EnrollmentToken>> {
        let (token, token_hash) = new_enrollment_token()?;
        let changed = run(
            &self.conn,
            "UPDATE tenants SET enrollment_token=?,enrollment_token_hash=?,enrollment_token_created_at=? \
             WHERE tenant_id=?;",
            params![token, token_hash, created_at, tenant_id],
            "replace_enrollment_token",
        )?;
        Ok((changed > 0).then_some(EnrollmentToken { token, created_at }))
    }

    fn upsert_pending_agent(&mut self, rec: &AgentRecord, token: &str) -> StoreResult<PendingWrite> {
        let token_hash = enrollment_token_hash(token)?;
        // An immediate transaction: no replacement or suspension can commit
        // between the check and the write.
        in_tx(&mut self.conn, true, |c| {
            let current = first(
                c,
                "SELECT 1 FROM tenants WHERE tenant_id=? AND enrollment_token_hash=? AND suspended=0;",
                params![rec.tenant_id, token_hash],
                "upsert_pending_agent tenant",
                |_| Ok(()),
            )?;
            if current.is_none() {
                return Ok((PendingWrite::TokenChanged, false));
            }
            if upsert_agent_on(c, rec, true)? == 0 {
                return Ok((PendingWrite::RecordChanged, false));
            }
            Ok((PendingWrite::Stored, true))
        })
    }

    fn find_enrollment_tenant(&mut self, token: &str) -> StoreResult<Option<EnrollmentTenant>> {
        let token_hash = enrollment_token_hash(token)?;
        first(
            &self.conn,
            "SELECT tenant_id,suspended FROM tenants WHERE enrollment_token_hash=?;",
            params![token_hash],
            "find_enrollment_tenant",
            |row| {
                Ok(EnrollmentTenant {
                    tenant_id: int(row, 0)?,
                    suspended: flag(row, 1)?,
                })
            },
        )
    }

    fn set_tenant_suspended(&mut self, tenant_id: i64, suspended: bool) -> StoreResult<i32> {
        in_tx(&mut self.conn, true, |c| {
            let Some((is_global, _)) = tenant_flags(c, tenant_id)? else {
                return Ok((0, false));
            };
            if is_global {
                return Ok((BUILT_IN_TENANT, false));
            }
            run(
                c,
                "UPDATE tenants SET suspended=? WHERE tenant_id=?;",
                params![suspended, tenant_id],
                "step set_tenant_suspended",
            )?;
            if suspended {
                // Its users cannot sign in, and those signed in are signed out:
                // a resume does not bring the sessions back.
                run(
                    c,
                    "DELETE FROM sessions WHERE user_id IN (SELECT user_id FROM users WHERE tenant_id=?);",
                    params![tenant_id],
                    "step set_tenant_suspended sessions",
                )?;
            }
            Ok((1, true))
        })
    }

    fn delete_tenant(&mut self, tenant_id: i64) -> StoreResult<i32> {
        // BEGIN IMMEDIATE: no agent can join the tenant between the count and
        // the delete.
        in_tx(&mut self.conn, true, |c| {
            let Some((is_global, suspended)) = tenant_flags(c, tenant_id)? else {
                return Ok((0, false));
            };
            if is_global {
                return Ok((BUILT_IN_TENANT, false));
            }
            let agents = first(
                c,
                "SELECT COUNT(*) FROM agents WHERE tenant_id=?;",
                params![tenant_id],
                "delete_tenant agents",
                |row| int(row, 0),
            )?
            .unwrap_or(0);
            if !suspended || agents > 0 {
                return Ok((TENANT_IN_USE, false));
            }
            // Groups, users (and so memberships and sessions), views,
            // silences, maintenance windows and runbooks cascade.
            run(
                c,
                "DELETE FROM tenants WHERE tenant_id=?;",
                params![tenant_id],
                "step delete_tenant",
            )?;
            Ok((1, true))
        })
    }

    fn list_groups(&mut self, tenant_id: i64) -> StoreResult<Vec<GroupRecord>> {
        all(
            &self.conn,
            "SELECT group_id,tenant_id,level FROM groups WHERE tenant_id=? ORDER BY level;",
            params![tenant_id],
            "list_groups",
            row_to_group,
        )
    }

    fn get_group(&mut self, group_id: i64) -> StoreResult<Option<GroupRecord>> {
        first(
            &self.conn,
            "SELECT group_id,tenant_id,level FROM groups WHERE group_id=?;",
            params![group_id],
            "get_group",
            row_to_group,
        )
    }

    fn get_user_by_login(&mut self, login: &str) -> StoreResult<Option<UserRecord>> {
        let sql = format!("{USER_SELECT} WHERE u.login_key=?;");
        first(
            &self.conn,
            &sql,
            params![login_key(login)],
            "get_user_by_login",
            row_to_user,
        )
    }

    fn get_user(&mut self, user_id: i64) -> StoreResult<Option<UserRecord>> {
        let sql = format!("{USER_SELECT} WHERE u.user_id=?;");
        first(&self.conn, &sql, params![user_id], "get_user", row_to_user)
    }

    fn list_users(&mut self, tenant_id: i64) -> StoreResult<Vec<UserRecord>> {
        let sql = format!("{USER_SELECT} WHERE u.tenant_id=? ORDER BY u.login_key;");
        all(&self.conn, &sql, params![tenant_id], "list_users", row_to_user)
    }

    fn list_all_users(&mut self) -> StoreResult<Vec<UserRecord>> {
        let sql = format!("{USER_SELECT} ORDER BY u.tenant_id, u.login_key;");
        all(&self.conn, &sql, [], "list_all_users", row_to_user)
    }

    fn create_user(
        &mut self,
        tenant_id: i64,
        login: &str,
        password_hash: &str,
        level: Level,
    ) -> StoreResult<Option<i64>> {
        // Rolls back unless committed: the user and its group come together.
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let Some(user_id) = create_user_row(&tx, tenant_id, login, password_hash, level)? else {
            return Ok(None);
        };
        tx_commit(tx, "sqlite exec")?;
        Ok(Some(user_id))
    }

    fn get_user_groups(&mut self, user_id: i64) -> StoreResult<Vec<i64>> {
        all(
            &self.conn,
            "SELECT group_id FROM user_groups WHERE user_id=? ORDER BY group_id;",
            params![user_id],
            "get_user_groups",
            |row| int(row, 0),
        )
    }

    fn add_group_member(&mut self, tenant_id: i64, group_id: i64, user_id: i64) -> StoreResult<i32> {
        in_tx(&mut self.conn, true, |c| {
            if let Err(verdict) = check_membership(c, tenant_id, group_id, user_id)? {
                return Ok((verdict, false));
            }
            run(
                c,
                "INSERT OR IGNORE INTO user_groups(user_id,group_id) VALUES(?,?);",
                params![user_id, group_id],
                "step add_group_member",
            )?;
            Ok((1, true))
        })
    }

    fn remove_group_member(&mut self, tenant_id: i64, group_id: i64, user_id: i64) -> StoreResult<i32> {
        in_tx(&mut self.conn, true, |c| {
            let (level, built_in) = match check_membership(c, tenant_id, group_id, user_id)? {
                Ok(found) => found,
                Err(verdict) => return Ok((verdict, false)),
            };
            let groups = all(
                c,
                "SELECT group_id FROM user_groups WHERE user_id=?;",
                params![user_id],
                "remove_group_member groups",
                |row| int(row, 0),
            )?;
            if !groups.contains(&group_id) {
                return Ok((1, false)); // not a member: nothing to take away
            }
            let last_group = groups.len() == 1;
            if last_group && level == Level::Viewer {
                return Ok((ONLY_GROUP, false));
            }
            if level == Level::Admin && built_in {
                return Ok((BUILT_IN_ADMIN, false));
            }
            if level == Level::Admin && is_last_admin(c, user_id)? {
                return Ok((LAST_ADMIN, false));
            }
            run(
                c,
                "DELETE FROM user_groups WHERE user_id=? AND group_id=?;",
                params![user_id, group_id],
                "step remove_group_member",
            )?;
            if last_group {
                // A user is never in no group: the last one gone, they view.
                run(
                    c,
                    "INSERT INTO user_groups(user_id,group_id) SELECT ?,group_id FROM groups \
                     WHERE tenant_id=? AND level=?;",
                    params![user_id, tenant_id, Level::Viewer.rank()],
                    "step remove_group_member viewer",
                )?;
            }
            Ok((1, true))
        })
    }

    fn disable_user(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        disable_account(&mut self.conn, user_id, tenant_id, false)
    }

    fn enable_user(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        in_tx(&mut self.conn, true, |c| {
            match user_tenant(c, user_id)? {
                None => return Ok((0, false)),
                Some((owner, _)) if owner != tenant_id => return Ok((OUT_OF_SCOPE, false)),
                Some(_) => {}
            }
            let changed = count(run(
                c,
                "UPDATE users SET disabled=0 WHERE user_id=?;",
                params![user_id],
                "step enable_user",
            )?);
            Ok((changed, true))
        })
    }

    fn delete_user(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        in_tx(&mut self.conn, true, |c| {
            let verdict = check_account_removal(c, user_id, tenant_id)?;
            if verdict != 1 {
                return Ok((verdict, false));
            }
            // Sessions and memberships go with the row (ON DELETE CASCADE).
            let changed = count(run(
                c,
                "DELETE FROM users WHERE user_id=? AND built_in=0;",
                params![user_id],
                "step delete_user",
            )?);
            // A private view is its owner's alone: nobody else can see, edit or
            // delete it, so it goes with the user. Public views stay with the
            // tenant.
            if changed > 0 {
                run(
                    c,
                    "DELETE FROM views WHERE owner_user_id=? AND is_public=0;",
                    params![user_id],
                    "step delete_user_private_views",
                )?;
            }
            Ok((changed, true))
        })
    }

    fn update_user_password(&mut self, user_id: i64, password_hash: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE users SET password_hash=?,password_change_required=0 WHERE user_id=?;",
            params![password_hash, user_id],
            "step update_user_password",
        )
        .map(|_| ())
    }

    fn create_session(&mut self, session: &SessionRecord) -> StoreResult<()> {
        let token_hash = hashed(&session.token)?;
        run(
            &self.conn,
            "INSERT OR REPLACE INTO sessions(token,user_id,created_at,expires_at) VALUES(?,?,?,?);",
            params![token_hash, session.user_id, session.created_at, session.expires_at],
            "step create_session",
        )
        .map(|_| ())
    }

    fn get_session(&mut self, token: &str, now_ms: i64) -> StoreResult<Option<SessionRecord>> {
        let token_hash = hashed(token)?;
        let session = first(
            &self.conn,
            "SELECT s.token,u.user_id,u.login,u.tenant_id,t.is_global,\
             COALESCE((SELECT MAX(g.level) FROM user_groups ug JOIN groups g ON g.group_id=ug.group_id \
             WHERE ug.user_id=u.user_id),1),s.created_at,s.expires_at FROM sessions s \
             JOIN users u ON s.user_id=u.user_id JOIN tenants t ON t.tenant_id=u.tenant_id \
             WHERE s.token=? AND s.expires_at>? AND u.disabled=0 AND t.suspended=0;",
            params![token_hash, now_ms],
            "get_session",
            row_to_session,
        )?;
        // The row holds the hash; the caller's own token goes back out so that
        // passing it to another store call hashes it only once.
        Ok(session.map(|mut session| {
            session.token = token.to_string();
            session
        }))
    }

    fn delete_session(&mut self, token: &str) -> StoreResult<()> {
        let token_hash = hashed(token)?;
        run(
            &self.conn,
            "DELETE FROM sessions WHERE token=?;",
            params![token_hash],
            "step delete_session",
        )
        .map(|_| ())
    }

    fn delete_sessions_for_user(&mut self, user_id: i64, keep_token: &str) -> StoreResult<i32> {
        delete_sessions_for_user_in(&self.conn, user_id, keep_token)
    }

    fn delete_expired_sessions(&mut self, now_ms: i64) -> StoreResult<i32> {
        run(
            &self.conn,
            "DELETE FROM sessions WHERE expires_at<=?;",
            params![now_ms],
            "step delete_expired_sessions",
        )
        .map(count)
    }

    fn create_session_if_credentials_current(
        &mut self,
        session: &SessionRecord,
        password_hash: &str,
    ) -> StoreResult<bool> {
        // One statement, so the check and the insert cannot interleave with a
        // password change or disable.
        let token_hash = hashed(&session.token)?;
        run(
            &self.conn,
            "INSERT OR REPLACE INTO sessions(token,user_id,created_at,expires_at) \
             SELECT ?,u.user_id,?,? FROM users u JOIN tenants t ON t.tenant_id=u.tenant_id \
             WHERE u.user_id=? AND u.password_hash=? AND u.disabled=0 AND t.suspended=0;",
            params![
                token_hash,
                session.created_at,
                session.expires_at,
                session.user_id,
                password_hash
            ],
            "step create_session_if_credentials_current",
        )
        .map(|changed| changed > 0)
    }

    fn update_user_password_and_revoke_sessions(
        &mut self,
        user_id: i64,
        password_hash: &str,
        keep_token: &str,
    ) -> StoreResult<Option<i32>> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let changed = run(
            &tx,
            "UPDATE users SET password_hash=?,password_change_required=1 WHERE user_id=?;",
            params![password_hash, user_id],
            "step update_user_password",
        )?;
        // Zero rows changed means the user does not exist (or was deleted a
        // moment ago): nothing to revoke and nothing to report as changed.
        let found = changed > 0;
        let revoked = if found {
            delete_sessions_for_user_in(&tx, user_id, keep_token)?
        } else {
            0
        };
        tx_commit(tx, "sqlite exec")?;
        Ok(found.then_some(revoked))
    }

    fn update_user_password_if_current_and_revoke_sessions(
        &mut self,
        user_id: i64,
        expected_hash: &str,
        new_hash: &str,
        caller_token: &str,
        clock: WallClock<'_>,
    ) -> StoreResult<PasswordChangeResult> {
        let result = |status, revoked| PasswordChangeResult { status, revoked };
        // BEGIN IMMEDIATE makes this the only writer, so no logout, disable or
        // reset can commit while the transaction is open.
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        // Read only now: BEGIN IMMEDIATE may have waited (busy timeout) for
        // another writer, and the session must still be valid when the change is
        // made. Time also passes while the statements below run, so expiry is
        // judged again on a fresh reading just before the commit.
        let now_ms = clock();
        // An empty caller_token hashes to "" and matches no session.
        let caller_hash = hashed_kept(caller_token)?;
        // Every condition is in the one statement, so an admin reset, a
        // disable, a revocation or the expiry of the caller's session cannot
        // slip in between the check and the write. A session is valid while
        // expires_at > now, the same test get_session applies.
        let changed = run(
            &tx,
            "UPDATE users SET password_hash=?,password_change_required=0 \
             WHERE user_id=? AND password_hash=? AND disabled=0 \
             AND EXISTS (SELECT 1 FROM sessions \
             WHERE sessions.token=? AND sessions.user_id=users.user_id \
             AND sessions.expires_at>?);",
            params![new_hash, user_id, expected_hash, caller_hash, now_ms],
            "step update_user_password_if_current",
        )?;
        if changed == 0 {
            // Nothing written: the guard rolls back. A changed hash is reported
            // before an ended session, because an admin reset also revokes the
            // caller's session and the conflict is the more useful answer.
            let stored = first(
                &tx,
                "SELECT password_hash FROM users WHERE user_id=?;",
                params![user_id],
                "stored_password_hash",
                |row| text(row, 0),
            )?;
            return Ok(match stored {
                None => result(PasswordChangeStatus::UserNotFound, 0),
                Some(stored) if stored != expected_hash => result(PasswordChangeStatus::PasswordChanged, 0),
                Some(_) => result(PasswordChangeStatus::SessionEnded, 0),
            });
        }
        let revoked = delete_sessions_for_user_in(&tx, user_id, caller_token)?;
        // Final check, after the last statement, as on PostgreSQL: the caller's
        // session must still be valid now. No other writer can remove it inside
        // this transaction, but it can expire. Otherwise the guard rolls back
        // the UPDATE and the DELETE.
        let still_valid = exists(
            &tx,
            "SELECT 1 FROM sessions WHERE token=? AND user_id=? AND expires_at>?;",
            params![caller_hash, user_id, clock()],
            "session_valid_at",
        )?;
        if !still_valid {
            return Ok(result(PasswordChangeStatus::SessionEnded, 0));
        }
        tx_commit(tx, "sqlite exec")?;
        Ok(result(PasswordChangeStatus::Changed, revoked))
    }

    fn update_user_password_if_current_and_create_session(
        &mut self,
        session: &SessionRecord,
        expected_hash: &str,
        new_hash: &str,
    ) -> StoreResult<Option<i32>> {
        let token_hash = hashed(&session.token)?;
        // BEGIN IMMEDIATE makes this the only writer, so no reset, disable,
        // suspension or other sign-in can commit between the check and the new
        // session. A suspended tenant's user signs in no more with a new
        // password than without one.
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let changed = run(
            &tx,
            "UPDATE users SET password_hash=?,password_change_required=0 WHERE user_id=? AND password_hash=? \
             AND disabled=0 AND tenant_id IN (SELECT tenant_id FROM tenants WHERE suspended=0);",
            params![new_hash, session.user_id, expected_hash],
            "step update_user_password_if_current",
        )?;
        if changed == 0 {
            return Ok(None); // the guard rolls back
        }
        // Every session the old password opened ends, expired rows included.
        let revoked = delete_sessions_for_user_in(&tx, session.user_id, "")?;
        run(
            &tx,
            "INSERT INTO sessions(token,user_id,created_at,expires_at) VALUES(?,?,?,?);",
            params![token_hash, session.user_id, session.created_at, session.expires_at],
            "step create_session",
        )?;
        tx_commit(tx, "sqlite exec")?;
        Ok(Some(revoked))
    }

    fn enable_user_and_revoke_sessions(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<Option<i32>> {
        // One transaction covers the tenant check, the enable and the revocation.
        in_tx(&mut self.conn, true, |c| {
            match user_tenant(c, user_id)? {
                None => return Ok((None, false)),
                Some((owner, _)) if owner != tenant_id => return Ok((Some(OUT_OF_SCOPE), false)),
                Some(_) => {}
            }
            // Only a disabled user changes, so a retried enable is not a transition.
            let changed = run(
                c,
                "UPDATE users SET disabled=0 WHERE user_id=? AND disabled<>0;",
                params![user_id],
                "step enable_user_and_revoke_sessions",
            )?;
            if changed > 0 {
                let revoked = delete_sessions_for_user_in(c, user_id, "")?;
                return Ok((Some(revoked), true));
            }
            Ok((Some(0), true)) // already enabled: success, nothing revoked, nothing written
        })
    }

    fn disable_user_and_revoke_sessions(&mut self, user_id: i64, tenant_id: i64) -> StoreResult<i32> {
        disable_account(&mut self.conn, user_id, tenant_id, true)
    }

    fn insert_metrics(&mut self, row: &MetricsRow) -> StoreResult<()> {
        run(
            &self.conn,
            "INSERT INTO metrics(agent_id,timestamp_ms,metrics_cbor) VALUES(?,?,?);",
            params![row.agent_id, row.timestamp_ms, row.metrics_cbor],
            "step insert_metrics",
        )
        .map(|_| ())
    }

    fn get_metrics(&mut self, agent_id: &str, limit: i32) -> StoreResult<Vec<MetricsRow>> {
        if limit <= 0 {
            return Ok(Vec::new()); // same on every backend: a non-positive limit returns nothing
        }
        all(
            &self.conn,
            "SELECT agent_id,timestamp_ms,metrics_cbor FROM metrics WHERE agent_id=? ORDER BY \
             timestamp_ms DESC,id DESC LIMIT ?;",
            params![agent_id, limit],
            "get_metrics",
            row_to_metrics,
        )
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
        // returned oldest first.
        all(
            &self.conn,
            "SELECT agent_id,timestamp_ms,metrics_cbor FROM (\
             SELECT id,agent_id,timestamp_ms,metrics_cbor FROM metrics \
             WHERE agent_id=? AND timestamp_ms>=? AND timestamp_ms<=? \
             ORDER BY timestamp_ms DESC,id DESC LIMIT ?) \
             ORDER BY timestamp_ms ASC,id ASC;",
            params![agent_id, since_ms, until_ms, limit],
            "get_metrics_in_window",
            row_to_metrics,
        )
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
        all(
            &self.conn,
            "WITH RECURSIVE picked(ts) AS (\
             SELECT MIN(timestamp_ms) FROM metrics \
             WHERE agent_id=?1 AND timestamp_ms>=?2 AND timestamp_ms<=?3 \
             UNION ALL \
             SELECT (SELECT MIN(timestamp_ms) FROM metrics \
             WHERE agent_id=?1 AND timestamp_ms>=(picked.ts/?4+1)*?4 AND timestamp_ms<=?3) \
             FROM picked WHERE picked.ts IS NOT NULL) \
             SELECT m.agent_id,m.timestamp_ms,m.metrics_cbor FROM picked \
             JOIN metrics m ON m.id=(SELECT MAX(id) FROM metrics WHERE agent_id=?1 AND timestamp_ms=picked.ts) \
             ORDER BY m.timestamp_ms ASC;",
            params![agent_id, since_ms, until_ms, step_ms],
            "sample_metrics",
            row_to_metrics,
        )
    }

    fn latest_metrics(&mut self) -> StoreResult<Vec<MetricsRow>> {
        all(
            &self.conn,
            "
        SELECT m.agent_id, m.timestamp_ms, m.metrics_cbor
        FROM metrics m
        INNER JOIN (
            SELECT agent_id, MAX(timestamp_ms) AS ts FROM metrics GROUP BY agent_id
        ) latest ON m.agent_id = latest.agent_id AND m.timestamp_ms = latest.ts
        -- Equal timestamps: keep only the newest insert, like PostgreSQL.
        WHERE m.id = (SELECT MAX(m2.id) FROM metrics m2
                      WHERE m2.agent_id = m.agent_id AND m2.timestamp_ms = m.timestamp_ms)
        ORDER BY m.agent_id;
    ",
            [],
            "latest_metrics",
            row_to_metrics,
        )
    }

    fn insert_status_history(&mut self, row: &StatusHistoryRow) -> StoreResult<()> {
        insert_status_history_row(&self.conn, row)
    }

    fn insert_status_history_with_alert(&mut self, row: &StatusHistoryRow, alert: &AlertRecord) -> StoreResult<i64> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        insert_status_history_row(&tx, row)?;
        let alert_id = insert_alert_row(&tx, alert)?;
        tx_commit(tx, "sqlite exec")?;
        Ok(alert_id)
    }

    fn latest_status_for_indicator(
        &mut self,
        agent_id: &str,
        indicator: &str,
    ) -> StoreResult<Option<StatusHistoryRow>> {
        first(
            &self.conn,
            "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM \
             status_history WHERE agent_id=? AND indicator=? ORDER BY created_at DESC,id DESC LIMIT 1;",
            params![agent_id, indicator],
            "latest_status_for_indicator",
            row_to_status,
        )
    }

    fn list_status_history(&mut self, agent_id: &str, limit: i32) -> StoreResult<Vec<StatusHistoryRow>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        all(
            &self.conn,
            "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM \
             status_history WHERE agent_id=? ORDER BY created_at DESC,id DESC LIMIT ?;",
            params![agent_id, limit],
            "list_status_history",
            row_to_status,
        )
    }

    fn latest_status_per_indicator(&mut self, agent_id: &str) -> StoreResult<Vec<StatusHistoryRow>> {
        all(
            &self.conn,
            "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM \
             status_history WHERE agent_id=? AND id IN (SELECT MAX(id) FROM status_history \
             WHERE agent_id=? GROUP BY indicator);",
            params![agent_id, agent_id],
            "latest_status_per_indicator",
            row_to_status,
        )
    }

    fn first_status_per_indicator(&mut self, agent_id: &str) -> StoreResult<Vec<(String, i64)>> {
        all(
            &self.conn,
            "SELECT indicator,MIN(created_at) FROM status_history WHERE agent_id=? \
             GROUP BY indicator ORDER BY indicator;",
            params![agent_id],
            "first_status_per_indicator",
            |row| Ok((text(row, 0)?, row.get(1)?)),
        )
    }

    fn latest_indicator_status_all(&mut self) -> StoreResult<Vec<IndicatorStatusRow>> {
        // MAX(id) is the newest row of each (agent, indicator): ids only grow, so
        // no timestamp tie-break is needed.
        all(
            &self.conn,
            "SELECT agent_id,indicator,new_status FROM status_history WHERE id IN \
             (SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator) \
             ORDER BY agent_id, indicator;",
            [],
            "latest_indicator_status_all",
            |row| {
                Ok(IndicatorStatusRow {
                    agent_id: text(row, 0)?,
                    indicator: text(row, 1)?,
                    new_status: text(row, 2)?,
                })
            },
        )
    }

    fn get_pending_status(&mut self, agent_id: &str, indicator: &str) -> StoreResult<Option<PendingStatusRecord>> {
        first(
            &self.conn,
            "SELECT agent_id,indicator,target_status,count FROM pending_status WHERE agent_id=? AND indicator=?;",
            params![agent_id, indicator],
            "get_pending_status",
            row_to_pending_status,
        )
    }

    fn set_pending_status(
        &mut self,
        agent_id: &str,
        indicator: &str,
        target_status: &str,
        count: i32,
    ) -> StoreResult<()> {
        run(
            &self.conn,
            "INSERT INTO pending_status(agent_id,indicator,target_status,count) VALUES(?,?,?,?) \
             ON CONFLICT(agent_id,indicator) DO UPDATE SET \
             target_status=excluded.target_status,count=excluded.count;",
            params![agent_id, indicator, target_status, count],
            "step set_pending_status",
        )
        .map(|_| ())
    }

    fn clear_pending_status(&mut self, agent_id: &str, indicator: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "DELETE FROM pending_status WHERE agent_id=? AND indicator=?;",
            params![agent_id, indicator],
            "step clear_pending_status",
        )
        .map(|_| ())
    }

    fn insert_alert(&mut self, alert: &AlertRecord) -> StoreResult<i64> {
        insert_alert_row(&self.conn, alert)
    }

    fn insert_heartbeat_alert_if_absent(&mut self, alert: &AlertRecord) -> StoreResult<i64> {
        // One statement, so the existence check and the insert cannot interleave
        // with another writer (or another server node on a shared database).
        let changed = run(
            &self.conn,
            "INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,\
             acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url) \
             SELECT ?1,'Heartbeat',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11 \
             WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE agent_id=?1 AND indicator='Heartbeat' \
             AND deleted_at=0);",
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
                alert.runbook_url
            ],
            "step insert_heartbeat_alert_if_absent",
        )?;
        Ok(if changed > 0 { self.conn.last_insert_rowid() } else { 0 })
    }

    fn list_alerts(&mut self, include_deleted: bool) -> StoreResult<Vec<AlertRecord>> {
        let filter = if include_deleted { "" } else { " WHERE deleted_at=0" };
        let sql = format!("SELECT {ALERT_COLUMNS} FROM alerts{filter} ORDER BY created_at DESC,alert_id DESC;");
        all(&self.conn, &sql, [], "list_alerts", row_to_alert)
    }

    fn list_unacknowledged_alerts(&mut self) -> StoreResult<Vec<AlertRecord>> {
        let sql = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts WHERE deleted_at=0 AND acknowledged_at=0 \
             ORDER BY created_at DESC,alert_id DESC;"
        );
        all(&self.conn, &sql, [], "list_unacknowledged_alerts", row_to_alert)
    }

    fn query_alerts(&mut self, query: &AlertQuery) -> StoreResult<Vec<AlertRecord>> {
        let mut sql = format!("{ALERT_JOIN_SELECT} WHERE 1=1");
        let mut binds: Vec<i64> = Vec::new();
        if !query.include_deleted {
            sql.push_str(" AND a.deleted_at=0");
        }
        if query.unacknowledged_only {
            sql.push_str(" AND a.acknowledged_at=0");
        }
        if query.tenant_id > 0 {
            sql.push_str(" AND g.tenant_id=?");
            binds.push(query.tenant_id);
        }
        if !query.alert_ids.is_empty() {
            sql.push_str(" AND a.alert_id IN (?");
            for _ in 1..query.alert_ids.len() {
                sql.push_str(",?");
            }
            sql.push(')');
            binds.extend(&query.alert_ids);
        }
        if let Some(before) = &query.before {
            sql.push_str(" AND (a.created_at,a.alert_id) < (?,?)");
            binds.push(before.created_at);
            binds.push(before.alert_id);
        }
        sql.push_str(" ORDER BY a.created_at DESC,a.alert_id DESC");
        // SQLite needs a LIMIT before OFFSET; -1 means unlimited.
        if query.limit > 0 || query.offset > 0 {
            sql.push_str(" LIMIT ? OFFSET ?");
            binds.push(if query.limit > 0 { i64::from(query.limit) } else { -1 });
            binds.push(query.offset);
        }
        sql.push(';');

        let what = "query_alerts";
        let mut stmt = self.conn.prepare(&sql).ctx(what)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds), row_to_alert)
            .ctx(what)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().ctx(what)
    }

    fn get_alert(&mut self, alert_id: i64) -> StoreResult<Option<AlertRecord>> {
        let sql = format!("{ALERT_JOIN_SELECT} WHERE a.alert_id=?;");
        first(&self.conn, &sql, params![alert_id], "get_alert", row_to_alert)
    }

    fn acknowledge_alert(
        &mut self,
        alert_id: i64,
        username: &str,
        acknowledged_at: i64,
        note: &str,
    ) -> StoreResult<()> {
        acknowledge_alert_in(&self.conn, alert_id, username, acknowledged_at, note)
    }

    fn bulk_acknowledge_alerts(
        &mut self,
        alert_ids: &[i64],
        username: &str,
        acknowledged_at: i64,
        note: &str,
    ) -> StoreResult<()> {
        // All or nothing: a failure part-way must not leave half the alerts changed.
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        for id in alert_ids {
            acknowledge_alert_in(&tx, *id, username, acknowledged_at, note)?;
        }
        tx_commit(tx, "sqlite exec")
    }

    fn soft_delete_alert(&mut self, alert_id: i64, deleted_at: i64) -> StoreResult<()> {
        soft_delete_alert_in(&self.conn, alert_id, deleted_at)
    }

    fn bulk_soft_delete_alerts(&mut self, alert_ids: &[i64], deleted_at: i64) -> StoreResult<()> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        for id in alert_ids {
            soft_delete_alert_in(&tx, *id, deleted_at)?;
        }
        tx_commit(tx, "sqlite exec")
    }

    fn clear_active_alerts_for_agent(&mut self, agent_id: &str, cleared_at: i64) -> StoreResult<()> {
        clear_active_alert_rows(&self.conn, agent_id, cleared_at)
    }

    fn set_agent_description(&mut self, agent_id: &str, description: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET description=? WHERE agent_id=?;",
            params![description, agent_id],
            "step set_agent_description",
        )
        .map(|_| ())
    }

    fn set_agent_runbook(&mut self, agent_id: &str, markdown: &str) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE agents SET runbook_markdown=? WHERE agent_id=?;",
            params![markdown, agent_id],
            "step set_agent_runbook",
        )
        .map(|_| ())
    }

    fn get_offline_unalerted_agent_ids(&mut self) -> StoreResult<Vec<String>> {
        all(
            &self.conn,
            "SELECT a.agent_id FROM agents a WHERE a.approved=1 AND a.connected=0 \
             AND a.maintenance=0 AND a.last_seen>0 \
             AND NOT EXISTS (\
               SELECT 1 FROM tenants t WHERE t.tenant_id=a.tenant_id AND t.suspended<>0\
             ) \
             AND NOT EXISTS (\
               SELECT 1 FROM alerts al WHERE al.agent_id=a.agent_id \
               AND al.indicator='Heartbeat' AND al.deleted_at=0\
             );",
            [],
            "get_offline_unalerted_agent_ids",
            |row| text(row, 0),
        )
    }

    fn has_open_alert(&mut self, agent_id: &str, indicator: &str, new_status: &str) -> StoreResult<bool> {
        // A failing read is an error, so it never looks like "no open alert"
        // and lets the pipeline insert a duplicate.
        exists(
            &self.conn,
            "SELECT 1 FROM alerts WHERE agent_id=? AND indicator=? AND new_status=? \
             AND deleted_at=0 AND acknowledged_at=0 LIMIT 1;",
            params![agent_id, indicator, new_status],
            "has_open_alert",
        )
    }

    fn archive_heartbeat_alerts_for_agent(&mut self, agent_id: &str, deleted_at: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE alerts SET deleted_at=? WHERE agent_id=? AND indicator='Heartbeat' AND deleted_at=0;",
            params![deleted_at, agent_id],
            "step archive_heartbeat_alerts_for_agent",
        )
        .map(|_| ())
    }

    fn escalate_old_alerts(&mut self, tenant_id: i64, cutoff_ms: i64, now_ms: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE alerts SET escalated_at=? WHERE deleted_at=0 AND acknowledged_at=0 AND \
             escalated_at=0 AND created_at<? AND agent_id IN (SELECT agent_id FROM agents WHERE tenant_id=?);",
            params![now_ms, cutoff_ms, tenant_id],
            "step escalate_old_alerts",
        )
        .map(|_| ())
    }

    fn count_metrics_in_window(&mut self, agent_id: &str, since_ms: i64, until_ms: i64) -> StoreResult<i64> {
        Ok(first(
            &self.conn,
            "SELECT COUNT(*) FROM metrics WHERE agent_id=? AND timestamp_ms>=? AND timestamp_ms<=?;",
            params![agent_id, since_ms, until_ms],
            "count_metrics_in_window",
            |row| int(row, 0),
        )?
        .unwrap_or(0))
    }

    fn create_maintenance_window(&mut self, rec: &MaintenanceWindowRecord) -> StoreResult<i64> {
        run(
            &self.conn,
            "INSERT INTO maintenance_windows(tenant_id,agent_id,start_ms,end_ms,reason,created_by,created_at) \
             VALUES(?,?,?,?,?,?,?);",
            params![
                rec.tenant_id,
                rec.agent_id,
                rec.start_ms,
                rec.end_ms,
                rec.reason,
                rec.created_by,
                rec.created_at
            ],
            "step create_maintenance_window",
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn list_maintenance_windows(&mut self, tenant_id: i64) -> StoreResult<Vec<MaintenanceWindowRecord>> {
        all(
            &self.conn,
            "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at,tenant_id FROM \
             maintenance_windows WHERE tenant_id=? ORDER BY start_ms DESC,window_id DESC;",
            params![tenant_id],
            "list_maintenance_windows",
            row_to_maintenance_window,
        )
    }

    fn get_maintenance_window(&mut self, window_id: i64) -> StoreResult<Option<MaintenanceWindowRecord>> {
        first(
            &self.conn,
            "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at,tenant_id FROM \
             maintenance_windows WHERE window_id=?;",
            params![window_id],
            "get_maintenance_window",
            row_to_maintenance_window,
        )
    }

    fn delete_maintenance_window(&mut self, window_id: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "DELETE FROM maintenance_windows WHERE window_id=?;",
            params![window_id],
            "step delete_maintenance_window",
        )
        .map(|_| ())
    }

    fn active_maintenance_windows(&mut self, now_ms: i64) -> StoreResult<Vec<MaintenanceWindowRecord>> {
        all(
            &self.conn,
            "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at,tenant_id FROM \
             maintenance_windows WHERE start_ms<=? AND end_ms>? ORDER BY start_ms DESC,window_id DESC;",
            params![now_ms, now_ms],
            "active_maintenance_windows",
            row_to_maintenance_window,
        )
    }

    fn get_setting(&mut self, key: &str, fallback: &str) -> StoreResult<String> {
        Ok(first(
            &self.conn,
            "SELECT value FROM server_settings WHERE key=?;",
            params![key],
            "get_setting",
            |row| text(row, 0),
        )?
        .unwrap_or_else(|| fallback.to_string()))
    }

    fn set_setting(&mut self, key: &str, value: &str) -> StoreResult<()> {
        run(&self.conn, SET_SETTING_SQL, params![key, value], "step set_setting").map(|_| ())
    }

    fn set_settings(&mut self, settings: &[(&str, &str)]) -> StoreResult<()> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        for &(key, value) in settings {
            run(&tx, SET_SETTING_SQL, params![key, value], "step set_settings")?;
        }
        tx_commit(tx, "sqlite exec")
    }

    fn get_tenant_setting(&mut self, tenant_id: i64, key: &str, fallback: &str) -> StoreResult<String> {
        Ok(first(
            &self.conn,
            "SELECT value FROM tenant_settings WHERE tenant_id=? AND key=?;",
            params![tenant_id, key],
            "get_tenant_setting",
            |row| text(row, 0),
        )?
        .unwrap_or_else(|| fallback.to_string()))
    }

    fn list_tenant_setting(&mut self, key: &str) -> StoreResult<Vec<(i64, String)>> {
        all(
            &self.conn,
            "SELECT tenant_id,value FROM tenant_settings WHERE key=? ORDER BY tenant_id;",
            params![key],
            "list_tenant_setting",
            |row| Ok((int(row, 0)?, text(row, 1)?)),
        )
    }

    fn set_tenant_settings(&mut self, tenant_id: i64, settings: &[(&str, &str)]) -> StoreResult<bool> {
        // IMMEDIATE: the tenant cannot be deleted between the check and the
        // writes.
        in_tx(&mut self.conn, true, |c| {
            if tenant_flags(c, tenant_id)?.is_none() {
                return Ok((false, false));
            }
            for &(key, value) in settings {
                run(
                    c,
                    "INSERT INTO tenant_settings(tenant_id,key,value) VALUES(?,?,?) \
                     ON CONFLICT(tenant_id,key) DO UPDATE SET value=excluded.value;",
                    params![tenant_id, key, value],
                    "step set_tenant_settings",
                )?;
            }
            Ok((true, true))
        })
    }

    fn create_silence(&mut self, rec: &SilenceRecord) -> StoreResult<i64> {
        run(
            &self.conn,
            "INSERT INTO silences(tenant_id,agent_id,indicator,reason,until_ms,created_by,created_at) \
             VALUES(?,?,?,?,?,?,?);",
            params![
                rec.tenant_id,
                rec.agent_id,
                rec.indicator,
                rec.reason,
                rec.until_ms,
                rec.created_by,
                rec.created_at
            ],
            "step create_silence",
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn list_silences(&mut self, tenant_id: i64) -> StoreResult<Vec<SilenceRecord>> {
        all(
            &self.conn,
            "SELECT silence_id,agent_id,indicator,reason,until_ms,created_by,created_at,tenant_id \
             FROM silences WHERE tenant_id=? ORDER BY created_at DESC,silence_id DESC;",
            params![tenant_id],
            "list_silences",
            row_to_silence,
        )
    }

    fn get_silence(&mut self, silence_id: i64) -> StoreResult<Option<SilenceRecord>> {
        first(
            &self.conn,
            "SELECT silence_id,agent_id,indicator,reason,until_ms,created_by,created_at,tenant_id \
             FROM silences WHERE silence_id=?;",
            params![silence_id],
            "get_silence",
            row_to_silence,
        )
    }

    fn delete_silence(&mut self, silence_id: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "DELETE FROM silences WHERE silence_id=?;",
            params![silence_id],
            "step delete_silence",
        )
        .map(|_| ())
    }

    fn is_silenced(&mut self, agent_id: &str, indicator: &str, now_ms: i64) -> StoreResult<bool> {
        exists(
            &self.conn,
            "SELECT 1 FROM silences \
             WHERE tenant_id=(SELECT tenant_id FROM agents WHERE agent_id=?1) \
               AND (agent_id='*' OR agent_id=?1) \
               AND (indicator='*' OR indicator=?2) \
               AND until_ms > ?3 LIMIT 1;",
            params![agent_id, indicator, now_ms],
            "is_silenced",
        )
    }

    fn prune_metrics_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        // Batches keep each statement (and the WAL it writes) bounded on a large table.
        loop {
            let deleted = run(
                &self.conn,
                "DELETE FROM metrics WHERE id IN (SELECT id FROM metrics WHERE timestamp_ms < ? LIMIT ?);",
                params![cutoff_ms, PRUNE_BATCH_ROWS],
                "step prune_metrics_before",
            )?;
            if count(deleted) < PRUNE_BATCH_ROWS {
                return Ok(());
            }
        }
    }

    fn prune_status_history_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        // The newest row per indicator is the indicator's current state: keep it.
        delete_with_cutoff(
            &self.conn,
            "DELETE FROM status_history WHERE created_at < ? AND id NOT IN \
             (SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator);",
            cutoff_ms,
            "prune_status_history_before",
        )
    }

    fn prune_alerts_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        // Open alerts (not acknowledged, not soft-deleted) are never pruned.
        delete_with_cutoff(
            &self.conn,
            "DELETE FROM alerts WHERE created_at < ? AND (acknowledged_at > 0 OR deleted_at > 0);",
            cutoff_ms,
            "prune_alerts_before",
        )
    }

    fn prune_log_matches_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        delete_with_cutoff(
            &self.conn,
            "DELETE FROM log_matches WHERE created_at < ?;",
            cutoff_ms,
            "prune_log_matches_before",
        )
    }

    fn prune_silences_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        delete_with_cutoff(
            &self.conn,
            "DELETE FROM silences WHERE until_ms < ?;",
            cutoff_ms,
            "prune_silences_before",
        )
    }

    fn prune_maintenance_windows_before(&mut self, cutoff_ms: i64) -> StoreResult<()> {
        delete_with_cutoff(
            &self.conn,
            "DELETE FROM maintenance_windows WHERE end_ms < ?;",
            cutoff_ms,
            "prune_maintenance_windows_before",
        )
    }

    fn insert_log_match(&mut self, rec: &LogMatchRecord) -> StoreResult<()> {
        run(
            &self.conn,
            "INSERT INTO log_matches(agent_id,indicator_name,path,matched_line,severity,created_at) \
             VALUES(?,?,?,?,?,?);",
            params![
                rec.agent_id,
                rec.indicator_name,
                rec.path,
                rec.matched_line,
                rec.severity,
                rec.created_at
            ],
            "step insert_log_match",
        )
        .map(|_| ())
    }

    fn list_log_matches(&mut self, agent_id: &str, limit: i32) -> StoreResult<Vec<LogMatchRecord>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        all(
            &self.conn,
            "SELECT match_id,agent_id,indicator_name,path,matched_line,severity,created_at \
             FROM log_matches WHERE agent_id=? ORDER BY created_at DESC,match_id DESC LIMIT ?;",
            params![agent_id, limit],
            "list_log_matches",
            row_to_log_match,
        )
    }

    fn create_view(&mut self, rec: &ViewRecord) -> StoreResult<i64> {
        run(
            &self.conn,
            "INSERT INTO views(tenant_id,name,owner_user_id,is_public,config_json,created_at) \
             VALUES(?,?,?,?,?,?);",
            params![
                rec.tenant_id,
                rec.name,
                rec.owner_user_id,
                rec.is_public,
                view_config_json(rec),
                rec.created_at
            ],
            "step create_view",
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn get_view(&mut self, view_id: i64) -> StoreResult<Option<ViewRecord>> {
        first(
            &self.conn,
            "SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.login,''),v.is_public,\
             v.tenant_id,v.created_at,v.config_json \
             FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id \
             WHERE v.view_id=?;",
            params![view_id],
            "get_view",
            row_to_view,
        )
    }

    fn list_views(&mut self, tenant_id: i64, user_id: i64) -> StoreResult<Vec<ViewRecord>> {
        all(
            &self.conn,
            "SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.login,''),v.is_public,\
             v.tenant_id,v.created_at,v.config_json \
             FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id \
             WHERE v.tenant_id=? AND (v.owner_user_id=? OR v.is_public=1) \
             ORDER BY v.created_at ASC,v.view_id ASC;",
            params![tenant_id, user_id],
            "list_views",
            row_to_view,
        )
    }

    fn update_view(&mut self, rec: &ViewRecord) -> StoreResult<()> {
        run(
            &self.conn,
            "UPDATE views SET name=?,is_public=?,config_json=? WHERE view_id=?;",
            params![rec.name, rec.is_public, view_config_json(rec), rec.view_id],
            "step update_view",
        )
        .map(|_| ())
    }

    fn delete_view(&mut self, view_id: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "DELETE FROM views WHERE view_id=?;",
            params![view_id],
            "step delete_view",
        )
        .map(|_| ())
    }

    fn create_runbook(&mut self, rec: &RunbookRecord) -> StoreResult<i64> {
        run(
            &self.conn,
            "INSERT INTO runbooks(tenant_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at) \
             VALUES(?,?,?,?,?,?,?,?,?);",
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
            "step create_runbook",
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    fn list_runbooks(&mut self, tenant_id: i64) -> StoreResult<Vec<RunbookRecord>> {
        all(
            &self.conn,
            "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at,tenant_id \
             FROM runbooks WHERE tenant_id=? ORDER BY created_at ASC,runbook_id ASC;",
            params![tenant_id],
            "list_runbooks",
            row_to_runbook,
        )
    }

    fn get_runbook_by_id(&mut self, runbook_id: i64) -> StoreResult<Option<RunbookRecord>> {
        first(
            &self.conn,
            "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at,tenant_id \
             FROM runbooks WHERE runbook_id=?;",
            params![runbook_id],
            "get_runbook_by_id",
            row_to_runbook,
        )
    }

    fn delete_runbook(&mut self, runbook_id: i64) -> StoreResult<()> {
        run(
            &self.conn,
            "DELETE FROM runbooks WHERE runbook_id=?;",
            params![runbook_id],
            "step delete_runbook",
        )
        .map(|_| ())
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
        // SEC-11: only this agent's runbooks or its tenant's generic ones
        // (agent_id='') may be attached, so an alert never carries another agent's runbook URL. An
        // agent's own runbook beats a generic one (#53); within each, the exact
        // indicator beats its kind ("disk" for "disk:/"), which beats '*'; then the
        // newest wins. The kind only counts when it is a built-in kind, so a custom
        // "Auth" runbook never matches "Auth:Failure". When there is no kind to
        // match, the exact indicator is bound again (a harmless duplicate).
        let kind = indicators::kind_of(indicator);
        let kind_param = if indicators::is_known_kind(kind) {
            kind
        } else {
            indicator
        };
        all(
            &self.conn,
            "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at,tenant_id \
             FROM runbooks \
             WHERE tenant_id=(SELECT tenant_id FROM agents WHERE agent_id=?1) \
             AND (agent_id=?1 OR agent_id='') AND (indicator=?2 OR indicator=?3 OR indicator='*') \
             AND status=?4 \
             ORDER BY CASE WHEN agent_id='' THEN 1 ELSE 0 END, \
             CASE WHEN indicator=?2 THEN 0 WHEN indicator=?3 THEN 1 ELSE 2 END, runbook_id DESC;",
            params![agent_id, indicator, kind_param, status],
            "get_runbook_candidates",
            row_to_runbook,
        )
    }
}
