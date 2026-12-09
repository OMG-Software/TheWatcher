//! The PostgreSQL store (port of `server/store_postgres.cpp`, `server/store_postgres.hpp`
//! and `server/postgres_raii.hpp`), through libpq (`pq-sys`), built with the `postgres` feature.
//!
//! `raii` holds the connection, result and transaction guards over the raw
//! libpq API; `schema` the schema, its migrations and the default-admin
//! bootstrap; this file the queries behind [`Backend`].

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

use crate::dsn_redaction::redact_dsn;
use crate::indicators;
use crate::json::{self, ToJson};
use crate::session_token::{hash_kept_session_token, hash_session_token};
use crate::sodium;
use crate::store::{
    AgentConfigUpdate, AgentRecord, AlertQuery, AlertRecord, Backend, GroupRecord, IndicatorStatusRow,
    InitialAdminPassword, LAST_GLOBAL_ADMIN, LogMatchRecord, MaintenanceWindowRecord, MetricsRow, OUT_OF_SCOPE,
    PRUNE_BATCH_ROWS, PasswordChangeResult, PasswordChangeStatus, PendingStatusRecord, RunbookRecord, ScopeKind,
    SessionRecord, SilenceRecord, StatusHistoryRow, StoreError, StoreResult, UserRecord, UserScope, ViewRecord,
    WallClock, plan_access_update, within_scope,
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

fn row_to_user(r: &PgResult, row: usize) -> StoreResult<UserRecord> {
    Ok(UserRecord {
        user_id: r.int64(row, 0)?,
        username: r.text(row, 1),
        password_hash: r.text(row, 2),
        role: r.text(row, 3),
        built_in: r.boolean(row, 4),
        disabled: r.boolean(row, 5),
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
    })
}

fn row_to_view(r: &PgResult, row: usize) -> StoreResult<ViewRecord> {
    let mut v = ViewRecord {
        view_id: r.int64(row, 0)?,
        name: r.text(row, 1),
        owner_user_id: r.int64(row, 2)?,
        owner_username: r.text(row, 3),
        is_public: r.boolean(row, 4),
        group_id: r.int64(row, 5)?,
        created_at: r.int64(row, 6)?,
        ..ViewRecord::default()
    };
    // A config that is not readable leaves what was read so far, as the C++ did.
    if let Ok(cfg) = json::parse(r.text(row, 7).as_bytes()) {
        let _ = apply_view_config(&mut v, &cfg);
    }
    Ok(v)
}

fn apply_view_config(v: &mut ViewRecord, cfg: &serde_json::Value) -> Result<(), json::JsonError> {
    if json::contains(cfg, "agent_ids") && cfg["agent_ids"].is_array() {
        v.agent_ids = json::get_at::<Vec<String>>(cfg, "agent_ids")?;
    }
    if v.group_id == 0 && json::contains(cfg, "group_id") {
        v.group_id = json::get_at::<i64>(cfg, "group_id")?;
    }
    Ok(())
}

/// The JSON kept in views.config_json.
fn view_config_json(rec: &ViewRecord) -> String {
    json::dump(&json!({"agent_ids": rec.agent_ids, "group_id": rec.group_id}))
}

// ── Statements shared by several methods ──────────────────────────────────────

const AGENT_SELECT: &str = "SELECT agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,\
    maintenance,maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,\
    cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,\
    memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,\
    disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,\
    network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,\
    collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address FROM agents";

const ALERT_SELECT: &str = "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,\
    acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url FROM alerts";

/// Alert columns plus the agent's runbook, read by row_to_alert.
const ALERT_JOIN_SELECT: &str = "SELECT a.alert_id,a.agent_id,a.indicator,a.old_status,a.new_status,a.message,\
    a.created_at,a.acknowledged_by,a.acknowledged_at,a.deleted_at,a.note,a.escalated_at,a.runbook_url,\
    COALESCE(g.runbook_markdown,'') FROM alerts a LEFT JOIN agents g ON g.agent_id=a.agent_id";

const VIEW_SELECT: &str = "SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.username,''),v.is_public,v.group_id,\
    v.created_at,v.config_json FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id";

/// Condition true when removing or demoting the row would leave no enabled
/// global admin. The legacy role name 'admin' still counts, for databases
/// that predate the six-role model.
const WOULD_REMOVE_LAST_ADMIN: &str = "(role IN ('global_admin','admin') AND disabled=FALSE AND \
    (SELECT COUNT(*) FROM users WHERE role IN ('global_admin','admin') AND disabled=FALSE) <= 1)";

/// Arbitrary application-wide key for the advisory lock that serialises
/// changes able to remove a global admin.
const USER_ADMIN_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(7467001);";

pub(crate) fn create_group(conn: &mut Connection, name: &str) -> StoreResult<i64> {
    let res = conn.exec_params(
        "create_group",
        "INSERT INTO groups(name) VALUES($1) ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name RETURNING group_id;",
        params![name],
    )?;
    res.int64(0, 0)
}

pub(crate) fn create_user(conn: &mut Connection, username: &str, password_hash: &str, role: &str) -> StoreResult<i64> {
    let res = conn.exec_params(
        "create_user",
        "INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3) RETURNING user_id;",
        params![username, password_hash, role],
    )?;
    res.int64(0, 0)
}

/// Group replacement without its own transaction, shared by set_agent_groups,
/// approve_pending_agent and save_agent_configuration.
fn replace_agent_groups(conn: &mut Connection, agent_id: &str, group_ids: &[i64]) -> StoreResult<()> {
    // Lock the parent row first. Without it two connections replacing an empty
    // membership set both delete nothing, both insert, and the union survives.
    // With it the second one waits for the first to commit, then deletes what
    // the first inserted, so the result is always one of the requested sets.
    // The caller holds the transaction that keeps the lock until commit.
    conn.exec_params(
        "set_agent_groups lock",
        "SELECT 1 FROM agents WHERE agent_id=$1 FOR UPDATE;",
        params![agent_id],
    )?;
    conn.exec_params(
        "set_agent_groups delete",
        "DELETE FROM agent_groups WHERE agent_id=$1;",
        params![agent_id],
    )?;
    for group_id in group_ids {
        conn.exec_params(
            "set_agent_groups insert",
            "INSERT INTO agent_groups(agent_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
            params![agent_id, group_id],
        )?;
    }
    Ok(())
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

/// A transaction that holds the user-admin advisory lock until it ends. Two
/// concurrent removals therefore run one after the other, and the second one
/// sees the first one's committed result when it counts admins (READ COMMITTED
/// takes a fresh snapshot for every statement). It is a `Transaction`
/// underneath, so the connection knows it is inside a transaction and never
/// resets it mid-way, and it rolls back unless committed.
fn begin_user_admin(conn: &mut Connection) -> StoreResult<Transaction<'_>> {
    let mut tx = Transaction::begin(conn)?;
    // If taking the lock fails, `tx` is dropped with the error and rolls back.
    tx.exec("lock user admin changes", USER_ADMIN_LOCK_SQL)?;
    Ok(tx)
}

struct TargetState {
    role: String,
    groups: Vec<i64>,
}

/// The role and groups of a non-built-in user, or `None` when the id is
/// unknown or built-in. The rows are locked (FOR UPDATE) until the
/// transaction ends, and the caller already holds the user-admin advisory
/// lock that every membership or role change takes, so the state cannot move
/// between this read and the write that follows.
fn read_target(conn: &mut Connection, user_id: i64) -> StoreResult<Option<TargetState>> {
    let user = conn.exec_params(
        "read_target",
        "SELECT role FROM users WHERE user_id=$1 AND built_in=FALSE FOR UPDATE;",
        params![user_id],
    )?;
    if user.rows() == 0 {
        return Ok(None);
    }
    let groups = conn.exec_params(
        "read_target groups",
        "SELECT group_id FROM user_groups WHERE user_id=$1 ORDER BY group_id FOR UPDATE;",
        params![user_id],
    )?;
    Ok(Some(TargetState {
        role: user.text(0, 0),
        groups: collect(&groups, |res, row| res.int64(row, 0))?,
    }))
}

/// 1 when the scope may act on the user (always for an unrestricted actor),
/// 0 for an unknown or built-in user, OUT_OF_SCOPE otherwise. The transaction
/// is already open.
fn account_scope_verdict(conn: &mut Connection, user_id: i64, scope: &UserScope) -> StoreResult<i32> {
    if !scope.restricted {
        return Ok(1);
    }
    let Some(target) = read_target(conn, user_id)? else {
        return Ok(0);
    };
    Ok(
        if within_scope(scope, &target.role, &target.groups, ScopeKind::Account) {
            1
        } else {
            OUT_OF_SCOPE
        },
    )
}

/// True when the user exists, is not built-in, and is the only enabled
/// global admin. Used to tell a refused change from an unknown id.
fn is_last_global_admin(conn: &mut Connection, user_id: i64) -> StoreResult<bool> {
    let sql = format!("SELECT 1 FROM users WHERE user_id=$1 AND built_in=FALSE AND {WOULD_REMOVE_LAST_ADMIN};");
    let res = conn.exec_params("is_last_global_admin", &sql, params![user_id])?;
    Ok(res.rows() > 0)
}

// ── The store ─────────────────────────────────────────────────────────────────

pub struct PostgresStore {
    /// Owned handle: closed when the store is dropped, even if `connect` fails.
    conn: Connection,
}

impl PostgresStore {
    /// Connects, then migrates the schema and bootstraps the default admin.
    pub fn connect(dsn: &str, initial_admin_password: InitialAdminPassword<'_>) -> anyhow::Result<Self> {
        let mut conn = Connection::open(dsn)?;
        log::debug!("Opened PostgreSQL store dsn={}", redact_dsn(dsn));
        sodium::init().map_err(|_| anyhow::anyhow!("libsodium initialization failed"))?;
        // Several server nodes may start together (HA pair, rolling restart). One
        // transaction holds a transaction-scoped advisory lock while it migrates
        // and bootstraps, so the second node waits for the first instead of racing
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
        schema::migrate_session_tokens(&mut tx)?;
        schema::bootstrap_defaults(&mut tx, initial_admin_password)?;
        tx.commit()?;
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

impl Backend for PostgresStore {
    // ── Agents ──────────────────────────────────────────────────────────────

    fn upsert_agent(&mut self, rec: &AgentRecord) -> StoreResult<()> {
        let cfg_json = json::dump(&rec.collector_config.to_json());
        self.conn.exec_params(
            "upsert_agent",
            r"
        INSERT INTO agents(agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,
            maintenance,maintenance_reason,maintenance_until,collection_interval,process_limit,
            first_seen,last_seen,cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,
            memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,
            disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,
            network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,
            collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address)
        VALUES($1,$2,$3,$4,$5::boolean,$6::boolean,$7::boolean,$8::boolean,$9,$10,$11,$12,$13,$14,
               $15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31)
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
            last_seen=EXCLUDED.last_seen;
    ",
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
            ],
        )?;
        Ok(())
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
            &format!("{AGENT_SELECT} ORDER BY last_seen DESC,agent_id;"),
        )?;
        collect(&res, row_to_agent)
    }

    fn list_approved_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let res = self.conn.exec(
            "list_approved_agents",
            &format!("{AGENT_SELECT} WHERE approved=TRUE AND rejected=FALSE ORDER BY last_seen DESC,agent_id;"),
        )?;
        collect(&res, row_to_agent)
    }

    fn list_pending_agents(&mut self) -> StoreResult<Vec<AgentRecord>> {
        let res = self.conn.exec(
            "list_pending_agents",
            &format!("{AGENT_SELECT} WHERE approved=FALSE AND rejected=FALSE ORDER BY first_seen DESC,agent_id;"),
        )?;
        collect(&res, row_to_agent)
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

    fn approve_pending_agent(&mut self, agent_id: &str, group_ids: &[i64]) -> StoreResult<bool> {
        let mut tx = Transaction::begin(&mut self.conn)?;
        let res = tx.exec_params(
            "approve_pending_agent",
            "UPDATE agents SET approved=TRUE,rejected=FALSE WHERE agent_id=$1 AND approved=FALSE AND rejected=FALSE;",
            params![agent_id],
        )?;
        if res.affected() == 0 {
            return Ok(false); // unknown, approved or rejected: the guard rolls back
        }
        replace_agent_groups(&mut tx, agent_id, group_ids)?;
        tx.commit()?;
        Ok(true)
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
            let res = tx.exec("delete_agent views", "SELECT view_id,config_json FROM views;")?;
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
        let mut tx = Transaction::begin(&mut self.conn)?;
        let cfg_json = json::dump(&update.collector_config.to_json());
        // A null runbook parameter keeps the stored runbook.
        let params = [
            Some(update.collection_interval.to_string()),
            Some(update.heartbeat_interval.to_string()),
            Some(update.process_limit.to_string()),
            Some(cfg_json),
            update.runbook_markdown.clone(),
            Some(agent_id.to_string()),
        ];
        let res = tx.exec_params(
            "save_agent_configuration",
            "UPDATE agents SET collection_interval=$1,heartbeat_interval=$2,process_limit=$3,\
             collector_config_json=$4,runbook_markdown=COALESCE($5::text,runbook_markdown) \
             WHERE agent_id=$6;",
            &params,
        )?;
        if res.affected() == 0 {
            return Ok(false); // unknown agent: the guard rolls back the empty transaction
        }
        if let Some(group_ids) = &update.group_ids {
            replace_agent_groups(&mut tx, agent_id, group_ids)?;
        }
        tx.commit()?;
        Ok(true)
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

    // ── Groups ──────────────────────────────────────────────────────────────

    fn list_groups(&mut self) -> StoreResult<Vec<GroupRecord>> {
        let res = self.conn.exec(
            "list_groups",
            "SELECT group_id,name,built_in FROM groups ORDER BY name COLLATE \"C\";",
        )?;
        collect(&res, |r, row| {
            Ok(GroupRecord {
                group_id: r.int64(row, 0)?,
                name: r.text(row, 1),
                built_in: r.boolean(row, 2),
            })
        })
    }

    fn create_group(&mut self, name: &str) -> StoreResult<i64> {
        create_group(&mut self.conn, name)
    }

    fn create_group_if_absent(&mut self, name: &str) -> StoreResult<Option<i64>> {
        // DO NOTHING returns no row when the name exists, so one statement decides who inserted.
        let res = self.conn.exec_params(
            "create_group_if_absent",
            "INSERT INTO groups(name) VALUES($1) ON CONFLICT(name) DO NOTHING RETURNING group_id;",
            params![name],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        res.int64(0, 0).map(Some)
    }

    fn get_agent_groups(&mut self, agent_id: &str) -> StoreResult<Vec<i64>> {
        let res = self.conn.exec_params(
            "get_agent_groups",
            "SELECT group_id FROM agent_groups WHERE agent_id=$1 ORDER BY group_id;",
            params![agent_id],
        )?;
        collect(&res, |r, row| r.int64(row, 0))
    }

    fn set_agent_groups(&mut self, agent_id: &str, group_ids: &[i64]) -> StoreResult<()> {
        // Atomic: a failed insert (for example an unknown group id) rolls the
        // delete back, so the agent keeps its previous groups.
        let mut tx = Transaction::begin(&mut self.conn)?;
        replace_agent_groups(&mut tx, agent_id, group_ids)?;
        tx.commit()
    }

    // ── Users ───────────────────────────────────────────────────────────────

    fn get_user_by_username(&mut self, username: &str) -> StoreResult<Option<UserRecord>> {
        let res = self.conn.exec_params(
            "get_user_by_username",
            "SELECT user_id,username,password_hash,role,built_in,disabled FROM users WHERE username=$1;",
            params![username],
        )?;
        if res.rows() == 0 {
            return Ok(None);
        }
        row_to_user(&res, 0).map(Some)
    }

    fn list_users(&mut self) -> StoreResult<Vec<UserRecord>> {
        let res = self.conn.exec(
            "list_users",
            "SELECT user_id,username,password_hash,role,built_in,disabled FROM users ORDER BY username COLLATE \"C\";",
        )?;
        collect(&res, row_to_user)
    }

    fn create_user(&mut self, username: &str, password_hash: &str, role: &str) -> StoreResult<i64> {
        create_user(&mut self.conn, username, password_hash, role)
    }

    fn set_user_groups(&mut self, user_id: i64, group_ids: &[i64]) -> StoreResult<()> {
        let mut tx = Transaction::begin(&mut self.conn)?; // atomic: see set_agent_groups
        // Lock the parent row first, for the reason given in replace_agent_groups.
        tx.exec_params(
            "set_user_groups lock",
            "SELECT 1 FROM users WHERE user_id=$1::bigint FOR UPDATE;",
            params![user_id],
        )?;
        tx.exec_params(
            "set_user_groups delete",
            "DELETE FROM user_groups WHERE user_id=$1;",
            params![user_id],
        )?;
        for group_id in group_ids {
            tx.exec_params(
                "set_user_groups insert",
                "INSERT INTO user_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
                params![user_id, group_id],
            )?;
        }
        tx.commit()
    }

    fn create_user_with_groups(
        &mut self,
        username: &str,
        password_hash: &str,
        role: &str,
        group_ids: &[i64],
    ) -> StoreResult<i64> {
        // Rolls back unless commit() ran: a failed membership insert (an
        // unknown group is a foreign-key error) takes the new user with it.
        let mut tx = Transaction::begin(&mut self.conn)?;
        let user_id = create_user(&mut tx, username, password_hash, role)?;
        for group_id in group_ids {
            tx.exec_params(
                "create_user_with_groups insert",
                "INSERT INTO user_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
                params![user_id, group_id],
            )?;
        }
        tx.commit()?;
        Ok(user_id)
    }

    fn get_user_groups(&mut self, user_id: i64) -> StoreResult<Vec<i64>> {
        let res = self.conn.exec_params(
            "get_user_groups",
            "SELECT group_id FROM user_groups WHERE user_id=$1 ORDER BY group_id;",
            params![user_id],
        )?;
        collect(&res, |r, row| r.int64(row, 0))
    }

    /// Disables a non-built-in user. Returns the affected row count, so 0 means
    /// an unknown id or a built-in user, and LAST_GLOBAL_ADMIN means this is the
    /// only enabled global admin.
    fn disable_user(&mut self, user_id: i64, scope: &UserScope) -> StoreResult<i32> {
        let mut tx = begin_user_admin(&mut self.conn)?;
        let verdict = account_scope_verdict(&mut tx, user_id, scope)?;
        if verdict != 1 {
            return Ok(verdict);
        }
        // SEC-14: the built-in admin must not be disableable — deleting it would
        // let the next bootstrap recreate it with the public default password.
        let sql = format!(
            "UPDATE users SET disabled=TRUE WHERE user_id=$1 AND built_in=FALSE AND NOT {WOULD_REMOVE_LAST_ADMIN};"
        );
        let mut changed = tx.exec_params("disable_user", &sql, params![user_id])?.affected();
        if changed == 0 && is_last_global_admin(&mut tx, user_id)? {
            changed = LAST_GLOBAL_ADMIN;
        }
        tx.commit()?;
        Ok(changed)
    }

    fn enable_user(&mut self, user_id: i64, scope: &UserScope) -> StoreResult<i32> {
        let mut tx = begin_user_admin(&mut self.conn)?;
        let verdict = account_scope_verdict(&mut tx, user_id, scope)?;
        if verdict != 1 {
            return Ok(verdict);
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
    /// an unknown id or a built-in user, and LAST_GLOBAL_ADMIN means this is the
    /// only enabled global admin.
    fn delete_user(&mut self, user_id: i64, scope: &UserScope) -> StoreResult<i32> {
        let mut tx = begin_user_admin(&mut self.conn)?;
        let verdict = account_scope_verdict(&mut tx, user_id, scope)?;
        if verdict != 1 {
            return Ok(verdict);
        }
        // SEC-14: same built_in guard as SQLite — never delete the bootstrap admin.
        let sql = format!("DELETE FROM users WHERE user_id=$1 AND built_in=FALSE AND NOT {WOULD_REMOVE_LAST_ADMIN};");
        let mut changed = tx.exec_params("delete_user", &sql, params![user_id])?.affected();
        if changed == 0 && is_last_global_admin(&mut tx, user_id)? {
            changed = LAST_GLOBAL_ADMIN;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Sets role and/or groups in one transaction. Returns 1 on success, 0 for
    /// an unknown or built-in user, OUT_OF_SCOPE when a restricted scope may not
    /// make the change, and LAST_GLOBAL_ADMIN when the new role would leave no
    /// enabled global admin. An unknown group id fails and rolls everything
    /// back. The target's role and groups are read (and locked) inside the
    /// transaction, so a scoped edit is checked against the state it then writes.
    fn update_user_access(
        &mut self,
        user_id: i64,
        role: Option<&str>,
        group_ids: Option<&[i64]>,
        scope: &UserScope,
    ) -> StoreResult<i32> {
        let mut tx = begin_user_admin(&mut self.conn)?;
        let Some(target) = read_target(&mut tx, user_id)? else {
            return Ok(0);
        };

        let plan = plan_access_update(scope, role, group_ids, &target.role, &target.groups);
        if plan.verdict != 1 {
            return Ok(plan.verdict);
        }

        if let Some(new_role) = &plan.role {
            // Keeping an admin role cannot remove the last admin, so only a
            // demotion needs the guard.
            let sql = if crate::store::keeps_admin_role(new_role) {
                "UPDATE users SET role=$1 WHERE user_id=$2 AND built_in=FALSE;".to_string()
            } else {
                format!(
                    "UPDATE users SET role=$1 WHERE user_id=$2 AND built_in=FALSE AND NOT {WOULD_REMOVE_LAST_ADMIN};"
                )
            };
            let res = tx.exec_params("update_user_access role", &sql, params![new_role, user_id])?;
            if res.affected() == 0 {
                return Ok(if is_last_global_admin(&mut tx, user_id)? {
                    LAST_GLOBAL_ADMIN
                } else {
                    0
                });
            }
        }
        if let Some(groups) = &plan.groups {
            tx.exec_params(
                "update_user_access delete groups",
                "DELETE FROM user_groups WHERE user_id=$1;",
                params![user_id],
            )?;
            for group_id in groups {
                tx.exec_params(
                    "update_user_access insert group",
                    "INSERT INTO user_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
                    params![user_id, group_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(1)
    }

    fn update_user_password(&mut self, user_id: i64, password_hash: &str) -> StoreResult<()> {
        self.conn.exec_params(
            "update_user_password",
            "UPDATE users SET password_hash=$1 WHERE user_id=$2;",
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

    /// Returns the session only while it is unexpired and its user is enabled;
    /// otherwise `None`.
    fn get_session(&mut self, token: &str, now_ms: i64) -> StoreResult<Option<SessionRecord>> {
        let token_hash = hashed_token(token)?;
        let res = self.conn.exec_params(
            "get_session",
            r"
        SELECT s.token,s.user_id,u.username,u.role,s.created_at,s.expires_at
        FROM sessions s JOIN users u ON u.user_id=s.user_id
        WHERE s.token=$1 AND s.expires_at>$2 AND u.disabled=FALSE;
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
            username: res.text(0, 2),
            role: res.text(0, 3),
            created_at: res.int64(0, 4)?,
            expires_at: res.int64(0, 5)?,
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
        // later statement, with a fresh snapshot that sees this row.
        let res = self.conn.exec_params(
            "create_session_if_credentials_current",
            "WITH u AS (SELECT user_id FROM users \
             WHERE user_id=$2::bigint AND password_hash=$5 AND disabled=FALSE FOR SHARE) \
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
            "UPDATE users SET password_hash=$1 WHERE user_id=$2::bigint;",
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
            "UPDATE users SET password_hash=$1 \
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
        // Every condition is in the one statement. If a reset or a disable
        // holds the row lock, this waits for it and re-evaluates the WHERE
        // against the committed row (READ COMMITTED), so a changed hash or a
        // disabled user updates nothing.
        let upd = tx.exec_params(
            "update_user_password_if_current_and_create_session update",
            "UPDATE users SET password_hash=$1              WHERE user_id=$2::bigint AND password_hash=$3 AND disabled=FALSE;",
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

    fn enable_user_and_revoke_sessions(&mut self, user_id: i64, scope: &UserScope) -> StoreResult<Option<i32>> {
        // Advisory lock and scope check first, as in enable_user; then the users row and the sessions rows, in the
        // order every other session-revoking change uses.
        let mut tx = begin_user_admin(&mut self.conn)?;
        let verdict = account_scope_verdict(&mut tx, user_id, scope)?;
        if verdict != 1 {
            // OUT_OF_SCOPE is reported as a value
            return Ok(if verdict == 0 { None } else { Some(verdict) });
        }
        // Only a disabled user changes, so a retried enable is not a transition.
        let upd = tx.exec_params(
            "enable_user_and_revoke_sessions update",
            "UPDATE users SET disabled=FALSE WHERE user_id=$1::bigint AND disabled=TRUE;",
            params![user_id],
        )?;
        if upd.affected() > 0 {
            let revoked = tx
                .exec_params(
                    "enable_user_and_revoke_sessions delete",
                    "DELETE FROM sessions WHERE user_id=$1::bigint;",
                    params![user_id],
                )?
                .affected();
            tx.commit()?;
            return Ok(Some(revoked));
        }
        let exists = tx.exec_params(
            "enable_user_and_revoke_sessions exists",
            "SELECT 1 FROM users WHERE user_id=$1::bigint;",
            params![user_id],
        )?;
        if exists.rows() == 0 {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(0)) // already enabled: success, nothing revoked, nothing written
    }

    fn disable_user_and_revoke_sessions(&mut self, user_id: i64, scope: &UserScope) -> StoreResult<i32> {
        // Same order as disable_user (advisory lock, scope check, guarded UPDATE of the users row), then the
        // sessions rows: the same two-statement order as the password reset, for the same reason. The built-in
        // admin and the last enabled global admin are refused exactly as in disable_user.
        let mut tx = begin_user_admin(&mut self.conn)?;
        let verdict = account_scope_verdict(&mut tx, user_id, scope)?;
        if verdict != 1 {
            return Ok(verdict);
        }
        let sql = format!(
            "UPDATE users SET disabled=TRUE WHERE user_id=$1::bigint AND built_in=FALSE AND NOT {WOULD_REMOVE_LAST_ADMIN};"
        );
        let mut affected = tx
            .exec_params("disable_user_and_revoke_sessions update", &sql, params![user_id])?
            .affected();
        if affected > 0 {
            tx.exec_params(
                "disable_user_and_revoke_sessions delete",
                "DELETE FROM sessions WHERE user_id=$1::bigint;",
                params![user_id],
            )?;
        } else if is_last_global_admin(&mut tx, user_id)? {
            affected = LAST_GLOBAL_ADMIN;
        }
        tx.commit()?;
        Ok(affected)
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
        if query.visible_to_user_id > 0 {
            sql += &format!(
                " AND a.agent_id IN (SELECT ag.agent_id FROM agent_groups ag JOIN user_groups ug ON \
                 ug.group_id=ag.group_id WHERE ug.user_id={}::bigint)",
                placeholder(query.visible_to_user_id.to_string())
            );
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

    fn escalate_old_alerts(&mut self, cutoff_ms: i64, now_ms: i64) -> StoreResult<()> {
        self.conn.exec_params(
            "escalate_old_alerts",
            "UPDATE alerts SET escalated_at=$1 WHERE deleted_at=0 AND acknowledged_at=0 \
             AND escalated_at=0 AND created_at<$2;",
            params![now_ms, cutoff_ms],
        )?;
        Ok(())
    }

    // ── Maintenance windows ─────────────────────────────────────────────────

    fn create_maintenance_window(&mut self, rec: &MaintenanceWindowRecord) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "create_maintenance_window",
            "INSERT INTO maintenance_windows(agent_id,start_ms,end_ms,reason,created_by,created_at) \
             VALUES($1,$2,$3,$4,$5,$6) RETURNING window_id;",
            params![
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

    fn list_maintenance_windows(&mut self) -> StoreResult<Vec<MaintenanceWindowRecord>> {
        let res = self.conn.exec(
            "list_maintenance_windows",
            "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at \
             FROM maintenance_windows ORDER BY start_ms DESC,window_id DESC;",
        )?;
        collect(&res, row_to_maintenance_window)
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
            "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at \
             FROM maintenance_windows WHERE start_ms<=$1 AND end_ms>$1 ORDER BY start_ms DESC,window_id DESC;",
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

    // ── Silences ────────────────────────────────────────────────────────────

    fn create_silence(&mut self, rec: &SilenceRecord) -> StoreResult<i64> {
        let res = self.conn.exec_params(
            "create_silence",
            "INSERT INTO silences(agent_id,indicator,reason,until_ms,created_by,created_at) \
             VALUES($1,$2,$3,$4,$5,$6) RETURNING silence_id;",
            params![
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

    fn list_silences(&mut self) -> StoreResult<Vec<SilenceRecord>> {
        let res = self.conn.exec(
            "list_silences",
            "SELECT silence_id,agent_id,indicator,reason,until_ms,created_by,created_at \
             FROM silences ORDER BY created_at DESC,silence_id DESC;",
        )?;
        collect(&res, |r, row| {
            Ok(SilenceRecord {
                silence_id: r.int64(row, 0)?,
                agent_id: r.text(row, 1),
                indicator: r.text(row, 2),
                reason: r.text(row, 3),
                until_ms: r.int64(row, 4)?,
                created_by: r.text(row, 5),
                created_at: r.int64(row, 6)?,
            })
        })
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
        let res = self.conn.exec_params(
            "is_silenced",
            r"
        SELECT 1 FROM silences
        WHERE (agent_id=$1 OR agent_id='*')
          AND (indicator=$2 OR indicator='*')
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
            "INSERT INTO views(name,owner_user_id,is_public,group_id,config_json,created_at) \
             VALUES($1,$2,$3::boolean,$4,$5,$6) RETURNING view_id;",
            params![
                rec.name,
                rec.owner_user_id,
                rec.is_public,
                rec.group_id,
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

    fn list_views(&mut self, user_id: i64) -> StoreResult<Vec<ViewRecord>> {
        let res = self.conn.exec_params(
            "list_views",
            &format!(
                "{VIEW_SELECT} \
                 WHERE $1::bigint <= 0 OR v.owner_user_id=$1 OR v.is_public=TRUE \
                 OR EXISTS (SELECT 1 FROM user_groups ug WHERE ug.user_id=$1 AND ug.group_id=v.group_id) \
                 ORDER BY v.created_at ASC,v.view_id ASC;"
            ),
            params![user_id],
        )?;
        collect(&res, row_to_view)
    }

    fn update_view(&mut self, rec: &ViewRecord) -> StoreResult<()> {
        self.conn.exec_params(
            "update_view",
            "UPDATE views SET name=$1,is_public=$2::boolean,group_id=$3,config_json=$4 WHERE view_id=$5;",
            params![
                rec.name,
                rec.is_public,
                rec.group_id,
                view_config_json(rec),
                rec.view_id
            ],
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
            "INSERT INTO runbooks(agent_id,indicator,status,url,markdown,notes,created_by,created_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING runbook_id;",
            params![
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

    fn list_runbooks(&mut self) -> StoreResult<Vec<RunbookRecord>> {
        let res = self.conn.exec(
            "list_runbooks",
            "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at \
             FROM runbooks ORDER BY created_at ASC,runbook_id ASC;",
        )?;
        collect(&res, row_to_runbook)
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
        // SEC-11 and #53: same selection rules as SqliteStore::get_runbook_candidates.
        let kind = indicators::kind_of(indicator);
        let kind_param = if indicators::is_known_kind(kind) {
            kind
        } else {
            indicator
        };
        let res = self.conn.exec_params(
            "get_runbook_candidates",
            r"
        SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at
        FROM runbooks
        WHERE (agent_id=$1 OR agent_id='') AND (indicator=$2 OR indicator=$3 OR indicator='*') AND status=$4
        ORDER BY CASE WHEN agent_id='' THEN 1 ELSE 0 END,
                 CASE WHEN indicator=$2 THEN 0 WHEN indicator=$3 THEN 1 ELSE 2 END, runbook_id DESC;
    ",
            params![agent_id, indicator, kind_param, status],
        )?;
        collect(&res, row_to_runbook)
    }
}
