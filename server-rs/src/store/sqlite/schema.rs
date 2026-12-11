//! The SQLite schema and the startup bootstrap.
//!
//! 0.13.0 starts from an empty database (ADR-0023): the schema below is
//! created whole, and a database an earlier release made, which has no
//! `tenants` table, is refused before anything is written to it. Releases after
//! 0.13.0 add what they need to this schema, keeping the data.

use rusqlite::{Connection, params};

use super::{Ctx, SqliteStore, create_tenant_rows, create_user_row, tx_begin, tx_commit};
use crate::access::{BUILT_IN_ADMIN_LOGIN, GLOBAL_TENANT_ID, GLOBAL_TENANT_NAME, Level};
use crate::store::{
    EARLIER_DATABASE, INITIAL_ADMIN_PASSWORD_HASH_SETTING, InitialAdminPassword, StoreError, StoreResult,
    hash_initial_admin_password, store_now_ms,
};

/// A tenant (ADR-0018). Deleting one removes what belongs to it, except its
/// agents: an agent's row has no cascade, so a tenant with agents cannot be
/// deleted until they are.
const CREATE_TENANTS: &str = "
    CREATE TABLE IF NOT EXISTS tenants (
        tenant_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        name       TEXT NOT NULL UNIQUE,
        is_global  INTEGER NOT NULL DEFAULT 0,
        suspended  INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
    );";

/// Each tenant's three groups (ADR-0019); `level` is `Level::rank`.
const CREATE_GROUPS: &str = "
    CREATE TABLE IF NOT EXISTS groups (
        group_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id INTEGER NOT NULL,
        level     INTEGER NOT NULL CHECK (level IN (1,2,3)),
        UNIQUE(tenant_id, level),
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
    );";

/// `login` as typed; `login_key` its lower case, unique on the server (ADR-0020).
const CREATE_USERS: &str = "
    CREATE TABLE IF NOT EXISTS users (
        user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id     INTEGER NOT NULL,
        login         TEXT NOT NULL,
        login_key     TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        built_in      INTEGER NOT NULL DEFAULT 0,
        disabled      INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
    );";

const CREATE_USER_GROUPS: &str = "
    CREATE TABLE IF NOT EXISTS user_groups (
        user_id  INTEGER NOT NULL,
        group_id INTEGER NOT NULL,
        PRIMARY KEY(user_id, group_id),
        FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE,
        FOREIGN KEY(group_id) REFERENCES groups(group_id) ON DELETE CASCADE
    );";

const CREATE_AGENTS: &str = "
    CREATE TABLE IF NOT EXISTS agents (
        agent_id             TEXT PRIMARY KEY,
        tenant_id            INTEGER NOT NULL,
        hostname             TEXT NOT NULL DEFAULT '',
        platform             TEXT NOT NULL DEFAULT '',
        curve_public_key_z85 TEXT NOT NULL DEFAULT '',
        approved             INTEGER NOT NULL DEFAULT 0,
        rejected             INTEGER NOT NULL DEFAULT 0,
        connected            INTEGER NOT NULL DEFAULT 0,
        maintenance          INTEGER NOT NULL DEFAULT 0,
        maintenance_reason   TEXT NOT NULL DEFAULT '',
        maintenance_until    INTEGER NOT NULL DEFAULT 0,
        collection_interval  INTEGER NOT NULL DEFAULT 30,
        process_limit        INTEGER NOT NULL DEFAULT 25,
        first_seen           INTEGER NOT NULL DEFAULT 0,
        last_seen            INTEGER NOT NULL DEFAULT 0,
        cpu_warning_pct_of_avg      REAL NOT NULL DEFAULT 125.0,
        cpu_degraded_pct_of_avg     REAL NOT NULL DEFAULT 150.0,
        cpu_critical_pct_of_avg     REAL NOT NULL DEFAULT 200.0,
        memory_warning_pct_of_avg   REAL NOT NULL DEFAULT 125.0,
        memory_degraded_pct_of_avg  REAL NOT NULL DEFAULT 150.0,
        memory_critical_pct_of_avg  REAL NOT NULL DEFAULT 200.0,
        disk_warning_pct_of_avg     REAL NOT NULL DEFAULT 125.0,
        disk_degraded_pct_of_avg    REAL NOT NULL DEFAULT 150.0,
        disk_critical_pct_of_avg    REAL NOT NULL DEFAULT 200.0,
        network_warning_pct_of_avg  REAL NOT NULL DEFAULT 125.0,
        network_degraded_pct_of_avg REAL NOT NULL DEFAULT 150.0,
        network_critical_pct_of_avg REAL NOT NULL DEFAULT 200.0,
        collector_config_json       TEXT NOT NULL DEFAULT '',
        description                 TEXT NOT NULL DEFAULT '',
        heartbeat_interval          INTEGER NOT NULL DEFAULT 5,
        runbook_markdown            TEXT NOT NULL DEFAULT '',
        ip_address                  TEXT NOT NULL DEFAULT '',
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id)
    );";

const CREATE_METRICS: &str = "
    CREATE TABLE IF NOT EXISTS metrics (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id     TEXT NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        metrics_cbor BLOB NOT NULL,
        FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

const CREATE_SESSIONS: &str = "
    CREATE TABLE IF NOT EXISTS sessions (
        token      TEXT PRIMARY KEY,
        user_id    INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
    );";

const CREATE_STATUS_HISTORY: &str = "
    CREATE TABLE IF NOT EXISTS status_history (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id    TEXT NOT NULL,
        indicator   TEXT NOT NULL,
        old_status  TEXT NOT NULL,
        new_status  TEXT NOT NULL,
        message     TEXT NOT NULL DEFAULT '',
        created_at  INTEGER NOT NULL,
        FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

const CREATE_PENDING_STATUS: &str = "
    CREATE TABLE IF NOT EXISTS pending_status (
        agent_id      TEXT NOT NULL,
        indicator     TEXT NOT NULL,
        target_status TEXT NOT NULL,
        count         INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(agent_id, indicator),
        FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

const CREATE_ALERTS: &str = "
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id        TEXT NOT NULL,
        indicator       TEXT NOT NULL,
        old_status      TEXT NOT NULL,
        new_status      TEXT NOT NULL,
        message         TEXT NOT NULL DEFAULT '',
        created_at      INTEGER NOT NULL,
        acknowledged_by TEXT NOT NULL DEFAULT '',
        acknowledged_at INTEGER NOT NULL DEFAULT 0,
        deleted_at      INTEGER NOT NULL DEFAULT 0,
        note            TEXT NOT NULL DEFAULT '',
        escalated_at    INTEGER NOT NULL DEFAULT 0,
        runbook_url     TEXT NOT NULL DEFAULT '',
        FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

/// `agent_id` '*' is every agent of the window's tenant.
const CREATE_MAINTENANCE_WINDOWS: &str = "
    CREATE TABLE IF NOT EXISTS maintenance_windows (
        window_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id  INTEGER NOT NULL,
        agent_id   TEXT NOT NULL DEFAULT '*',
        start_ms   INTEGER NOT NULL,
        end_ms     INTEGER NOT NULL,
        reason     TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
    );";

const CREATE_SERVER_SETTINGS: &str = "
    CREATE TABLE IF NOT EXISTS server_settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );";

/// `agent_id` '*' is every agent of the silence's tenant.
const CREATE_SILENCES: &str = "
    CREATE TABLE IF NOT EXISTS silences (
        silence_id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id  INTEGER NOT NULL,
        agent_id   TEXT NOT NULL DEFAULT '*',
        indicator  TEXT NOT NULL DEFAULT '*',
        reason     TEXT NOT NULL DEFAULT '',
        until_ms   INTEGER NOT NULL,
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
    );";

const CREATE_LOG_MATCHES: &str = "
    CREATE TABLE IF NOT EXISTS log_matches (
        match_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id       TEXT NOT NULL,
        indicator_name TEXT NOT NULL,
        path           TEXT NOT NULL DEFAULT '',
        matched_line   TEXT NOT NULL DEFAULT '',
        severity       TEXT NOT NULL DEFAULT 'red',
        created_at     INTEGER NOT NULL,
        FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

/// A view is its owner's, or the whole tenant's when public.
const CREATE_VIEWS: &str = "
    CREATE TABLE IF NOT EXISTS views (
        view_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id      INTEGER NOT NULL,
        name           TEXT NOT NULL,
        owner_user_id  INTEGER NOT NULL DEFAULT 0,
        is_public      INTEGER NOT NULL DEFAULT 0,
        config_json    TEXT NOT NULL DEFAULT '{}',
        created_at     INTEGER NOT NULL,
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
    );";

/// `agent_id` '' is a runbook for every agent of the tenant.
const CREATE_RUNBOOKS: &str = "
    CREATE TABLE IF NOT EXISTS runbooks (
        runbook_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id   INTEGER NOT NULL,
        agent_id    TEXT NOT NULL DEFAULT '',
        indicator   TEXT NOT NULL DEFAULT '*',
        status      TEXT NOT NULL,
        url         TEXT NOT NULL,
        markdown    TEXT NOT NULL DEFAULT '',
        notes       TEXT NOT NULL DEFAULT '',
        created_by  TEXT NOT NULL DEFAULT '',
        created_at  INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY(tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
    );";

/// Indexes for the hot paths: metrics and history by agent and time, the
/// offline/heartbeat alert lookups, session expiry and revocation, and the
/// per-tenant lists.
const CREATE_INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, timestamp_ms DESC);",
    // The retention prune filters on timestamp alone, across all agents.
    "CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp_ms);",
    "CREATE INDEX IF NOT EXISTS idx_status_history_agent_indicator ON status_history(agent_id, indicator, created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(deleted_at, acknowledged_at, created_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_agent_indicator ON alerts(agent_id, indicator, deleted_at);",
    "CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups(group_id);",
    "CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);",
    "CREATE INDEX IF NOT EXISTS idx_agents_tenant ON agents(tenant_id);",
    "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);",
    "CREATE INDEX IF NOT EXISTS idx_maint_windows_time ON maintenance_windows(start_ms, end_ms);",
    "CREATE INDEX IF NOT EXISTS idx_silences_until ON silences(until_ms);",
    "CREATE INDEX IF NOT EXISTS idx_log_matches_agent_ts ON log_matches(agent_id, created_at DESC);",
];

fn exec(conn: &Connection, sql: &str) -> StoreResult<()> {
    log::trace!(
        "Executing SQL statement prefix={}",
        sql.chars().take(80).collect::<String>()
    );
    conn.execute_batch(sql).map_err(|error| {
        let message = match &error {
            rusqlite::Error::SqliteFailure(_, Some(message)) => message.clone(),
            other => other.to_string(),
        };
        StoreError::failed(format!("sqlite exec: {message}"))
    })
}

fn table_exists(conn: &Connection, table: &str) -> StoreResult<bool> {
    conn.prepare_cached("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?;")
        .ctx("prepare table_exists")?
        .exists(params![table])
        .ctx("table_exists")
}

impl SqliteStore {
    pub(super) fn init_schema(&mut self) -> StoreResult<()> {
        let conn = &self.conn;
        // ADR-0023: an earlier release's database has agents and users but no
        // tenants. Nothing is added to it: its old tables would stay beside the
        // new ones, holding users, password hashes and agent keys. It is
        // checked before the pragmas, since journal_mode=WAL is written to the
        // file's header: a refused database is left as it was.
        if !table_exists(conn, "tenants")? && (table_exists(conn, "agents")? || table_exists(conn, "users")?) {
            return Err(StoreError::failed(EARLIER_DATABASE));
        }
        exec(conn, "PRAGMA journal_mode=WAL;")?;
        exec(conn, "PRAGMA foreign_keys=ON;")?;
        for sql in [
            CREATE_TENANTS,
            CREATE_GROUPS,
            CREATE_USERS,
            CREATE_USER_GROUPS,
            CREATE_AGENTS,
            CREATE_METRICS,
            CREATE_SESSIONS,
            CREATE_STATUS_HISTORY,
            CREATE_PENDING_STATUS,
            CREATE_ALERTS,
            CREATE_MAINTENANCE_WINDOWS,
            CREATE_SERVER_SETTINGS,
            CREATE_SILENCES,
            CREATE_LOG_MATCHES,
            CREATE_VIEWS,
            CREATE_RUNBOOKS,
        ] {
            exec(conn, sql)?;
        }
        for sql in CREATE_INDEXES {
            exec(conn, sql)?;
        }
        Ok(())
    }

    /// Creates the global tenant, its three groups and the built-in
    /// `thewatcher` in its admin group, in one transaction, as PostgreSQL
    /// does: a failure (or a crash) part way leaves none of them, so the next
    /// start creates them whole. The admin's first password comes from
    /// `initial_admin_password`, and its hash is recorded in the same
    /// transaction (ADR-0016).
    pub(super) fn bootstrap_defaults(&mut self, initial_admin_password: InitialAdminPassword<'_>) -> StoreResult<()> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let global_exists = tx
            .prepare_cached("SELECT 1 FROM tenants WHERE tenant_id=?;")
            .ctx("prepare global tenant lookup")?
            .exists(params![GLOBAL_TENANT_ID])
            .ctx("bootstrap_defaults")?;
        if global_exists {
            return Ok(());
        }
        let hash = hash_initial_admin_password(initial_admin_password)?;
        create_tenant_rows(&tx, Some(GLOBAL_TENANT_ID), GLOBAL_TENANT_NAME, true, store_now_ms())?
            .ok_or_else(|| StoreError::failed("the global tenant could not be created"))?;
        let admin_id = create_user_row(&tx, GLOBAL_TENANT_ID, BUILT_IN_ADMIN_LOGIN, &hash, Level::Admin)?
            .ok_or_else(|| StoreError::failed("the built-in admin's login is already taken"))?;
        exec(&tx, &format!("UPDATE users SET built_in=1 WHERE user_id={admin_id};"))?;
        tx.prepare_cached(
            "INSERT INTO server_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value;",
        )
        .ctx("prepare initial admin password record")?
        .execute(params![INITIAL_ADMIN_PASSWORD_HASH_SETTING, hash])
        .ctx("step initial admin password record")?;
        tx_commit(tx, "sqlite exec")?;
        log::info!("Bootstrapped the global tenant and the built-in admin {BUILT_IN_ADMIN_LOGIN}");
        Ok(())
    }
}
