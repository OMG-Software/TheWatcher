//! The SQLite schema, its additive migrations and the startup bootstrap (the
//! `init_schema`, `migrate_session_tokens`, `backfill_view_groups` and
//! `bootstrap_defaults` parts of `server/store_sqlite.cpp`). A database written
//! by the C++ server opens unchanged.

use rusqlite::{Connection, params};

use super::{Ctx, SqliteStore, create_group_row, create_user_row, replace_user_groups, text, tx_begin, tx_commit};
use crate::json;
use crate::session_token::SESSION_TOKENS_HASHED_SETTING;
use crate::store::{
    INITIAL_ADMIN_PASSWORD_HASH_SETTING, InitialAdminPassword, StoreError, StoreResult, hash_initial_admin_password,
};

/// Columns added to `agents` after the first release: (name, definition). A
/// database created by an older version gets each one it lacks.
const AGENT_COLUMN_MIGRATIONS: &[(&str, &str)] = &[
    ("rejected", "INTEGER NOT NULL DEFAULT 0"),
    ("description", "TEXT NOT NULL DEFAULT ''"),
    ("connected", "INTEGER NOT NULL DEFAULT 0"),
    ("maintenance", "INTEGER NOT NULL DEFAULT 0"),
    ("maintenance_reason", "TEXT NOT NULL DEFAULT ''"),
    ("maintenance_until", "INTEGER NOT NULL DEFAULT 0"),
    ("collection_interval", "INTEGER NOT NULL DEFAULT 30"),
    ("process_limit", "INTEGER NOT NULL DEFAULT 25"),
    ("cpu_warning_pct_of_avg", "REAL NOT NULL DEFAULT 125.0"),
    ("cpu_degraded_pct_of_avg", "REAL NOT NULL DEFAULT 150.0"),
    ("cpu_critical_pct_of_avg", "REAL NOT NULL DEFAULT 200.0"),
    ("memory_warning_pct_of_avg", "REAL NOT NULL DEFAULT 125.0"),
    ("memory_degraded_pct_of_avg", "REAL NOT NULL DEFAULT 150.0"),
    ("memory_critical_pct_of_avg", "REAL NOT NULL DEFAULT 200.0"),
    ("disk_warning_pct_of_avg", "REAL NOT NULL DEFAULT 125.0"),
    ("disk_degraded_pct_of_avg", "REAL NOT NULL DEFAULT 150.0"),
    ("disk_critical_pct_of_avg", "REAL NOT NULL DEFAULT 200.0"),
    ("network_warning_pct_of_avg", "REAL NOT NULL DEFAULT 125.0"),
    ("network_degraded_pct_of_avg", "REAL NOT NULL DEFAULT 150.0"),
    ("network_critical_pct_of_avg", "REAL NOT NULL DEFAULT 200.0"),
    ("collector_config_json", "TEXT NOT NULL DEFAULT ''"),
    ("heartbeat_interval", "INTEGER NOT NULL DEFAULT 5"),
    ("runbook_markdown", "TEXT NOT NULL DEFAULT ''"),
    ("ip_address", "TEXT NOT NULL DEFAULT ''"),
];

const CREATE_AGENTS: &str = "
    CREATE TABLE IF NOT EXISTS agents (
        agent_id             TEXT PRIMARY KEY,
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
        ip_address                  TEXT NOT NULL DEFAULT ''
    );";

const CREATE_METRICS: &str = "
    CREATE TABLE IF NOT EXISTS metrics (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id     TEXT NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        metrics_cbor BLOB NOT NULL,
        FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

const CREATE_GROUPS: &str = "
    CREATE TABLE IF NOT EXISTS groups (
        group_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name     TEXT NOT NULL UNIQUE,
        built_in INTEGER NOT NULL DEFAULT 0
    );";

const CREATE_USERS: &str = "
    CREATE TABLE IF NOT EXISTS users (
        user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role          TEXT NOT NULL,
        built_in      INTEGER NOT NULL DEFAULT 0,
        disabled      INTEGER NOT NULL DEFAULT 0
    );";

const CREATE_USER_GROUPS: &str = "
    CREATE TABLE IF NOT EXISTS user_groups (
        user_id  INTEGER NOT NULL,
        group_id INTEGER NOT NULL,
        PRIMARY KEY(user_id, group_id),
        FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE,
        FOREIGN KEY(group_id) REFERENCES groups(group_id) ON DELETE CASCADE
    );";

const CREATE_AGENT_GROUPS: &str = "
    CREATE TABLE IF NOT EXISTS agent_groups (
        agent_id TEXT NOT NULL,
        group_id INTEGER NOT NULL,
        PRIMARY KEY(agent_id, group_id),
        FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE,
        FOREIGN KEY(group_id) REFERENCES groups(group_id) ON DELETE CASCADE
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
        FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
    );";

const CREATE_MAINTENANCE_WINDOWS: &str = "
    CREATE TABLE IF NOT EXISTS maintenance_windows (
        window_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id   TEXT NOT NULL DEFAULT '*',
        start_ms   INTEGER NOT NULL,
        end_ms     INTEGER NOT NULL,
        reason     TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
    );";

const CREATE_SERVER_SETTINGS: &str = "
    CREATE TABLE IF NOT EXISTS server_settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );";

const CREATE_SILENCES: &str = "
    CREATE TABLE IF NOT EXISTS silences (
        silence_id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id   TEXT NOT NULL DEFAULT '*',
        indicator  TEXT NOT NULL DEFAULT '*',
        reason     TEXT NOT NULL DEFAULT '',
        until_ms   INTEGER NOT NULL,
        created_by TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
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

const CREATE_VIEWS: &str = "
    CREATE TABLE IF NOT EXISTS views (
        view_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        name           TEXT NOT NULL,
        owner_user_id  INTEGER NOT NULL DEFAULT 0,
        is_public      INTEGER NOT NULL DEFAULT 0,
        group_id       INTEGER NOT NULL DEFAULT 0,
        config_json    TEXT NOT NULL DEFAULT '{}',
        created_at     INTEGER NOT NULL
    );";

const CREATE_RUNBOOKS: &str = "
    CREATE TABLE IF NOT EXISTS runbooks (
        runbook_id  INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id    TEXT NOT NULL DEFAULT '',
        indicator   TEXT NOT NULL DEFAULT '*',
        status      TEXT NOT NULL,
        url         TEXT NOT NULL,
        markdown    TEXT NOT NULL DEFAULT '',
        notes       TEXT NOT NULL DEFAULT '',
        created_by  TEXT NOT NULL DEFAULT '',
        created_at  INTEGER NOT NULL DEFAULT 0
    );";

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

/// M-5: PRAGMA table_info() does not support parameterized binding; validate
/// that table/column are safe identifiers ([a-z_] only) before concatenating.
fn is_safe_identifier(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> StoreResult<bool> {
    if !is_safe_identifier(table) || !is_safe_identifier(column) {
        return Err(StoreError::failed(format!(
            "column_exists: invalid identifier '{table}'/'{column}'"
        )));
    }
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table});"))
        .ctx("prepare table_info")?;
    let mut rows = stmt.query([]).ctx("column_exists")?;
    while let Some(row) = rows.next().ctx("column_exists")? {
        if text(row, 1).ctx("column_exists")? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn add_column_if_missing(conn: &Connection, table: &str, column: &str, definition: &str) -> StoreResult<()> {
    if column_exists(conn, table, column)? {
        return Ok(());
    }
    exec(conn, &format!("ALTER TABLE {table} ADD COLUMN {column} {definition};"))
}

impl SqliteStore {
    pub(super) fn init_schema(&mut self) -> StoreResult<()> {
        let conn = &self.conn;
        exec(conn, "PRAGMA journal_mode=WAL;")?;
        exec(conn, "PRAGMA foreign_keys=ON;")?;
        exec(conn, CREATE_AGENTS)?;
        for (column, definition) in AGENT_COLUMN_MIGRATIONS {
            add_column_if_missing(conn, "agents", column, definition)?;
        }
        // Schema break in 0.3.0: metrics column changed from JSON TEXT to CBOR BLOB.
        // Existing 0.2.x dev databases drop and recreate the metrics table on first start.
        if column_exists(conn, "metrics", "metrics_json")? && !column_exists(conn, "metrics", "metrics_cbor")? {
            exec(conn, "DROP TABLE metrics;")?;
        }
        exec(conn, CREATE_METRICS)?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, timestamp_ms DESC);",
        )?;
        // The retention prune filters on timestamp alone, across all agents.
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp_ms);",
        )?;
        exec(conn, CREATE_GROUPS)?;
        exec(conn, CREATE_USERS)?;
        exec(conn, CREATE_USER_GROUPS)?;
        exec(conn, CREATE_AGENT_GROUPS)?;
        exec(conn, CREATE_SESSIONS)?;
        exec(conn, CREATE_STATUS_HISTORY)?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_status_history_agent_indicator ON status_history(agent_id, indicator, \
             created_at DESC);",
        )?;
        exec(conn, CREATE_PENDING_STATUS)?;
        exec(conn, CREATE_ALERTS)?;
        add_column_if_missing(conn, "alerts", "note", "TEXT NOT NULL DEFAULT ''")?;
        add_column_if_missing(conn, "alerts", "escalated_at", "INTEGER NOT NULL DEFAULT 0")?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(deleted_at, acknowledged_at, created_at DESC);",
        )?;
        // Indexes for the hot paths (#77): the offline/heartbeat alert lookups,
        // the ON DELETE CASCADE from groups, and session expiry/revocation.
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_alerts_agent_indicator ON alerts(agent_id, indicator, deleted_at);",
        )?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_agent_groups_group ON agent_groups(group_id);",
        )?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups(group_id);",
        )?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);",
        )?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);",
        )?;
        exec(conn, CREATE_MAINTENANCE_WINDOWS)?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_maint_windows_time ON maintenance_windows(start_ms, end_ms);",
        )?;
        exec(conn, CREATE_SERVER_SETTINGS)?;
        exec(conn, CREATE_SILENCES)?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_silences_until ON silences(until_ms);",
        )?;
        exec(conn, CREATE_LOG_MATCHES)?;
        exec(
            conn,
            "CREATE INDEX IF NOT EXISTS idx_log_matches_agent_ts ON log_matches(agent_id, created_at DESC);",
        )?;
        exec(conn, CREATE_VIEWS)?;
        add_column_if_missing(conn, "views", "group_id", "INTEGER NOT NULL DEFAULT 0")?;
        exec(conn, CREATE_RUNBOOKS)?;
        add_column_if_missing(conn, "runbooks", "agent_id", "TEXT NOT NULL DEFAULT ''")?;
        add_column_if_missing(conn, "runbooks", "markdown", "TEXT NOT NULL DEFAULT ''")?;
        add_column_if_missing(conn, "alerts", "runbook_url", "TEXT NOT NULL DEFAULT ''")?;
        Ok(())
    }

    /// Sessions now hold the SHA-256 of their token, so rows written by older
    /// versions (raw tokens) can never match a lookup again. They are deleted
    /// once, and the marker row is inserted in the same transaction: the
    /// marker's presence means "rows are hashed", so a later start never
    /// deletes again, and a crash between the two statements rolls both back.
    /// A database with no marker yet is either an old one (rows deleted) or a
    /// new one (no rows).
    pub(super) fn migrate_session_tokens(&mut self) -> StoreResult<()> {
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let inserted = tx
            .prepare_cached("INSERT OR IGNORE INTO server_settings(key,value) VALUES(?,'1');")
            .ctx("prepare migrate_session_tokens marker")?
            .execute(params![SESSION_TOKENS_HASHED_SETTING])
            .ctx("step migrate_session_tokens marker")?;
        if inserted == 0 {
            // Already migrated: the transaction rolls back (nothing was written).
            return Ok(());
        }
        exec(&tx, "DELETE FROM sessions;")?;
        let cleared = tx.changes();
        tx_commit(tx, "sqlite exec")?;
        if cleared > 0 {
            log::info!("Session tokens are now stored hashed: cleared {cleared} session(s), users sign in again once");
        }
        Ok(())
    }

    /// Views stored before group scoping keep their group only in config_json,
    /// with group_id 0 in the column, so a filter on the column misses them.
    /// Copy the group into the column once at startup; the column is then the
    /// single source of truth.
    fn backfill_view_groups(&mut self) -> StoreResult<()> {
        let conn = &self.conn;
        let mut fixes: Vec<(i64, i64)> = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT view_id,config_json FROM views WHERE group_id=0;")
                .ctx("prepare backfill_view_groups")?;
            let mut rows = stmt.query([]).ctx("backfill_view_groups")?;
            while let Some(row) = rows.next().ctx("backfill_view_groups")? {
                let config = json::parse(text(row, 1).ctx("backfill_view_groups")?.as_bytes());
                let group = config.ok().and_then(|cfg| {
                    let group = cfg.get("group_id")?;
                    if cfg.is_object() && json::is_number_integer(group) {
                        json::get::<i64>(group).ok().filter(|id| *id > 0)
                    } else {
                        None
                    }
                });
                if let Some(group_id) = group {
                    fixes.push((super::int(row, 0).ctx("backfill_view_groups")?, group_id));
                }
            }
        }
        for (view_id, group_id) in fixes {
            conn.prepare_cached("UPDATE views SET group_id=? WHERE view_id=? AND group_id=0;")
                .ctx("prepare backfill_view_groups update")?
                .execute(params![group_id, view_id])
                .ctx("step backfill_view_groups update")?;
        }
        Ok(())
    }

    /// Creates the built-in Admins group and `thewatcher` admin in one
    /// transaction, as PostgreSQL does: a failure (or a crash) part way leaves
    /// no admin behind, so the next start creates it whole, built in and in
    /// Admins. A half-created one would be an ordinary user, and the next
    /// start would see it and never finish it. The admin's first password
    /// comes from `initial_admin_password`, and its hash is recorded in the
    /// same transaction (ADR-0016).
    pub(super) fn bootstrap_defaults(&mut self, initial_admin_password: InitialAdminPassword<'_>) -> StoreResult<()> {
        self.backfill_view_groups()?;
        let tx = tx_begin(&mut self.conn, "sqlite exec")?;
        let admin_group = create_group_row(&tx, "Admins")?;
        let admin_exists = tx
            .prepare_cached("SELECT user_id FROM users WHERE username='thewatcher';")
            .ctx("prepare default admin lookup")?
            .exists([])
            .ctx("bootstrap_defaults")?;
        if !admin_exists {
            let hash = hash_initial_admin_password(initial_admin_password)?;
            let admin_id = create_user_row(&tx, "thewatcher", &hash, "global_admin")?;
            replace_user_groups(&tx, admin_id, &[admin_group])?;
            exec(&tx, "UPDATE users SET built_in=1 WHERE username='thewatcher';")?;
            tx.prepare_cached(
                "INSERT INTO server_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value;",
            )
            .ctx("prepare initial admin password record")?
            .execute(params![INITIAL_ADMIN_PASSWORD_HASH_SETTING, hash])
            .ctx("step initial admin password record")?;
        }
        exec(&tx, "UPDATE groups SET built_in=1 WHERE name='Admins';")?;
        tx_commit(tx, "sqlite exec")?;
        if !admin_exists {
            log::info!("Bootstrapped default admin user thewatcher");
        }
        Ok(())
    }
}
