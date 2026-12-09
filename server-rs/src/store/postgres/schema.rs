//! The PostgreSQL schema, its migrations and the default-admin bootstrap (the
//! `init_schema`, `migrate_session_tokens`, `backfill_view_groups` and
//! `bootstrap_defaults` of `server/store_postgres.cpp`).
//!
//! All of it runs inside the one migration transaction `PostgresStore::connect`
//! opens, which holds the migration advisory lock.

use crate::json;
use crate::session_token::SESSION_TOKENS_HASHED_SETTING;
use crate::store::postgres::raii::Connection;
use crate::store::postgres::{create_group, create_user};
use crate::store::{
    INITIAL_ADMIN_PASSWORD_HASH_SETTING, InitialAdminPassword, StoreResult, hash_initial_admin_password,
};

fn column_exists(conn: &mut Connection, table: &str, column: &str) -> StoreResult<bool> {
    let res = conn.exec_params(
        "column_exists",
        "SELECT 1 FROM information_schema.columns \
         WHERE table_name=$1 AND column_name=$2 AND table_schema=current_schema();",
        params![table, column],
    )?;
    Ok(res.rows() > 0)
}

fn add_column_if_missing(conn: &mut Connection, table: &str, column: &str, ddl: &str) -> StoreResult<()> {
    if !column_exists(conn, table, column)? {
        conn.exec("exec", ddl)?;
    }
    Ok(())
}

pub(super) fn init_schema(conn: &mut Connection) -> StoreResult<()> {
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS agents (
            agent_id             TEXT PRIMARY KEY,
            hostname             TEXT NOT NULL DEFAULT '',
            platform             TEXT NOT NULL DEFAULT '',
            curve_public_key_z85 TEXT NOT NULL DEFAULT '',
            approved             BOOLEAN NOT NULL DEFAULT FALSE,
            rejected             BOOLEAN NOT NULL DEFAULT FALSE,
            connected            BOOLEAN NOT NULL DEFAULT FALSE,
            maintenance          BOOLEAN NOT NULL DEFAULT FALSE,
            maintenance_reason   TEXT NOT NULL DEFAULT '',
            maintenance_until    BIGINT NOT NULL DEFAULT 0,
            collection_interval  INTEGER NOT NULL DEFAULT 30,
            process_limit        INTEGER NOT NULL DEFAULT 25,
            first_seen           BIGINT NOT NULL DEFAULT 0,
            last_seen            BIGINT NOT NULL DEFAULT 0,
            cpu_warning_pct_of_avg      DOUBLE PRECISION NOT NULL DEFAULT 125.0,
            cpu_degraded_pct_of_avg     DOUBLE PRECISION NOT NULL DEFAULT 150.0,
            cpu_critical_pct_of_avg     DOUBLE PRECISION NOT NULL DEFAULT 200.0,
            memory_warning_pct_of_avg   DOUBLE PRECISION NOT NULL DEFAULT 125.0,
            memory_degraded_pct_of_avg  DOUBLE PRECISION NOT NULL DEFAULT 150.0,
            memory_critical_pct_of_avg  DOUBLE PRECISION NOT NULL DEFAULT 200.0,
            disk_warning_pct_of_avg     DOUBLE PRECISION NOT NULL DEFAULT 125.0,
            disk_degraded_pct_of_avg    DOUBLE PRECISION NOT NULL DEFAULT 150.0,
            disk_critical_pct_of_avg    DOUBLE PRECISION NOT NULL DEFAULT 200.0,
            network_warning_pct_of_avg  DOUBLE PRECISION NOT NULL DEFAULT 125.0,
            network_degraded_pct_of_avg DOUBLE PRECISION NOT NULL DEFAULT 150.0,
            network_critical_pct_of_avg DOUBLE PRECISION NOT NULL DEFAULT 200.0,
            collector_config_json       TEXT NOT NULL DEFAULT '',
            description                 TEXT NOT NULL DEFAULT '',
            heartbeat_interval          INTEGER NOT NULL DEFAULT 5,
            runbook_markdown            TEXT NOT NULL DEFAULT '',
            ip_address                  TEXT NOT NULL DEFAULT ''
        );
    ",
    )?;
    let agent_columns = [
        ("rejected", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("description", "TEXT NOT NULL DEFAULT ''"),
        ("connected", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("maintenance", "BOOLEAN NOT NULL DEFAULT FALSE"),
        ("maintenance_reason", "TEXT NOT NULL DEFAULT ''"),
        ("maintenance_until", "BIGINT NOT NULL DEFAULT 0"),
        ("collection_interval", "INTEGER NOT NULL DEFAULT 30"),
        ("process_limit", "INTEGER NOT NULL DEFAULT 25"),
    ];
    for (column, definition) in agent_columns {
        add_agent_column(conn, column, definition)?;
    }
    // Threshold columns: a database from before they existed must gain them,
    // exactly as SqliteStore migrates its agents table.
    for indicator in ["cpu", "memory", "disk", "network"] {
        add_agent_column(
            conn,
            &format!("{indicator}_warning_pct_of_avg"),
            "DOUBLE PRECISION NOT NULL DEFAULT 125.0",
        )?;
        add_agent_column(
            conn,
            &format!("{indicator}_degraded_pct_of_avg"),
            "DOUBLE PRECISION NOT NULL DEFAULT 150.0",
        )?;
        add_agent_column(
            conn,
            &format!("{indicator}_critical_pct_of_avg"),
            "DOUBLE PRECISION NOT NULL DEFAULT 200.0",
        )?;
    }
    add_agent_column(conn, "collector_config_json", "TEXT NOT NULL DEFAULT ''")?;
    add_agent_column(conn, "heartbeat_interval", "INTEGER NOT NULL DEFAULT 5")?;
    add_agent_column(conn, "runbook_markdown", "TEXT NOT NULL DEFAULT ''")?;
    add_agent_column(conn, "ip_address", "TEXT NOT NULL DEFAULT ''")?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS metrics (
            id           BIGSERIAL PRIMARY KEY,
            agent_id     TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            timestamp_ms BIGINT NOT NULL,
            metrics_cbor BYTEA NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, timestamp_ms DESC);",
    )?;
    // The retention prune filters on timestamp alone, across all agents.
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp_ms);",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS groups (
            group_id BIGSERIAL PRIMARY KEY,
            name     TEXT NOT NULL UNIQUE,
            built_in BOOLEAN NOT NULL DEFAULT FALSE
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS users (
            user_id       BIGSERIAL PRIMARY KEY,
            username      TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role          TEXT NOT NULL,
            built_in      BOOLEAN NOT NULL DEFAULT FALSE,
            disabled      BOOLEAN NOT NULL DEFAULT FALSE
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS user_groups (
            user_id  BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            group_id BIGINT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
            PRIMARY KEY(user_id, group_id)
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS agent_groups (
            agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            group_id BIGINT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
            PRIMARY KEY(agent_id, group_id)
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            user_id    BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            created_at BIGINT NOT NULL,
            expires_at BIGINT NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS status_history (
            id         BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator  TEXT NOT NULL,
            old_status TEXT NOT NULL,
            new_status TEXT NOT NULL,
            message    TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_status_history_agent_indicator \
         ON status_history(agent_id, indicator, created_at DESC);",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS pending_status (
            agent_id      TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator     TEXT NOT NULL,
            target_status TEXT NOT NULL,
            count         INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(agent_id, indicator)
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id        BIGSERIAL PRIMARY KEY,
            agent_id        TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator       TEXT NOT NULL,
            old_status      TEXT NOT NULL,
            new_status      TEXT NOT NULL,
            message         TEXT NOT NULL DEFAULT '',
            created_at      BIGINT NOT NULL,
            acknowledged_by TEXT NOT NULL DEFAULT '',
            acknowledged_at BIGINT NOT NULL DEFAULT 0,
            deleted_at      BIGINT NOT NULL DEFAULT 0,
            note            TEXT NOT NULL DEFAULT '',
            escalated_at    BIGINT NOT NULL DEFAULT 0,
            runbook_url     TEXT NOT NULL DEFAULT ''
        );
    ",
    )?;
    add_column_if_missing(
        conn,
        "alerts",
        "note",
        "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '';",
    )?;
    add_column_if_missing(
        conn,
        "alerts",
        "escalated_at",
        "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_at BIGINT NOT NULL DEFAULT 0;",
    )?;
    add_column_if_missing(
        conn,
        "alerts",
        "runbook_url",
        "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS runbook_url TEXT NOT NULL DEFAULT '';",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_alerts_active \
         ON alerts(deleted_at, acknowledged_at, created_at DESC);",
    )?;
    // Indexes for the hot paths (#77): the offline/heartbeat alert lookups,
    // the ON DELETE CASCADE from groups, and session expiry/revocation.
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_alerts_agent_indicator ON alerts(agent_id, indicator, deleted_at);",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_agent_groups_group ON agent_groups(group_id);",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups(group_id);",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS maintenance_windows (
            window_id  BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL DEFAULT '*',
            start_ms   BIGINT NOT NULL,
            end_ms     BIGINT NOT NULL,
            reason     TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_maint_windows_time \
         ON maintenance_windows(start_ms, end_ms);",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS server_settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS silences (
            silence_id BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL DEFAULT '*',
            indicator  TEXT NOT NULL DEFAULT '*',
            reason     TEXT NOT NULL DEFAULT '',
            until_ms   BIGINT NOT NULL,
            created_by TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_silences_until ON silences(until_ms);",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS log_matches (
            match_id       BIGSERIAL PRIMARY KEY,
            agent_id       TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator_name TEXT NOT NULL,
            path           TEXT NOT NULL DEFAULT '',
            matched_line   TEXT NOT NULL DEFAULT '',
            severity       TEXT NOT NULL DEFAULT 'red',
            created_at     BIGINT NOT NULL
        );
    ",
    )?;
    conn.exec(
        "exec",
        "CREATE INDEX IF NOT EXISTS idx_log_matches_agent_ts \
         ON log_matches(agent_id, created_at DESC);",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS views (
            view_id       BIGSERIAL PRIMARY KEY,
            name          TEXT NOT NULL,
            owner_user_id BIGINT NOT NULL DEFAULT 0,
            is_public     BOOLEAN NOT NULL DEFAULT FALSE,
            group_id      BIGINT NOT NULL DEFAULT 0,
            config_json   TEXT NOT NULL DEFAULT '{}',
            created_at    BIGINT NOT NULL
        );
    ",
    )?;
    add_column_if_missing(
        conn,
        "views",
        "group_id",
        "ALTER TABLE views ADD COLUMN IF NOT EXISTS group_id BIGINT NOT NULL DEFAULT 0;",
    )?;
    conn.exec(
        "exec",
        r"
        CREATE TABLE IF NOT EXISTS runbooks (
            runbook_id BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL DEFAULT '',
            indicator  TEXT NOT NULL DEFAULT '*',
            status     TEXT NOT NULL,
            url        TEXT NOT NULL,
            markdown   TEXT NOT NULL DEFAULT '',
            notes      TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL DEFAULT 0
        );
    ",
    )?;
    add_column_if_missing(
        conn,
        "runbooks",
        "agent_id",
        "ALTER TABLE runbooks ADD COLUMN IF NOT EXISTS agent_id TEXT NOT NULL DEFAULT '';",
    )?;
    add_column_if_missing(
        conn,
        "runbooks",
        "markdown",
        "ALTER TABLE runbooks ADD COLUMN IF NOT EXISTS markdown TEXT NOT NULL DEFAULT '';",
    )?;
    Ok(())
}

/// Adds a column of the agents table when a database from before it existed
/// lacks it.
fn add_agent_column(conn: &mut Connection, column: &str, definition: &str) -> StoreResult<()> {
    add_column_if_missing(
        conn,
        "agents",
        column,
        &format!("ALTER TABLE agents ADD COLUMN IF NOT EXISTS {column} {definition};"),
    )
}

/// Sessions now hold the SHA-256 of their token, so rows written by older
/// versions (raw tokens) can never match a lookup again. They are deleted once.
/// Runs inside the constructor's migration transaction, which holds the
/// migration advisory lock: it must not open or commit a transaction of its own,
/// because a nested COMMIT would end the outer transaction and release that lock
/// before bootstrap_defaults() ran, letting two starting nodes both create the
/// default admin. The marker insert and the delete are therefore atomic with the
/// rest of the migration: the marker's presence means "rows are hashed", so a
/// later start never deletes again, and a failure rolls everything back.
pub(super) fn migrate_session_tokens(conn: &mut Connection) -> StoreResult<()> {
    let marker = conn.exec_params(
        "migrate_session_tokens marker",
        "INSERT INTO server_settings(key,value) VALUES($1,'1') ON CONFLICT DO NOTHING;",
        params![SESSION_TOKENS_HASHED_SETTING],
    )?;
    if marker.affected() == 0 {
        return Ok(()); // already migrated: nothing was written
    }
    let cleared = conn
        .exec("migrate_session_tokens delete", "DELETE FROM sessions;")?
        .affected();
    if cleared > 0 {
        log::info!("Session tokens are now stored hashed: cleared {cleared} session(s), users sign in again once");
    }
    Ok(())
}

/// Views stored before group scoping keep their group only in config_json, with
/// group_id 0 in the column, so a filter on the column misses them. Copy the group
/// into the column once at startup; the column is then the single source of truth.
fn backfill_view_groups(conn: &mut Connection) -> StoreResult<()> {
    let res = conn.exec(
        "backfill_view_groups",
        "SELECT view_id,config_json FROM views WHERE group_id=0;",
    )?;
    for i in 0..res.rows() {
        let Ok(cfg) = json::parse(res.text(i, 1).as_bytes()) else {
            continue;
        };
        if !cfg.is_object() || !json::contains(&cfg, "group_id") || !json::is_number_integer(&cfg["group_id"]) {
            continue;
        }
        let Ok(group_id) = json::get_at::<i64>(&cfg, "group_id") else {
            continue;
        };
        if group_id <= 0 {
            continue;
        }
        conn.exec_params(
            "backfill_view_groups update",
            "UPDATE views SET group_id=$1 WHERE view_id=$2 AND group_id=0;",
            params![group_id, res.int64(i, 0)?],
        )?;
    }
    Ok(())
}

/// The admin's first password comes from `initial_admin_password`, and its
/// hash is recorded in the same transaction (ADR-0016).
pub(super) fn bootstrap_defaults(
    conn: &mut Connection,
    initial_admin_password: InitialAdminPassword<'_>,
) -> StoreResult<()> {
    backfill_view_groups(conn)?;
    // Runs inside the constructor's migration transaction, so no other node can
    // bootstrap at the same time and a failure leaves no half-created admin.
    // create_group is idempotent via INSERT ... ON CONFLICT
    let admin_group = create_group(conn, "Admins")?;
    let res = conn.exec(
        "bootstrap check admin",
        "SELECT user_id FROM users WHERE username='thewatcher';",
    )?;
    if res.rows() == 0 {
        let hash = hash_initial_admin_password(initial_admin_password)?;
        let admin_id = create_user(conn, "thewatcher", &hash, "global_admin")?;
        conn.exec_params(
            "bootstrap admin group",
            "INSERT INTO user_groups(user_id,group_id) VALUES($1,$2);",
            params![admin_id, admin_group],
        )?;
        conn.exec("exec", "UPDATE users SET built_in=TRUE WHERE username='thewatcher';")?;
        conn.exec_params(
            "bootstrap initial admin password record",
            "INSERT INTO server_settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=$2;",
            params![INITIAL_ADMIN_PASSWORD_HASH_SETTING, hash.as_str()],
        )?;
        log::info!("Bootstrapped default admin user thewatcher");
    }
    conn.exec("exec", "UPDATE groups SET built_in=TRUE WHERE name='Admins';")?;
    Ok(())
}
