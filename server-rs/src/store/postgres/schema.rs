//! The PostgreSQL schema and the startup bootstrap (`init_schema` and
//! `bootstrap_defaults` of `server/store_postgres.cpp`).
//!
//! 0.13.0 starts from an empty database (ADR-0023): the schema below is
//! created whole, with the schema version it records. A database an earlier
//! release made, which has no `tenants` table, and one whose recorded version
//! is not this build's, are refused before anything is written to them.
//! Releases after 0.13.0 add what they need to this schema, keeping the data.
//!
//! All of it runs inside the one migration transaction `PostgresStore::connect`
//! opens, which holds the migration advisory lock.

use crate::access::{BUILT_IN_ADMIN_LOGIN, GLOBAL_TENANT_ID, GLOBAL_TENANT_NAME, Level};
use crate::store::postgres::raii::Connection;
use crate::store::postgres::{create_tenant_rows, create_user_row};
use crate::store::{
    EARLIER_DATABASE, ExistingSchema, INITIAL_ADMIN_PASSWORD_HASH_SETTING, InitialAdminPassword, SCHEMA_VERSION,
    SCHEMA_VERSION_SETTING, StoreError, StoreResult, check_schema_version, hash_initial_admin_password, store_now_ms,
};

/// A tenant (ADR-0018). Deleting one removes what belongs to it, except its
/// agents: an agent's row has no cascade, so a tenant with agents cannot be
/// deleted until they are.
const CREATE_TENANTS: &str = r"
    CREATE TABLE IF NOT EXISTS tenants (
        tenant_id  BIGSERIAL PRIMARY KEY,
        name       TEXT NOT NULL UNIQUE,
        is_global  BOOLEAN NOT NULL DEFAULT FALSE,
        suspended  BOOLEAN NOT NULL DEFAULT FALSE,
        created_at BIGINT NOT NULL,
        -- ADR-0021: the tenant's one enrollment token, readable for its
        -- admins, and its generic hash, which enrollment looks it up by.
        enrollment_token            TEXT NOT NULL,
        enrollment_token_hash       TEXT NOT NULL UNIQUE,
        enrollment_token_created_at BIGINT NOT NULL
    );";

/// Each tenant's three groups (ADR-0019); `level` is `Level::rank`.
const CREATE_GROUPS: &str = r"
    CREATE TABLE IF NOT EXISTS groups (
        group_id  BIGSERIAL PRIMARY KEY,
        tenant_id BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        level     INTEGER NOT NULL CHECK (level IN (1,2,3)),
        UNIQUE(tenant_id, level)
    );";

/// `login` as typed; `login_key` its lower case, unique on the server (ADR-0020).
const CREATE_USERS: &str = r"
    CREATE TABLE IF NOT EXISTS users (
        user_id       BIGSERIAL PRIMARY KEY,
        tenant_id     BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        login         TEXT NOT NULL,
        login_key     TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        built_in      BOOLEAN NOT NULL DEFAULT FALSE,
        disabled      BOOLEAN NOT NULL DEFAULT FALSE,
        -- Set for an account whose password someone else chose (a new
        -- tenant's first admin); cleared by any password change.
        password_change_required BOOLEAN NOT NULL DEFAULT FALSE
    );";

const CREATE_USER_GROUPS: &str = r"
    CREATE TABLE IF NOT EXISTS user_groups (
        user_id  BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        group_id BIGINT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        PRIMARY KEY(user_id, group_id)
    );";

const CREATE_AGENTS: &str = r"
    CREATE TABLE IF NOT EXISTS agents (
        agent_id             TEXT PRIMARY KEY,
        tenant_id            BIGINT NOT NULL REFERENCES tenants(tenant_id),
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
    );";

const CREATE_METRICS: &str = r"
    CREATE TABLE IF NOT EXISTS metrics (
        id           BIGSERIAL PRIMARY KEY,
        agent_id     TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
        timestamp_ms BIGINT NOT NULL,
        metrics_cbor BYTEA NOT NULL
    );";

const CREATE_SESSIONS: &str = r"
    CREATE TABLE IF NOT EXISTS sessions (
        token      TEXT PRIMARY KEY,
        user_id    BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL
    );";

const CREATE_STATUS_HISTORY: &str = r"
    CREATE TABLE IF NOT EXISTS status_history (
        id         BIGSERIAL PRIMARY KEY,
        agent_id   TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
        indicator  TEXT NOT NULL,
        old_status TEXT NOT NULL,
        new_status TEXT NOT NULL,
        message    TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL
    );";

const CREATE_PENDING_STATUS: &str = r"
    CREATE TABLE IF NOT EXISTS pending_status (
        agent_id      TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
        indicator     TEXT NOT NULL,
        target_status TEXT NOT NULL,
        count         INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(agent_id, indicator)
    );";

const CREATE_ALERTS: &str = r"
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
    );";

/// `agent_id` '*' is every agent of the window's tenant.
const CREATE_MAINTENANCE_WINDOWS: &str = r"
    CREATE TABLE IF NOT EXISTS maintenance_windows (
        window_id  BIGSERIAL PRIMARY KEY,
        tenant_id  BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        agent_id   TEXT NOT NULL DEFAULT '*',
        start_ms   BIGINT NOT NULL,
        end_ms     BIGINT NOT NULL,
        reason     TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL
    );";

const CREATE_SERVER_SETTINGS: &str = r"
    CREATE TABLE IF NOT EXISTS server_settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );";

/// A tenant's own settings (ADR-0018): its webhooks, reports, escalation and
/// offline timeouts. They go with the tenant.
const CREATE_TENANT_SETTINGS: &str = r"
    CREATE TABLE IF NOT EXISTS tenant_settings (
        tenant_id BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        key       TEXT NOT NULL,
        value     TEXT NOT NULL,
        PRIMARY KEY (tenant_id, key)
    );";

/// `agent_id` '*' is every agent of the silence's tenant.
const CREATE_SILENCES: &str = r"
    CREATE TABLE IF NOT EXISTS silences (
        silence_id BIGSERIAL PRIMARY KEY,
        tenant_id  BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        agent_id   TEXT NOT NULL DEFAULT '*',
        indicator  TEXT NOT NULL DEFAULT '*',
        reason     TEXT NOT NULL DEFAULT '',
        until_ms   BIGINT NOT NULL,
        created_by TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL
    );";

const CREATE_LOG_MATCHES: &str = r"
    CREATE TABLE IF NOT EXISTS log_matches (
        match_id       BIGSERIAL PRIMARY KEY,
        agent_id       TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
        indicator_name TEXT NOT NULL,
        path           TEXT NOT NULL DEFAULT '',
        matched_line   TEXT NOT NULL DEFAULT '',
        severity       TEXT NOT NULL DEFAULT 'red',
        created_at     BIGINT NOT NULL
    );";

/// A view is its owner's, or the whole tenant's when public.
const CREATE_VIEWS: &str = r"
    CREATE TABLE IF NOT EXISTS views (
        view_id       BIGSERIAL PRIMARY KEY,
        tenant_id     BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        name          TEXT NOT NULL,
        owner_user_id BIGINT NOT NULL DEFAULT 0,
        is_public     BOOLEAN NOT NULL DEFAULT FALSE,
        config_json   TEXT NOT NULL DEFAULT '{}',
        created_at    BIGINT NOT NULL
    );";

/// `agent_id` '' is a runbook for every agent of the tenant.
const CREATE_RUNBOOKS: &str = r"
    CREATE TABLE IF NOT EXISTS runbooks (
        runbook_id BIGSERIAL PRIMARY KEY,
        tenant_id  BIGINT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
        agent_id   TEXT NOT NULL DEFAULT '',
        indicator  TEXT NOT NULL DEFAULT '*',
        status     TEXT NOT NULL,
        url        TEXT NOT NULL,
        markdown   TEXT NOT NULL DEFAULT '',
        notes      TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT '',
        created_at BIGINT NOT NULL DEFAULT 0
    );";

/// Indexes for the hot paths: metrics and history by agent and time, the
/// offline/heartbeat alert lookups, the ON DELETE CASCADE from groups, session
/// expiry and revocation, and the per-tenant lists.
const CREATE_INDEXES: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, timestamp_ms DESC);",
    // The retention prune filters on timestamp alone, across all agents.
    "CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp_ms);",
    "CREATE INDEX IF NOT EXISTS idx_status_history_agent_indicator \
     ON status_history(agent_id, indicator, created_at DESC);",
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

/// Judges the database the connection's schema already holds, reading only
/// (ADR-0023). An earlier release's database has agents and users but no
/// tenants, and is refused whole: its old tables would stay beside the new
/// ones, holding users, password hashes and agent keys. A multi-tenant one
/// must record this build's schema version.
pub(super) fn existing_schema(conn: &mut Connection) -> StoreResult<ExistingSchema> {
    let tables = conn.exec(
        "earlier database check",
        "SELECT table_name FROM information_schema.tables \
         WHERE table_schema=current_schema() AND table_name IN ('tenants','agents','users','server_settings');",
    )?;
    let names: Vec<String> = (0..tables.rows()).map(|row| tables.text(row, 0)).collect();
    let has = |name: &str| names.iter().any(|existing| existing == name);
    if has("tenants") {
        // A multi-tenant schema: it must be this build's. The first builds
        // recorded no version, and a newer release's schema may not be what
        // this one expects (ADR-0023).
        let stored = if has("server_settings") {
            let row = conn.exec_params(
                "schema version",
                "SELECT value FROM server_settings WHERE key=$1;",
                params![SCHEMA_VERSION_SETTING],
            )?;
            (row.rows() > 0).then(|| row.text(0, 0))
        } else {
            None
        };
        check_schema_version(stored.as_deref())?;
        return Ok(ExistingSchema::Current);
    }
    if has("agents") || has("users") {
        return Err(StoreError::failed(EARLIER_DATABASE));
    }
    Ok(ExistingSchema::Empty)
}

pub(super) fn init_schema(conn: &mut Connection) -> StoreResult<()> {
    // A refusal rolls the migration transaction back, so nothing is created.
    if existing_schema(conn)? == ExistingSchema::Current {
        return Ok(());
    }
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
        CREATE_TENANT_SETTINGS,
        CREATE_SILENCES,
        CREATE_LOG_MATCHES,
        CREATE_VIEWS,
        CREATE_RUNBOOKS,
    ] {
        conn.exec("exec", sql)?;
    }
    for sql in CREATE_INDEXES {
        conn.exec("exec", sql)?;
    }
    let version = SCHEMA_VERSION.to_string();
    conn.exec_params(
        "schema version record",
        "INSERT INTO server_settings(key,value) VALUES($1,$2);",
        params![SCHEMA_VERSION_SETTING, version.as_str()],
    )?;
    Ok(())
}

/// Creates the global tenant, its three groups and the built-in `thewatcher`
/// in its admin group, when the global tenant does not exist yet. Runs inside
/// the constructor's migration transaction, which holds the migration advisory
/// lock, so no other node can bootstrap at the same time and a failure leaves
/// none of it. The admin's first password comes from `initial_admin_password`,
/// and its hash is recorded in the same transaction (ADR-0016).
pub(super) fn bootstrap_defaults(
    conn: &mut Connection,
    initial_admin_password: InitialAdminPassword<'_>,
) -> StoreResult<()> {
    let global = conn.exec_params(
        "bootstrap check global tenant",
        "SELECT 1 FROM tenants WHERE tenant_id=$1;",
        params![GLOBAL_TENANT_ID],
    )?;
    if global.rows() > 0 {
        return Ok(());
    }
    let hash = hash_initial_admin_password(initial_admin_password)?;
    create_tenant_rows(conn, Some(GLOBAL_TENANT_ID), GLOBAL_TENANT_NAME, true, store_now_ms())?
        .ok_or_else(|| StoreError::failed("the global tenant could not be created"))?;
    // The global tenant took its id by hand, which does not move the sequence:
    // the next tenant created would be handed id 1 again and collide.
    conn.exec(
        "bootstrap tenant sequence",
        "SELECT setval(pg_get_serial_sequence('tenants','tenant_id'), (SELECT MAX(tenant_id) FROM tenants));",
    )?;
    let admin_id = create_user_row(conn, GLOBAL_TENANT_ID, BUILT_IN_ADMIN_LOGIN, &hash, Level::Admin)?
        .ok_or_else(|| StoreError::failed("the built-in admin's login is already taken"))?;
    conn.exec_params(
        "bootstrap built-in admin",
        "UPDATE users SET built_in=TRUE WHERE user_id=$1;",
        params![admin_id],
    )?;
    conn.exec_params(
        "bootstrap initial admin password record",
        "INSERT INTO server_settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=$2;",
        params![INITIAL_ADMIN_PASSWORD_HASH_SETTING, hash.as_str()],
    )?;
    log::info!("Bootstrapped the global tenant and the built-in admin {BUILT_IN_ADMIN_LOGIN}");
    Ok(())
}
