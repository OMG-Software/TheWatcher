#include "store_sqlite.hpp"

#include "dsn_redaction.hpp"
#include "session_token.hpp"
#include "store_synchronized.hpp"

#ifdef HAVE_LIBPQ
#include "store_postgres.hpp"
#endif

#include "common/SingleLog.hpp"
#include "indicators.hpp"
#include "view_config.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <string>
#include <utility>

#include <sodium.h>

namespace thewatcher::server
{

namespace
{
    constexpr const char* AGENT_COLUMNS =
        "agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,maintenance,"
        "maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,"
        "cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,"
        "memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,"
        "disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,"
        "network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,"
        "collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address";

    using sqlite::check;
    using sqlite::step_row;
    using sqlite::Stmt;

    std::string text_col(sqlite3_stmt* s, int col)
    {
        const auto* value = sqlite3_column_text(s, col);
        return value ? reinterpret_cast<const char*>(value) : "";
    }

    AgentRecord row_to_agent(sqlite3_stmt* s)
    {
        AgentRecord r;
        r.agent_id = text_col(s, 0);
        r.hostname = text_col(s, 1);
        r.platform = text_col(s, 2);
        r.curve_public_key_z85 = text_col(s, 3);
        r.approved = sqlite3_column_int(s, 4) != 0;
        r.rejected = sqlite3_column_int(s, 5) != 0;
        r.connected = sqlite3_column_int(s, 6) != 0;
        r.maintenance = sqlite3_column_int(s, 7) != 0;
        r.maintenance_reason = text_col(s, 8);
        r.maintenance_until = sqlite3_column_int64(s, 9);
        r.collection_interval = sqlite3_column_int(s, 10);
        r.process_limit = sqlite3_column_int(s, 11);
        r.first_seen = sqlite3_column_int64(s, 12);
        r.last_seen = sqlite3_column_int64(s, 13);
        r.cpu_warning_pct_of_avg = sqlite3_column_double(s, 14);
        r.cpu_degraded_pct_of_avg = sqlite3_column_double(s, 15);
        r.cpu_critical_pct_of_avg = sqlite3_column_double(s, 16);
        r.memory_warning_pct_of_avg = sqlite3_column_double(s, 17);
        r.memory_degraded_pct_of_avg = sqlite3_column_double(s, 18);
        r.memory_critical_pct_of_avg = sqlite3_column_double(s, 19);
        r.disk_warning_pct_of_avg = sqlite3_column_double(s, 20);
        r.disk_degraded_pct_of_avg = sqlite3_column_double(s, 21);
        r.disk_critical_pct_of_avg = sqlite3_column_double(s, 22);
        r.network_warning_pct_of_avg = sqlite3_column_double(s, 23);
        r.network_degraded_pct_of_avg = sqlite3_column_double(s, 24);
        r.network_critical_pct_of_avg = sqlite3_column_double(s, 25);
        const auto collector_config_json = text_col(s, 26);
        if (!collector_config_json.empty())
        {
            try
            {
                r.collector_config = nlohmann::json::parse(collector_config_json).get<CollectorConfig>();
            }
            catch (const std::exception& e)
            {
                LOGF_WARNING("Invalid collector config for agent_id=%s error=%s", r.agent_id.c_str(), e.what());
                r.collector_config = default_collector_config();
            }
        }
        r.description = text_col(s, 27);
        r.heartbeat_interval = sqlite3_column_int(s, 28);
        r.runbook_markdown = text_col(s, 29);
        r.ip_address = text_col(s, 30);
        return r;
    }

    PendingStatusRecord row_to_pending_status(sqlite3_stmt* s)
    {
        return {text_col(s, 0), text_col(s, 1), text_col(s, 2), sqlite3_column_int(s, 3)};
    }

    MetricsRow row_to_metrics(sqlite3_stmt* s)
    {
        MetricsRow r;
        r.agent_id = text_col(s, 0);
        r.timestamp_ms = sqlite3_column_int64(s, 1);
        const auto* blob = sqlite3_column_blob(s, 2);
        const auto bytes = sqlite3_column_bytes(s, 2);
        if (blob != nullptr && bytes > 0)
        {
            const auto* data = static_cast<const uint8_t*>(blob);
            r.metrics_cbor.assign(data, data + bytes);
        }
        return r;
    }

    GroupRecord row_to_group(sqlite3_stmt* s)
    {
        return {sqlite3_column_int64(s, 0), text_col(s, 1), sqlite3_column_int(s, 2) != 0};
    }

    UserRecord row_to_user(sqlite3_stmt* s)
    {
        return {
            sqlite3_column_int64(s, 0),   text_col(s, 1), text_col(s, 2), text_col(s, 3), sqlite3_column_int(s, 4) != 0,
            sqlite3_column_int(s, 5) != 0};
    }

    SessionRecord row_to_session(sqlite3_stmt* s)
    {
        return {text_col(s, 0), sqlite3_column_int64(s, 1), text_col(s, 2),
                text_col(s, 3), sqlite3_column_int64(s, 4), sqlite3_column_int64(s, 5)};
    }

    StatusHistoryRow row_to_status(sqlite3_stmt* s)
    {
        return {
            sqlite3_column_int64(s, 0), text_col(s, 1), text_col(s, 2), text_col(s, 3), text_col(s, 4), text_col(s, 5),
            sqlite3_column_int64(s, 6)};
    }

    AlertRecord row_to_alert(sqlite3_stmt* s)
    {
        return {sqlite3_column_int64(s, 0),
                text_col(s, 1),
                text_col(s, 2),
                text_col(s, 3),
                text_col(s, 4),
                text_col(s, 5),
                sqlite3_column_int64(s, 6),
                text_col(s, 7),
                sqlite3_column_int64(s, 8),
                sqlite3_column_int64(s, 9),
                text_col(s, 10),
                sqlite3_column_int64(s, 11),
                text_col(s, 12),
                sqlite3_column_count(s) > 13 ? text_col(s, 13) : std::string{}};
    }

    MaintenanceWindowRecord row_to_maintenance_window(sqlite3_stmt* s)
    {
        return {sqlite3_column_int64(s, 0), text_col(s, 1), sqlite3_column_int64(s, 2),
                sqlite3_column_int64(s, 3), text_col(s, 4), text_col(s, 5),
                sqlite3_column_int64(s, 6)};
    }

    std::string hash_default_password()
    {
        char hash[crypto_pwhash_STRBYTES];
        if (crypto_pwhash_str(hash, "look_at_me", 10, crypto_pwhash_OPSLIMIT_INTERACTIVE,
                              crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
            throw std::runtime_error("Unable to hash default admin password");
        return hash;
    }
} // namespace

SqliteStore::SqliteStore(const std::string& path)
    : db_(path) // owns the handle from here on, so a throw below cannot leak it
{
    LOG_FUNCTION_TRACE
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium initialization failed");
    LOGF_DEBUG("Opened SQLite store path=%s", path.c_str());
    init_schema();
    migrate_session_tokens();
    bootstrap_defaults();
}

SqliteStore::~SqliteStore()
{
    LOG_FUNCTION_TRACE
    LOG_DEBUG("Closing SQLite store");
}

void SqliteStore::exec(const char* sql)
{
    LOGF_TRACE("Executing SQL statement prefix=%.80s", sql);
    char* err = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK)
    {
        std::string msg = err ? err : "unknown";
        sqlite3_free(err);
        throw std::runtime_error(std::string("sqlite exec: ") + msg);
    }
}

bool SqliteStore::column_exists(const std::string& table, const std::string& column)
{
    // M-5: PRAGMA table_info() does not support parameterized binding; validate
    // that table/column are safe identifiers ([a-z_] only) before concatenating.
    auto is_safe_identifier = [](const std::string& s) {
        for (unsigned char c : s)
            if (!std::islower(c) && c != '_')
                return false;
        return !s.empty();
    };
    if (!is_safe_identifier(table) || !is_safe_identifier(column))
        throw std::runtime_error("column_exists: invalid identifier '" + table + "'/'" + column + "'");

    const auto sql = "PRAGMA table_info(" + table + ");";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare table_info");
    while (step_row(st.s, db_, __func__))
    {
        if (column == text_col(st.s, 1))
            return true;
    }
    return false;
}

void SqliteStore::add_column_if_missing(const std::string& table, const std::string& column, const char* ddl)
{
    if (!column_exists(table, column))
        exec(ddl);
}

void SqliteStore::init_schema()
{
    LOG_FUNCTION_TRACE
    exec("PRAGMA journal_mode=WAL;");
    exec("PRAGMA foreign_keys=ON;");
    exec(R"(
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
        );
    )");
    add_column_if_missing("agents", "rejected", "ALTER TABLE agents ADD COLUMN rejected INTEGER NOT NULL DEFAULT 0;");
    add_column_if_missing("agents", "description",
                          "ALTER TABLE agents ADD COLUMN description TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "connected", "ALTER TABLE agents ADD COLUMN connected INTEGER NOT NULL DEFAULT 0;");
    add_column_if_missing("agents", "maintenance",
                          "ALTER TABLE agents ADD COLUMN maintenance INTEGER NOT NULL DEFAULT 0;");
    add_column_if_missing("agents", "maintenance_reason",
                          "ALTER TABLE agents ADD COLUMN maintenance_reason TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "maintenance_until",
                          "ALTER TABLE agents ADD COLUMN maintenance_until INTEGER NOT NULL DEFAULT 0;");
    add_column_if_missing("agents", "collection_interval",
                          "ALTER TABLE agents ADD COLUMN collection_interval INTEGER NOT NULL DEFAULT 30;");
    add_column_if_missing("agents", "process_limit",
                          "ALTER TABLE agents ADD COLUMN process_limit INTEGER NOT NULL DEFAULT 25;");
    add_column_if_missing("agents", "cpu_warning_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN cpu_warning_pct_of_avg REAL NOT NULL DEFAULT 125.0;");
    add_column_if_missing("agents", "cpu_degraded_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN cpu_degraded_pct_of_avg REAL NOT NULL DEFAULT 150.0;");
    add_column_if_missing("agents", "cpu_critical_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN cpu_critical_pct_of_avg REAL NOT NULL DEFAULT 200.0;");
    add_column_if_missing("agents", "memory_warning_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN memory_warning_pct_of_avg REAL NOT NULL DEFAULT 125.0;");
    add_column_if_missing("agents", "memory_degraded_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN memory_degraded_pct_of_avg REAL NOT NULL DEFAULT 150.0;");
    add_column_if_missing("agents", "memory_critical_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN memory_critical_pct_of_avg REAL NOT NULL DEFAULT 200.0;");
    add_column_if_missing("agents", "disk_warning_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN disk_warning_pct_of_avg REAL NOT NULL DEFAULT 125.0;");
    add_column_if_missing("agents", "disk_degraded_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN disk_degraded_pct_of_avg REAL NOT NULL DEFAULT 150.0;");
    add_column_if_missing("agents", "disk_critical_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN disk_critical_pct_of_avg REAL NOT NULL DEFAULT 200.0;");
    add_column_if_missing("agents", "network_warning_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN network_warning_pct_of_avg REAL NOT NULL DEFAULT 125.0;");
    add_column_if_missing("agents", "network_degraded_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN network_degraded_pct_of_avg REAL NOT NULL DEFAULT 150.0;");
    add_column_if_missing("agents", "network_critical_pct_of_avg",
                          "ALTER TABLE agents ADD COLUMN network_critical_pct_of_avg REAL NOT NULL DEFAULT 200.0;");
    add_column_if_missing("agents", "collector_config_json",
                          "ALTER TABLE agents ADD COLUMN collector_config_json TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "heartbeat_interval",
                          "ALTER TABLE agents ADD COLUMN heartbeat_interval INTEGER NOT NULL DEFAULT 5;");
    add_column_if_missing("agents", "runbook_markdown",
                          "ALTER TABLE agents ADD COLUMN runbook_markdown TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "ip_address", "ALTER TABLE agents ADD COLUMN ip_address TEXT NOT NULL DEFAULT '';");
    // Schema break in 0.3.0: metrics column changed from JSON TEXT to CBOR BLOB.
    // Existing 0.2.x dev databases drop and recreate the metrics table on first start.
    if (column_exists("metrics", "metrics_json") && !column_exists("metrics", "metrics_cbor"))
    {
        exec("DROP TABLE metrics;");
    }
    exec(R"(
        CREATE TABLE IF NOT EXISTS metrics (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id     TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL,
            metrics_cbor BLOB NOT NULL,
            FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, timestamp_ms DESC);");
    // The retention prune filters on timestamp alone, across all agents.
    exec("CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp_ms);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS groups (
            group_id INTEGER PRIMARY KEY AUTOINCREMENT,
            name     TEXT NOT NULL UNIQUE,
            built_in INTEGER NOT NULL DEFAULT 0
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS users (
            user_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role          TEXT NOT NULL,
            built_in      INTEGER NOT NULL DEFAULT 0,
            disabled      INTEGER NOT NULL DEFAULT 0
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS user_groups (
            user_id  INTEGER NOT NULL,
            group_id INTEGER NOT NULL,
            PRIMARY KEY(user_id, group_id),
            FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE,
            FOREIGN KEY(group_id) REFERENCES groups(group_id) ON DELETE CASCADE
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS agent_groups (
            agent_id TEXT NOT NULL,
            group_id INTEGER NOT NULL,
            PRIMARY KEY(agent_id, group_id),
            FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE,
            FOREIGN KEY(group_id) REFERENCES groups(group_id) ON DELETE CASCADE
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            user_id    INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS status_history (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id    TEXT NOT NULL,
            indicator   TEXT NOT NULL,
            old_status  TEXT NOT NULL,
            new_status  TEXT NOT NULL,
            message     TEXT NOT NULL DEFAULT '',
            created_at  INTEGER NOT NULL,
            FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_status_history_agent_indicator ON status_history(agent_id, indicator, "
         "created_at DESC);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS pending_status (
            agent_id      TEXT NOT NULL,
            indicator     TEXT NOT NULL,
            target_status TEXT NOT NULL,
            count         INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(agent_id, indicator),
            FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
        );
    )");
    exec(R"(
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
        );
    )");
    add_column_if_missing("alerts", "note", "ALTER TABLE alerts ADD COLUMN note TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("alerts", "escalated_at",
                          "ALTER TABLE alerts ADD COLUMN escalated_at INTEGER NOT NULL DEFAULT 0;");
    exec("CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(deleted_at, acknowledged_at, created_at DESC);");
    // Indexes for the hot paths (#77): the offline/heartbeat alert lookups,
    // the ON DELETE CASCADE from groups, and session expiry/revocation.
    exec("CREATE INDEX IF NOT EXISTS idx_alerts_agent_indicator ON alerts(agent_id, indicator, deleted_at);");
    exec("CREATE INDEX IF NOT EXISTS idx_agent_groups_group ON agent_groups(group_id);");
    exec("CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups(group_id);");
    exec("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);");
    exec("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS maintenance_windows (
            window_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id   TEXT NOT NULL DEFAULT '*',
            start_ms   INTEGER NOT NULL,
            end_ms     INTEGER NOT NULL,
            reason     TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_maint_windows_time ON maintenance_windows(start_ms, end_ms);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS server_settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS silences (
            silence_id INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id   TEXT NOT NULL DEFAULT '*',
            indicator  TEXT NOT NULL DEFAULT '*',
            reason     TEXT NOT NULL DEFAULT '',
            until_ms   INTEGER NOT NULL,
            created_by TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_silences_until ON silences(until_ms);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS log_matches (
            match_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            agent_id       TEXT NOT NULL,
            indicator_name TEXT NOT NULL,
            path           TEXT NOT NULL DEFAULT '',
            matched_line   TEXT NOT NULL DEFAULT '',
            severity       TEXT NOT NULL DEFAULT 'red',
            created_at     INTEGER NOT NULL,
            FOREIGN KEY(agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_log_matches_agent_ts ON log_matches(agent_id, created_at DESC);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS views (
            view_id        INTEGER PRIMARY KEY AUTOINCREMENT,
            name           TEXT NOT NULL,
            owner_user_id  INTEGER NOT NULL DEFAULT 0,
            is_public      INTEGER NOT NULL DEFAULT 0,
            group_id       INTEGER NOT NULL DEFAULT 0,
            config_json    TEXT NOT NULL DEFAULT '{}',
            created_at     INTEGER NOT NULL
        );
    )");
    add_column_if_missing("views", "group_id", "ALTER TABLE views ADD COLUMN group_id INTEGER NOT NULL DEFAULT 0;");
    exec(R"(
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
        );
    )");
    add_column_if_missing("runbooks", "agent_id", "ALTER TABLE runbooks ADD COLUMN agent_id TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("runbooks", "markdown", "ALTER TABLE runbooks ADD COLUMN markdown TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("alerts", "runbook_url",
                          "ALTER TABLE alerts ADD COLUMN runbook_url TEXT NOT NULL DEFAULT '';");
}

// Sessions now hold the SHA-256 of their token, so rows written by older
// versions (raw tokens) can never match a lookup again. They are deleted once,
// and the marker row is inserted in the same transaction: the marker's
// presence means "rows are hashed", so a later start never deletes again, and
// a crash between the two statements rolls both back. A database with no
// marker yet is either an old one (rows deleted) or a new one (no rows).
void SqliteStore::migrate_session_tokens()
{
    sqlite::Transaction tx(db_);
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO server_settings(key,value) VALUES(?,'1');", -1, &st.s,
                                 nullptr),
              db_, "prepare migrate_session_tokens marker");
        sqlite3_bind_text(st.s, 1, session_tokens_hashed_setting, -1, SQLITE_STATIC);
        check(sqlite3_step(st.s), db_, "step migrate_session_tokens marker");
        if (sqlite3_changes(db_) == 0)
            return; // already migrated: leave the transaction to roll back (nothing was written)
    }
    exec("DELETE FROM sessions;");
    const auto cleared = sqlite3_changes(db_);
    tx.commit();
    if (cleared > 0)
        LOGF_NOTICE("Session tokens are now stored hashed: cleared %d session(s), users sign in again once", cleared);
}

// Views stored before group scoping keep their group only in config_json, with
// group_id 0 in the column, so a filter on the column misses them. Copy the group
// into the column once at startup; the column is then the single source of truth.
void SqliteStore::backfill_view_groups()
{
    std::vector<std::pair<int64_t, int64_t>> fixes;
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_, "SELECT view_id,config_json FROM views WHERE group_id=0;", -1, &st.s, nullptr),
              db_, "prepare backfill_view_groups");
        while (sqlite3_step(st.s) == SQLITE_ROW)
        {
            const auto cfg = nlohmann::json::parse(text_col(st.s, 1), nullptr, false);
            if (cfg.is_object() && cfg.contains("group_id") && cfg["group_id"].is_number_integer() &&
                cfg["group_id"].get<int64_t>() > 0)
                fixes.emplace_back(sqlite3_column_int64(st.s, 0), cfg["group_id"].get<int64_t>());
        }
    }
    for (const auto& [view_id, group_id] : fixes)
    {
        Stmt up;
        check(
            sqlite3_prepare_v2(db_, "UPDATE views SET group_id=? WHERE view_id=? AND group_id=0;", -1, &up.s, nullptr),
            db_, "prepare backfill_view_groups update");
        sqlite3_bind_int64(up.s, 1, group_id);
        sqlite3_bind_int64(up.s, 2, view_id);
        check(sqlite3_step(up.s), db_, "step backfill_view_groups update");
    }
}

void SqliteStore::bootstrap_defaults()
{
    LOG_FUNCTION_TRACE
    backfill_view_groups();
    const auto admin_group = create_group("Admins");
    Stmt st;
    check(sqlite3_prepare_v2(db_, "SELECT user_id FROM users WHERE username='thewatcher';", -1, &st.s, nullptr), db_,
          "prepare default admin lookup");
    if (!step_row(st.s, db_, __func__))
    {
        const auto admin_id = create_user("thewatcher", hash_default_password(), "global_admin");
        set_user_groups(admin_id, {admin_group});
        exec("UPDATE users SET built_in=1 WHERE username='thewatcher';");
        LOG_INFO("Bootstrapped default admin user thewatcher");
    }
    exec("UPDATE groups SET built_in=1 WHERE name='Admins';");
}

void SqliteStore::upsert_agent(const AgentRecord& rec)
{
    LOGF_TRACE("Upserting agent id=%s approved=%d rejected=%d connected=%d maintenance=%d interval=%d process_limit=%d",
               rec.agent_id.c_str(), rec.approved ? 1 : 0, rec.rejected ? 1 : 0, rec.connected ? 1 : 0,
               rec.maintenance ? 1 : 0, rec.collection_interval, rec.process_limit);
    const char* sql = R"(
        INSERT INTO agents(agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,maintenance,maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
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
            last_seen=excluded.last_seen;
    )";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql, -1, &st.s, nullptr), db_, "prepare upsert_agent");
    sqlite3_bind_text(st.s, 1, rec.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, rec.hostname.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, rec.platform.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, rec.curve_public_key_z85.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 5, rec.approved ? 1 : 0);
    sqlite3_bind_int(st.s, 6, rec.rejected ? 1 : 0);
    sqlite3_bind_int(st.s, 7, rec.connected ? 1 : 0);
    sqlite3_bind_int(st.s, 8, rec.maintenance ? 1 : 0);
    sqlite3_bind_text(st.s, 9, rec.maintenance_reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 10, rec.maintenance_until);
    sqlite3_bind_int(st.s, 11, rec.collection_interval);
    sqlite3_bind_int(st.s, 12, rec.process_limit);
    sqlite3_bind_int64(st.s, 13, rec.first_seen);
    sqlite3_bind_int64(st.s, 14, rec.last_seen);
    sqlite3_bind_double(st.s, 15, rec.cpu_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 16, rec.cpu_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 17, rec.cpu_critical_pct_of_avg);
    sqlite3_bind_double(st.s, 18, rec.memory_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 19, rec.memory_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 20, rec.memory_critical_pct_of_avg);
    sqlite3_bind_double(st.s, 21, rec.disk_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 22, rec.disk_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 23, rec.disk_critical_pct_of_avg);
    sqlite3_bind_double(st.s, 24, rec.network_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 25, rec.network_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 26, rec.network_critical_pct_of_avg);
    const auto collector_config_json = nlohmann::json(rec.collector_config).dump();
    sqlite3_bind_text(st.s, 27, collector_config_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 28, rec.description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 29, rec.heartbeat_interval);
    sqlite3_bind_text(st.s, 30, rec.runbook_markdown.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 31, rec.ip_address.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step upsert_agent");
}

std::optional<AgentRecord> SqliteStore::get_agent(const std::string& agent_id)
{
    const auto sql = std::string("SELECT ") + AGENT_COLUMNS + " FROM agents WHERE agent_id=?;";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare get_agent");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    if (step_row(st.s, db_, __func__))
        return row_to_agent(st.s);
    return std::nullopt;
}

std::vector<AgentRecord> SqliteStore::list_agents()
{
    const auto sql = std::string("SELECT ") + AGENT_COLUMNS + " FROM agents ORDER BY last_seen DESC,agent_id;";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare list_agents");
    std::vector<AgentRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_agent(st.s));
    return out;
}

std::vector<AgentRecord> SqliteStore::list_approved_agents()
{
    const auto sql = std::string("SELECT ") + AGENT_COLUMNS +
                     " FROM agents WHERE approved=1 AND rejected=0 ORDER BY last_seen DESC,agent_id;";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare list_approved_agents");
    std::vector<AgentRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_agent(st.s));
    return out;
}

std::vector<AgentRecord> SqliteStore::list_pending_agents()
{
    const auto sql = std::string("SELECT ") + AGENT_COLUMNS +
                     " FROM agents WHERE approved=0 AND rejected=0 ORDER BY first_seen DESC,agent_id;";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare list_pending_agents");
    std::vector<AgentRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_agent(st.s));
    return out;
}

void SqliteStore::approve_agent(const std::string& agent_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE agents SET approved=1,rejected=0 WHERE agent_id=?;", -1, &st.s, nullptr), db_,
          "prepare approve_agent");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step approve_agent");
}

bool SqliteStore::reject_agent(const std::string& agent_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE agents SET approved=0,rejected=1 WHERE agent_id=? AND approved=0 AND rejected=0;",
                             -1, &st.s, nullptr),
          db_, "prepare reject_agent");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step reject_agent");
    return sqlite3_changes(db_) > 0;
}

bool SqliteStore::approve_pending_agent(const std::string& agent_id, const std::vector<int64_t>& group_ids)
{
    sqlite::Transaction tx(db_);
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE agents SET approved=1,rejected=0 WHERE agent_id=? AND approved=0 AND rejected=0;",
                             -1, &st.s, nullptr),
          db_, "prepare approve_pending_agent");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step approve_pending_agent");
    if (sqlite3_changes(db_) == 0)
        return false; // unknown, approved or rejected: the guard rolls back
    replace_agent_groups(agent_id, group_ids);
    tx.commit();
    return true;
}

void SqliteStore::delete_agent(const std::string& agent_id)
{
    // Rolls back unless commit() ran, so a failure part-way leaves the agent
    // and its silences, windows, runbooks and views all in place.
    struct Transaction
    {
        explicit Transaction(SqliteStore& store)
            : store_(store)
        {
            store_.exec("BEGIN IMMEDIATE;");
        }
        ~Transaction()
        {
            if (!committed_)
                sqlite3_exec(store_.db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
        Transaction(const Transaction&) = delete;
        Transaction& operator=(const Transaction&) = delete;
        void commit()
        {
            store_.exec("COMMIT;");
            committed_ = true;
        }
        SqliteStore& store_;
        bool committed_ = false;
    } tx(*this);

    // silences, maintenance_windows and runbooks have no foreign key to agents.
    for (const char* sql :
         {"DELETE FROM silences WHERE agent_id=?;", "DELETE FROM maintenance_windows WHERE agent_id=?;",
          "DELETE FROM runbooks WHERE agent_id=?;", "DELETE FROM agents WHERE agent_id=?;"})
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_, sql, -1, &st.s, nullptr), db_, "prepare delete_agent");
        check(sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT), db_, "bind delete_agent");
        check(sqlite3_step(st.s), db_, "step delete_agent");
    }

    // Views keep their agent ids inside config_json: drop the deleted id and
    // rewrite the row. A config that cannot be decoded and mentions the id
    // throws, which rolls the whole delete back (see remove_agent_from_view_config).
    std::vector<std::pair<int64_t, std::string>> rewritten;
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_, "SELECT view_id,config_json FROM views;", -1, &st.s, nullptr), db_,
              "prepare delete_agent views");
        while (step_row(st.s, db_, "step delete_agent views"))
        {
            if (auto updated = remove_agent_from_view_config(text_col(st.s, 1), agent_id))
                rewritten.emplace_back(sqlite3_column_int64(st.s, 0), std::move(*updated));
        }
    }
    for (const auto& [view_id, config_json] : rewritten)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_, "UPDATE views SET config_json=? WHERE view_id=?;", -1, &st.s, nullptr), db_,
              "prepare delete_agent view update");
        check(sqlite3_bind_text(st.s, 1, config_json.c_str(), -1, SQLITE_TRANSIENT), db_,
              "bind delete_agent view update");
        check(sqlite3_bind_int64(st.s, 2, view_id), db_, "bind delete_agent view id");
        check(sqlite3_step(st.s), db_, "step delete_agent view update");
    }

    tx.commit();
}

void SqliteStore::mark_agents_offline_before(int64_t cutoff_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE agents SET connected=0 WHERE approved=1 AND connected=1 AND last_seen>0 "
                             "AND last_seen<? AND maintenance=0;",
                             -1, &st.s, nullptr),
          db_, "prepare mark_agents_offline_before");
    sqlite3_bind_int64(st.s, 1, cutoff_ms);
    check(sqlite3_step(st.s), db_, "step mark_agents_offline_before");
}

void SqliteStore::mark_agent_offline(const std::string& agent_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE agents SET connected=0 WHERE agent_id=?;", -1, &st.s, nullptr), db_,
          "prepare mark_agent_offline");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step mark_agent_offline");
}

void SqliteStore::set_agent_maintenance(const std::string& agent_id, bool maintenance, const std::string& reason,
                                        int64_t until_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE agents SET maintenance=?,maintenance_reason=?,maintenance_until=? WHERE "
                             "agent_id=?;",
                             -1, &st.s, nullptr),
          db_, "prepare set_agent_maintenance");
    sqlite3_bind_int(st.s, 1, maintenance ? 1 : 0);
    sqlite3_bind_text(st.s, 2, reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 3, until_ms);
    sqlite3_bind_text(st.s, 4, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step set_agent_maintenance");
}

void SqliteStore::set_agent_thresholds(const AgentRecord& rec)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             R"(
                             UPDATE agents SET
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
                             WHERE agent_id=?;
                             )",
                             -1, &st.s, nullptr),
          db_, "prepare set_agent_thresholds");
    sqlite3_bind_double(st.s, 1, rec.cpu_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 2, rec.cpu_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 3, rec.cpu_critical_pct_of_avg);
    sqlite3_bind_double(st.s, 4, rec.memory_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 5, rec.memory_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 6, rec.memory_critical_pct_of_avg);
    sqlite3_bind_double(st.s, 7, rec.disk_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 8, rec.disk_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 9, rec.disk_critical_pct_of_avg);
    sqlite3_bind_double(st.s, 10, rec.network_warning_pct_of_avg);
    sqlite3_bind_double(st.s, 11, rec.network_degraded_pct_of_avg);
    sqlite3_bind_double(st.s, 12, rec.network_critical_pct_of_avg);
    sqlite3_bind_text(st.s, 13, rec.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step set_agent_thresholds");
}

void SqliteStore::set_agent_collector_config(const std::string& agent_id, const CollectorConfig& config)
{
    const auto collector_config_json = nlohmann::json(config).dump();
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE agents SET collector_config_json=? WHERE agent_id=?;", -1, &st.s, nullptr),
          db_, "prepare set_agent_collector_config");
    sqlite3_bind_text(st.s, 1, collector_config_json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step set_agent_collector_config");
}

void SqliteStore::touch_agent(const std::string& agent_id, int64_t last_seen_ms, bool connected,
                              const std::string& ip_address)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE agents SET last_seen=?1,connected=?2,"
                             "ip_address=CASE WHEN ?3<>'' THEN ?3 ELSE ip_address END WHERE agent_id=?4;",
                             -1, &st.s, nullptr),
          db_, "prepare touch_agent");
    sqlite3_bind_int64(st.s, 1, last_seen_ms);
    sqlite3_bind_int(st.s, 2, connected ? 1 : 0);
    sqlite3_bind_text(st.s, 3, ip_address.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step touch_agent");
}

namespace
{
    // Updates one integer column of one agent. `sql` is a fixed literal chosen
    // by the caller, never user input.
    void update_agent_int(sqlite3* db, const char* sql, const char* ctx, const std::string& agent_id, int value)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, sql, -1, &st.s, nullptr), db, ctx);
        sqlite3_bind_int(st.s, 1, value);
        sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
        check(sqlite3_step(st.s), db, ctx);
    }
} // namespace

void SqliteStore::set_agent_collection_interval(const std::string& agent_id, int seconds)
{
    update_agent_int(db_, "UPDATE agents SET collection_interval=? WHERE agent_id=?;", "set_agent_collection_interval",
                     agent_id, seconds);
}

void SqliteStore::set_agent_heartbeat_interval(const std::string& agent_id, int seconds)
{
    update_agent_int(db_, "UPDATE agents SET heartbeat_interval=? WHERE agent_id=?;", "set_agent_heartbeat_interval",
                     agent_id, seconds);
}

void SqliteStore::set_agent_process_limit(const std::string& agent_id, int limit)
{
    update_agent_int(db_, "UPDATE agents SET process_limit=? WHERE agent_id=?;", "set_agent_process_limit", agent_id,
                     limit);
}

bool SqliteStore::save_agent_configuration(const std::string& agent_id, const AgentConfigUpdate& update)
{
    sqlite::Transaction tx(db_);
    const auto collector_config_json = nlohmann::json(update.collector_config).dump();
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_,
                                 "UPDATE agents SET collection_interval=?,heartbeat_interval=?,process_limit=?,"
                                 "collector_config_json=?,runbook_markdown=COALESCE(?,runbook_markdown) "
                                 "WHERE agent_id=?;",
                                 -1, &st.s, nullptr),
              db_, "prepare save_agent_configuration");
        sqlite3_bind_int(st.s, 1, update.collection_interval);
        sqlite3_bind_int(st.s, 2, update.heartbeat_interval);
        sqlite3_bind_int(st.s, 3, update.process_limit);
        sqlite3_bind_text(st.s, 4, collector_config_json.c_str(), -1, SQLITE_TRANSIENT);
        if (update.runbook_markdown)
            sqlite3_bind_text(st.s, 5, update.runbook_markdown->c_str(), -1, SQLITE_TRANSIENT);
        else
            sqlite3_bind_null(st.s, 5);
        sqlite3_bind_text(st.s, 6, agent_id.c_str(), -1, SQLITE_TRANSIENT);
        check(sqlite3_step(st.s), db_, "step save_agent_configuration");
    }
    if (sqlite3_changes(db_) == 0)
        return false; // unknown agent: the guard rolls back the empty transaction
    if (update.group_ids)
        replace_agent_groups(agent_id, *update.group_ids);
    tx.commit();
    return true;
}

std::vector<GroupRecord> SqliteStore::list_groups()
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "SELECT group_id,name,built_in FROM groups ORDER BY name;", -1, &st.s, nullptr), db_,
          "prepare list_groups");
    std::vector<GroupRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_group(st.s));
    return out;
}

int64_t SqliteStore::create_group(const std::string& name)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO groups(name) VALUES(?);", -1, &st.s, nullptr), db_,
          "prepare create_group");
    sqlite3_bind_text(st.s, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step create_group");

    Stmt lookup;
    check(sqlite3_prepare_v2(db_, "SELECT group_id FROM groups WHERE name=?;", -1, &lookup.s, nullptr), db_,
          "prepare lookup_group");
    sqlite3_bind_text(lookup.s, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    if (step_row(lookup.s, db_, __func__))
        return sqlite3_column_int64(lookup.s, 0);
    throw std::runtime_error("group lookup failed after insert");
}

std::optional<int64_t> SqliteStore::create_group_if_absent(const std::string& name)
{
    // One statement answers for itself (no sqlite3_changes / last_insert_rowid,
    // which are per connection and could belong to another thread's write):
    // a row is the new id, no row means the name already exists (groups.name is UNIQUE).
    Stmt st;
    check(sqlite3_prepare_v2(db_, "INSERT INTO groups(name) VALUES(?) ON CONFLICT(name) DO NOTHING RETURNING group_id;",
                             -1, &st.s, nullptr),
          db_, "prepare create_group_if_absent");
    check(sqlite3_bind_text(st.s, 1, name.c_str(), -1, SQLITE_TRANSIENT), db_, "bind create_group_if_absent");
    if (!step_row(st.s, db_, "step create_group_if_absent"))
        return std::nullopt;
    const int64_t group_id = sqlite3_column_int64(st.s, 0);
    // Step to completion so the insert is committed and the statement is finished.
    if (step_row(st.s, db_, "finish create_group_if_absent"))
        throw std::runtime_error("create_group_if_absent returned more than one row");
    return group_id;
}

std::vector<int64_t> SqliteStore::get_agent_groups(const std::string& agent_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "SELECT group_id FROM agent_groups WHERE agent_id=? ORDER BY group_id;", -1, &st.s,
                             nullptr),
          db_, "prepare get_agent_groups");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    std::vector<int64_t> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(sqlite3_column_int64(st.s, 0));
    return out;
}

void SqliteStore::replace_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids)
{
    Stmt del;
    check(sqlite3_prepare_v2(db_, "DELETE FROM agent_groups WHERE agent_id=?;", -1, &del.s, nullptr), db_,
          "prepare delete agent groups");
    sqlite3_bind_text(del.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(del.s), db_, "step delete agent groups");
    for (auto group_id : group_ids)
    {
        Stmt ins;
        check(sqlite3_prepare_v2(db_, "INSERT OR IGNORE INTO agent_groups(agent_id,group_id) VALUES(?,?);", -1, &ins.s,
                                 nullptr),
              db_, "prepare insert agent group");
        sqlite3_bind_text(ins.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(ins.s, 2, group_id);
        check(sqlite3_step(ins.s), db_, "step insert agent group");
    }
}

void SqliteStore::set_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids)
{
    sqlite::Transaction tx(db_);
    replace_agent_groups(agent_id, group_ids);
    tx.commit();
}

std::optional<UserRecord> SqliteStore::get_user_by_username(const std::string& username)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT user_id,username,password_hash,role,built_in,disabled FROM users WHERE "
                             "username=?;",
                             -1, &st.s, nullptr),
          db_, "prepare get_user_by_username");
    sqlite3_bind_text(st.s, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    if (step_row(st.s, db_, __func__))
        return row_to_user(st.s);
    return std::nullopt;
}

std::vector<UserRecord> SqliteStore::list_users()
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT user_id,username,password_hash,role,built_in,disabled FROM users ORDER BY "
                             "username;",
                             -1, &st.s, nullptr),
          db_, "prepare list_users");
    std::vector<UserRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_user(st.s));
    return out;
}

int64_t SqliteStore::create_user(const std::string& username, const std::string& password_hash, const std::string& role)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "INSERT INTO users(username,password_hash,role) VALUES(?,?,?);", -1, &st.s, nullptr),
          db_, "prepare create_user");
    sqlite3_bind_text(st.s, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, password_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, role.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step create_user");
    return sqlite3_last_insert_rowid(db_);
}

namespace
{
    // Replaces a user's group rows. The caller owns the transaction.
    void replace_user_groups(sqlite3* db, int64_t user_id, const std::vector<int64_t>& group_ids)
    {
        Stmt del;
        check(sqlite3_prepare_v2(db, "DELETE FROM user_groups WHERE user_id=?;", -1, &del.s, nullptr), db,
              "prepare delete user groups");
        sqlite3_bind_int64(del.s, 1, user_id);
        check(sqlite3_step(del.s), db, "step delete user groups");
        for (auto group_id : group_ids)
        {
            Stmt ins;
            check(sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO user_groups(user_id,group_id) VALUES(?,?);", -1, &ins.s,
                                     nullptr),
                  db, "prepare insert user group");
            sqlite3_bind_int64(ins.s, 1, user_id);
            sqlite3_bind_int64(ins.s, 2, group_id);
            check(sqlite3_step(ins.s), db, "step insert user group");
        }
    }

    // SQL condition that is true when removing or demoting the row would leave
    // no enabled global admin. Embedded in the same statement as the write so
    // the check and the change are one atomic step.
    // The legacy role name 'admin' still counts, for databases that predate the
    // six-role model.
    constexpr const char* WOULD_REMOVE_LAST_ADMIN =
        "(role IN ('global_admin','admin') AND disabled=0 AND "
        "(SELECT COUNT(*) FROM users WHERE role IN ('global_admin','admin') AND disabled=0) <= 1)";

    // True when the user exists, is not built-in, and is the only enabled
    // global admin. Used to tell a refused change from an unknown id.
    bool is_last_global_admin(sqlite3* db, int64_t user_id)
    {
        const auto sql =
            std::string("SELECT 1 FROM users WHERE user_id=? AND built_in=0 AND ") + WOULD_REMOVE_LAST_ADMIN + ";";
        Stmt st;
        check(sqlite3_prepare_v2(db, sql.c_str(), -1, &st.s, nullptr), db, "prepare is_last_global_admin");
        sqlite3_bind_int64(st.s, 1, user_id);
        return sqlite3_step(st.s) == SQLITE_ROW;
    }
} // namespace

void SqliteStore::set_user_groups(int64_t user_id, const std::vector<int64_t>& group_ids)
{
    sqlite::Transaction tx(db_);
    replace_user_groups(db_, user_id, group_ids);
    tx.commit();
}

std::vector<int64_t> SqliteStore::get_user_groups(int64_t user_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "SELECT group_id FROM user_groups WHERE user_id=? ORDER BY group_id;", -1, &st.s,
                             nullptr),
          db_, "prepare get_user_groups");
    sqlite3_bind_int64(st.s, 1, user_id);
    std::vector<int64_t> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(sqlite3_column_int64(st.s, 0));
    return out;
}

namespace
{
    // BEGIN IMMEDIATE ... COMMIT with rollback on any exit that did not commit.
    class ImmediateTransaction
    {
    public:
        explicit ImmediateTransaction(sqlite3* db)
            : db_(db)
        {
            exec("BEGIN IMMEDIATE;", "begin immediate");
            open_ = true;
        }
        ~ImmediateTransaction()
        {
            if (open_)
                sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
        ImmediateTransaction(const ImmediateTransaction&) = delete;
        ImmediateTransaction& operator=(const ImmediateTransaction&) = delete;

        void commit()
        {
            exec("COMMIT;", "commit");
            open_ = false;
        }

    private:
        void exec(const char* sql, const char* ctx)
        {
            char* error = nullptr;
            if (sqlite3_exec(db_, sql, nullptr, nullptr, &error) != SQLITE_OK)
            {
                const std::string message = error ? error : "unknown error";
                sqlite3_free(error);
                throw std::runtime_error(std::string(ctx) + ": " + message);
            }
        }

        sqlite3* db_;
        bool open_ = false;
    };

    struct TargetState
    {
        std::string role;
        std::vector<int64_t> groups;
    };

    // The role and groups of a non-built-in user, or nullopt when the id is
    // unknown or built-in. Called inside the write transaction.
    std::optional<TargetState> read_target(sqlite3* db, int64_t user_id)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, "SELECT role FROM users WHERE user_id=? AND built_in=0;", -1, &st.s, nullptr), db,
              "prepare read_target");
        sqlite3_bind_int64(st.s, 1, user_id);
        if (sqlite3_step(st.s) != SQLITE_ROW)
            return std::nullopt;
        TargetState target;
        target.role = text_col(st.s, 0);
        Stmt groups;
        check(sqlite3_prepare_v2(db, "SELECT group_id FROM user_groups WHERE user_id=? ORDER BY group_id;", -1,
                                 &groups.s, nullptr),
              db, "prepare read_target groups");
        sqlite3_bind_int64(groups.s, 1, user_id);
        while (sqlite3_step(groups.s) == SQLITE_ROW)
            target.groups.push_back(sqlite3_column_int64(groups.s, 0));
        return target;
    }

    // For a restricted actor: opens the write transaction and checks the scope
    // against the target as it is now. Returns 1 to go ahead (always for an
    // unrestricted actor, which keeps the single guarded statement), 0 for an
    // unknown or built-in user, kOutOfScope otherwise.
    int begin_account_change(sqlite3* db, std::optional<ImmediateTransaction>& tx, int64_t user_id,
                             const UserScope& scope)
    {
        if (!scope.restricted)
            return 1;
        tx.emplace(db);
        const auto target = read_target(db, user_id);
        if (!target)
            return 0;
        return within_scope(scope, target->role, target->groups, ScopeKind::Account) ? 1 : kOutOfScope;
    }
} // namespace

namespace
{
    bool user_row_exists(sqlite3* db, int64_t user_id); // defined below, with the session helpers

    // Deletes every session of the user. A plain statement: the caller owns the transaction.
    void delete_user_sessions(sqlite3* db, int64_t user_id)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, "DELETE FROM sessions WHERE user_id=?;", -1, &st.s, nullptr), db,
              "prepare delete_user_sessions");
        sqlite3_bind_int64(st.s, 1, user_id);
        check(sqlite3_step(st.s), db, "step delete_user_sessions");
    }

    // Disables the user as SqliteStore::disable_user documents and, when
    // `revoke_sessions`, deletes the user's sessions in the same transaction
    // (#145). A restricted actor's scope is checked inside the transaction that
    // does the write; an unrestricted one gets a transaction only when there is a
    // revocation to make atomic with the guarded UPDATE.
    int disable_account(sqlite3* db, int64_t user_id, const UserScope& scope, bool revoke_sessions)
    {
        std::optional<ImmediateTransaction> tx;
        if (const auto verdict = begin_account_change(db, tx, user_id, scope); verdict != 1)
            return verdict;
        if (revoke_sessions && !tx)
            tx.emplace(db);
        // The last-admin guard is part of the UPDATE, so it is atomic with the write.
        const auto sql = std::string("UPDATE users SET disabled=1 WHERE user_id=? AND built_in=0 AND NOT ") +
                         WOULD_REMOVE_LAST_ADMIN + ";";
        Stmt st;
        check(sqlite3_prepare_v2(db, sql.c_str(), -1, &st.s, nullptr), db, "prepare disable_user");
        sqlite3_bind_int64(st.s, 1, user_id);
        check(sqlite3_step(st.s), db, "step disable_user");
        // SEC-13/14: report affected rows so the API can reject no-ops.
        const auto changed = sqlite3_changes(db);
        const auto result = changed == 0 && is_last_global_admin(db, user_id) ? kLastGlobalAdmin : changed;
        if (changed > 0 && revoke_sessions)
            delete_user_sessions(db, user_id);
        if (tx)
            tx->commit();
        return result;
    }
} // namespace

int SqliteStore::disable_user(int64_t user_id, const UserScope& scope)
{
    return disable_account(db_, user_id, scope, false);
}

int SqliteStore::enable_user(int64_t user_id, const UserScope& scope)
{
    std::optional<ImmediateTransaction> tx;
    if (const auto verdict = begin_account_change(db_, tx, user_id, scope); verdict != 1)
        return verdict;
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE users SET disabled=0 WHERE user_id=?;", -1, &st.s, nullptr), db_,
          "prepare enable_user");
    sqlite3_bind_int64(st.s, 1, user_id);
    check(sqlite3_step(st.s), db_, "step enable_user");
    const auto changed = sqlite3_changes(db_);
    if (tx)
        tx->commit();
    return changed;
}

int SqliteStore::delete_user(int64_t user_id, const UserScope& scope)
{
    std::optional<ImmediateTransaction> tx;
    if (const auto verdict = begin_account_change(db_, tx, user_id, scope); verdict != 1)
        return verdict;
    const auto sql =
        std::string("DELETE FROM users WHERE user_id=? AND built_in=0 AND NOT ") + WOULD_REMOVE_LAST_ADMIN + ";";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare delete_user");
    sqlite3_bind_int64(st.s, 1, user_id);
    check(sqlite3_step(st.s), db_, "step delete_user");
    const auto changed = sqlite3_changes(db_);
    const auto result = changed == 0 && is_last_global_admin(db_, user_id) ? kLastGlobalAdmin : changed;
    if (tx)
        tx->commit();
    return result;
}

int SqliteStore::update_user_access(int64_t user_id, const std::optional<std::string>& role,
                                    const std::optional<std::vector<int64_t>>& group_ids, const UserScope& scope)
{
    ImmediateTransaction tx(db_);
    // Everything below works on the target as it is now, inside the transaction.
    const auto target = read_target(db_, user_id);
    if (!target)
        return 0;

    const auto plan = plan_access_update(scope, role, group_ids, target->role, target->groups);
    if (plan.verdict != 1)
        return plan.verdict;

    if (plan.role)
    {
        // Demoting is a removal as far as the guard is concerned; keeping an
        // admin role cannot remove the last admin, so only demotions are guarded.
        const bool keeps_admin = keeps_admin_role(*plan.role);
        const auto sql = std::string("UPDATE users SET role=? WHERE user_id=? AND built_in=0") +
                         (keeps_admin ? ";" : std::string(" AND NOT ") + WOULD_REMOVE_LAST_ADMIN + ";");
        Stmt st;
        check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare update_user_access");
        sqlite3_bind_text(st.s, 1, plan.role->c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st.s, 2, user_id);
        check(sqlite3_step(st.s), db_, "step update_user_access");
        if (sqlite3_changes(db_) == 0)
            return is_last_global_admin(db_, user_id) ? kLastGlobalAdmin : 0;
    }
    if (plan.groups)
        replace_user_groups(db_, user_id, *plan.groups);
    tx.commit();
    return 1;
}

void SqliteStore::update_user_password(int64_t user_id, const std::string& password_hash)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE users SET password_hash=? WHERE user_id=?;", -1, &st.s, nullptr), db_,
          "prepare update_user_password");
    sqlite3_bind_text(st.s, 1, password_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, user_id);
    check(sqlite3_step(st.s), db_, "step update_user_password");
}

void SqliteStore::create_session(const SessionRecord& session)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT OR REPLACE INTO sessions(token,user_id,created_at,expires_at) "
                             "VALUES(?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare create_session");
    const auto token_hash = hash_session_token(session.token);
    sqlite3_bind_text(st.s, 1, token_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, session.user_id);
    sqlite3_bind_int64(st.s, 3, session.created_at);
    sqlite3_bind_int64(st.s, 4, session.expires_at);
    check(sqlite3_step(st.s), db_, "step create_session");
}

std::optional<SessionRecord> SqliteStore::get_session(const std::string& token, int64_t now_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT s.token,u.user_id,u.username,u.role,s.created_at,s.expires_at FROM "
                             "sessions s JOIN users u ON s.user_id=u.user_id WHERE s.token=? AND "
                             "s.expires_at>? AND u.disabled=0;",
                             -1, &st.s, nullptr),
          db_, "prepare get_session");
    const auto token_hash = hash_session_token(token);
    sqlite3_bind_text(st.s, 1, token_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, now_ms);
    if (step_row(st.s, db_, __func__))
    {
        // The row holds the hash; the caller's own token goes back out so
        // that passing it to another store call hashes it only once.
        auto session = row_to_session(st.s);
        session.token = token;
        return session;
    }
    return std::nullopt;
}

void SqliteStore::delete_session(const std::string& token)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM sessions WHERE token=?;", -1, &st.s, nullptr), db_,
          "prepare delete_session");
    const auto token_hash = hash_session_token(token);
    sqlite3_bind_text(st.s, 1, token_hash.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step delete_session");
}

int SqliteStore::delete_sessions_for_user(int64_t user_id, const std::string& keep_token)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM sessions WHERE user_id=? AND token<>?;", -1, &st.s, nullptr), db_,
          "prepare delete_sessions_for_user");
    sqlite3_bind_int64(st.s, 1, user_id);
    const auto kept_hash = hash_kept_session_token(keep_token);
    sqlite3_bind_text(st.s, 2, kept_hash.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step delete_sessions_for_user");
    return sqlite3_changes(db_);
}

int SqliteStore::delete_expired_sessions(int64_t now_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM sessions WHERE expires_at<=?;", -1, &st.s, nullptr), db_,
          "prepare delete_expired_sessions");
    sqlite3_bind_int64(st.s, 1, now_ms);
    check(sqlite3_step(st.s), db_, "step delete_expired_sessions");
    return sqlite3_changes(db_);
}

bool SqliteStore::create_session_if_credentials_current(const SessionRecord& session, const std::string& password_hash)
{
    // One statement, so the check and the insert cannot interleave with a
    // password change or disable.
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT OR REPLACE INTO sessions(token,user_id,created_at,expires_at) "
                             "SELECT ?,user_id,?,? FROM users WHERE user_id=? AND password_hash=? AND disabled=0;",
                             -1, &st.s, nullptr),
          db_, "prepare create_session_if_credentials_current");
    const auto token_hash = hash_session_token(session.token);
    sqlite3_bind_text(st.s, 1, token_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, session.created_at);
    sqlite3_bind_int64(st.s, 3, session.expires_at);
    sqlite3_bind_int64(st.s, 4, session.user_id);
    sqlite3_bind_text(st.s, 5, password_hash.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step create_session_if_credentials_current");
    return sqlite3_changes(db_) > 0;
}

std::optional<int> SqliteStore::update_user_password_and_revoke_sessions(int64_t user_id,
                                                                         const std::string& password_hash,
                                                                         const std::string& keep_token)
{
    // The guard rolls back on any exit but commit() and never throws from the
    // destructor, so a failing ROLLBACK cannot mask the error being unwound.
    sqlite::Transaction tx(db_);
    update_user_password(user_id, password_hash);
    // Zero rows changed means the user does not exist (or was deleted a
    // moment ago): nothing to revoke and nothing to report as changed.
    const bool found = sqlite3_changes(db_) > 0;
    const auto revoked = found ? delete_sessions_for_user(user_id, keep_token) : 0;
    tx.commit();
    if (!found)
        return std::nullopt;
    return revoked;
}

namespace
{
    // True when a users row with this id exists. Caller holds a transaction.
    bool user_row_exists(sqlite3* db, int64_t user_id)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, "SELECT 1 FROM users WHERE user_id=?;", -1, &st.s, nullptr), db,
              "prepare user_row_exists");
        sqlite3_bind_int64(st.s, 1, user_id);
        return step_row(st.s, db, __func__);
    }

    // The stored password hash of user_id, or nullopt when there is no such
    // user. Caller holds a transaction.
    std::optional<std::string> stored_password_hash(sqlite3* db, int64_t user_id)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, "SELECT password_hash FROM users WHERE user_id=?;", -1, &st.s, nullptr), db,
              "prepare stored_password_hash");
        sqlite3_bind_int64(st.s, 1, user_id);
        if (!step_row(st.s, db, __func__))
            return std::nullopt;
        return text_col(st.s, 0);
    }

    // True when the session stored as token_hash belongs to user_id and is
    // valid at now_ms (expires_at > now, the test get_session applies).
    bool session_valid_at(sqlite3* db, const std::string& token_hash, int64_t user_id, int64_t now_ms)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, "SELECT 1 FROM sessions WHERE token=? AND user_id=? AND expires_at>?;", -1, &st.s,
                                 nullptr),
              db, "prepare session_valid_at");
        sqlite3_bind_text(st.s, 1, token_hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st.s, 2, user_id);
        sqlite3_bind_int64(st.s, 3, now_ms);
        return step_row(st.s, db, __func__);
    }
} // namespace

PasswordChangeResult SqliteStore::update_user_password_if_current_and_revoke_sessions(int64_t user_id,
                                                                                      const std::string& expected_hash,
                                                                                      const std::string& new_hash,
                                                                                      const std::string& caller_token,
                                                                                      const WallClock& clock)
{
    // BEGIN IMMEDIATE makes this the only writer, so no logout, disable or
    // reset can commit while the transaction is open.
    sqlite::Transaction tx(db_);
    // Read only now: BEGIN IMMEDIATE may have waited (busy timeout) for
    // another writer, and the session must still be valid when the change is
    // made. Time also passes while the statements below run, so expiry is
    // judged again on a fresh reading just before the commit.
    const int64_t now_ms = clock();
    // An empty caller_token hashes to "" and matches no session.
    const auto caller_hash = hash_kept_session_token(caller_token);
    {
        // Every condition is in the one statement, so an admin reset, a
        // disable, a revocation or the expiry of the caller's session cannot
        // slip in between the check and the write. A session is valid while
        // expires_at > now, the same test get_session applies.
        Stmt st;
        check(sqlite3_prepare_v2(db_,
                                 "UPDATE users SET password_hash=? "
                                 "WHERE user_id=? AND password_hash=? AND disabled=0 "
                                 "AND EXISTS (SELECT 1 FROM sessions "
                                 "WHERE sessions.token=? AND sessions.user_id=users.user_id "
                                 "AND sessions.expires_at>?);",
                                 -1, &st.s, nullptr),
              db_, "prepare update_user_password_if_current");
        sqlite3_bind_text(st.s, 1, new_hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st.s, 2, user_id);
        sqlite3_bind_text(st.s, 3, expected_hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st.s, 4, caller_hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st.s, 5, now_ms);
        check(sqlite3_step(st.s), db_, "step update_user_password_if_current");
    }
    if (sqlite3_changes(db_) == 0)
    {
        // Nothing written: the guard rolls back. A changed hash is reported
        // before an ended session, because an admin reset also revokes the
        // caller's session and the conflict is the more useful answer.
        const auto stored = stored_password_hash(db_, user_id);
        if (!stored)
            return {PasswordChangeResult::Status::UserNotFound, 0};
        if (*stored != expected_hash)
            return {PasswordChangeResult::Status::PasswordChanged, 0};
        return {PasswordChangeResult::Status::SessionEnded, 0};
    }
    const auto revoked = delete_sessions_for_user(user_id, caller_token);
    // Final check, after the last statement, as on PostgreSQL: the caller's
    // session must still be valid now. No other writer can remove it inside
    // this transaction, but it can expire. Otherwise the guard rolls back the
    // UPDATE and the DELETE.
    if (!session_valid_at(db_, caller_hash, user_id, clock()))
        return {PasswordChangeResult::Status::SessionEnded, 0};
    tx.commit();
    return {PasswordChangeResult::Status::Changed, revoked};
}

std::optional<int> SqliteStore::enable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope)
{
    // One transaction covers the scope check, the enable and the revocation.
    std::optional<ImmediateTransaction> tx;
    if (const auto verdict = begin_account_change(db_, tx, user_id, scope); verdict != 1)
        return verdict == 0 ? std::nullopt : std::optional<int>(verdict); // kOutOfScope is reported as a value
    if (!tx)
        tx.emplace(db_);
    int changed = 0;
    {
        // Only a disabled user changes, so a retried enable is not a transition.
        Stmt st;
        check(
            sqlite3_prepare_v2(db_, "UPDATE users SET disabled=0 WHERE user_id=? AND disabled<>0;", -1, &st.s, nullptr),
            db_, "prepare enable_user_and_revoke_sessions");
        sqlite3_bind_int64(st.s, 1, user_id);
        check(sqlite3_step(st.s), db_, "step enable_user_and_revoke_sessions");
        changed = sqlite3_changes(db_);
    }
    if (changed > 0)
    {
        const auto revoked = delete_sessions_for_user(user_id);
        tx->commit();
        return revoked;
    }
    if (!user_row_exists(db_, user_id))
        return std::nullopt;
    tx->commit();
    return 0; // already enabled: success, nothing revoked, nothing written
}

int SqliteStore::disable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope)
{
    return disable_account(db_, user_id, scope, true);
}

void SqliteStore::insert_metrics(const MetricsRow& row)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "INSERT INTO metrics(agent_id,timestamp_ms,metrics_cbor) VALUES(?,?,?);", -1, &st.s,
                             nullptr),
          db_, "prepare insert_metrics");
    sqlite3_bind_text(st.s, 1, row.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, row.timestamp_ms);
    sqlite3_bind_blob(st.s, 3, row.metrics_cbor.data(), static_cast<int>(row.metrics_cbor.size()), SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step insert_metrics");
}

std::vector<MetricsRow> SqliteStore::get_metrics(const std::string& agent_id, int limit)
{
    if (limit <= 0)
        return {}; // same on every backend: a non-positive limit returns nothing
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT agent_id,timestamp_ms,metrics_cbor FROM metrics WHERE agent_id=? ORDER BY "
                             "timestamp_ms DESC,id DESC LIMIT ?;",
                             -1, &st.s, nullptr),
          db_, "prepare get_metrics");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 2, limit);
    std::vector<MetricsRow> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_metrics(st.s));
    return out;
}

std::vector<MetricsRow> SqliteStore::get_metrics_in_window(const std::string& agent_id, int64_t since_ms,
                                                           int64_t until_ms, int limit)
{
    if (limit <= 0)
        return {};
    // The newest `limit` rows (a baseline built from stale data is wrong),
    // returned oldest first.
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT agent_id,timestamp_ms,metrics_cbor FROM ("
                             "SELECT id,agent_id,timestamp_ms,metrics_cbor FROM metrics "
                             "WHERE agent_id=? AND timestamp_ms>=? AND timestamp_ms<=? "
                             "ORDER BY timestamp_ms DESC,id DESC LIMIT ?) "
                             "ORDER BY timestamp_ms ASC,id ASC;",
                             -1, &st.s, nullptr),
          db_, "prepare get_metrics_in_window");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, since_ms);
    sqlite3_bind_int64(st.s, 3, until_ms);
    sqlite3_bind_int(st.s, 4, limit);
    std::vector<MetricsRow> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_metrics(st.s));
    return out;
}

std::vector<MetricsRow> SqliteStore::latest_metrics()
{
    const char* sql = R"(
        SELECT m.agent_id, m.timestamp_ms, m.metrics_cbor
        FROM metrics m
        INNER JOIN (
            SELECT agent_id, MAX(timestamp_ms) AS ts FROM metrics GROUP BY agent_id
        ) latest ON m.agent_id = latest.agent_id AND m.timestamp_ms = latest.ts
        -- Equal timestamps: keep only the newest insert, like PostgreSQL.
        WHERE m.id = (SELECT MAX(m2.id) FROM metrics m2
                      WHERE m2.agent_id = m.agent_id AND m2.timestamp_ms = m.timestamp_ms)
        ORDER BY m.agent_id;
    )";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql, -1, &st.s, nullptr), db_, "prepare latest_metrics");
    std::vector<MetricsRow> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_metrics(st.s));
    return out;
}

void SqliteStore::insert_status_history(const StatusHistoryRow& row)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO status_history(agent_id,indicator,old_status,new_status,message,"
                             "created_at) VALUES(?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare insert_status_history");
    sqlite3_bind_text(st.s, 1, row.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, row.indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, row.old_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, row.new_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 5, row.message.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 6, row.created_at);
    check(sqlite3_step(st.s), db_, "step insert_status_history");
}

std::optional<StatusHistoryRow> SqliteStore::latest_status_for_indicator(const std::string& agent_id,
                                                                         const std::string& indicator)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM "
                             "status_history WHERE agent_id=? AND indicator=? ORDER BY created_at DESC,id DESC "
                             "LIMIT 1;",
                             -1, &st.s, nullptr),
          db_, "prepare latest_status_for_indicator");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    if (step_row(st.s, db_, __func__))
        return row_to_status(st.s);
    return std::nullopt;
}

std::vector<StatusHistoryRow> SqliteStore::latest_status_per_indicator(const std::string& agent_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM "
                             "status_history WHERE agent_id=? AND id IN (SELECT MAX(id) FROM status_history "
                             "WHERE agent_id=? GROUP BY indicator);",
                             -1, &st.s, nullptr),
          db_, "prepare latest_status_per_indicator");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    std::vector<StatusHistoryRow> out;
    while (sqlite3_step(st.s) == SQLITE_ROW)
        out.push_back(row_to_status(st.s));
    return out;
}

std::vector<IndicatorStatusRow> SqliteStore::latest_indicator_status_all()
{
    // MAX(id) is the newest row of each (agent, indicator): ids only grow, so no timestamp tie-break is needed.
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT agent_id,indicator,new_status FROM status_history WHERE id IN "
                             "(SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator) "
                             "ORDER BY agent_id, indicator;",
                             -1, &st.s, nullptr),
          db_, "prepare latest_indicator_status_all");
    std::vector<IndicatorStatusRow> out;
    while (step_row(st.s, db_, __func__))
    {
        const auto text = [&](int col) {
            const auto* value = reinterpret_cast<const char*>(sqlite3_column_text(st.s, col));
            return value ? std::string(value) : std::string();
        };
        out.push_back({text(0), text(1), text(2)});
    }
    return out;
}

std::vector<StatusHistoryRow> SqliteStore::list_status_history(const std::string& agent_id, int limit)
{
    if (limit <= 0)
        return {};
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM "
                             "status_history WHERE agent_id=? ORDER BY created_at DESC,id DESC LIMIT ?;",
                             -1, &st.s, nullptr),
          db_, "prepare list_status_history");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 2, limit);
    std::vector<StatusHistoryRow> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_status(st.s));
    return out;
}

std::optional<PendingStatusRecord> SqliteStore::get_pending_status(const std::string& agent_id,
                                                                   const std::string& indicator)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT agent_id,indicator,target_status,count FROM pending_status WHERE agent_id=? AND "
                             "indicator=?;",
                             -1, &st.s, nullptr),
          db_, "prepare get_pending_status");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    if (step_row(st.s, db_, __func__))
        return row_to_pending_status(st.s);
    return std::nullopt;
}

void SqliteStore::set_pending_status(const std::string& agent_id, const std::string& indicator,
                                     const std::string& target_status, int count)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO pending_status(agent_id,indicator,target_status,count) VALUES(?,?,?,?) "
                             "ON CONFLICT(agent_id,indicator) DO UPDATE SET "
                             "target_status=excluded.target_status,count=excluded.count;",
                             -1, &st.s, nullptr),
          db_, "prepare set_pending_status");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, target_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 4, count);
    check(sqlite3_step(st.s), db_, "step set_pending_status");
}

void SqliteStore::clear_pending_status(const std::string& agent_id, const std::string& indicator)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM pending_status WHERE agent_id=? AND indicator=?;", -1, &st.s, nullptr),
          db_, "prepare clear_pending_status");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step clear_pending_status");
}

int64_t SqliteStore::insert_alert(const AlertRecord& alert)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,"
                             "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare insert_alert");
    sqlite3_bind_text(st.s, 1, alert.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, alert.indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, alert.old_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, alert.new_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 5, alert.message.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 6, alert.created_at);
    sqlite3_bind_text(st.s, 7, alert.acknowledged_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 8, alert.acknowledged_at);
    sqlite3_bind_int64(st.s, 9, alert.deleted_at);
    sqlite3_bind_text(st.s, 10, alert.note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 11, alert.escalated_at);
    sqlite3_bind_text(st.s, 12, alert.runbook_url.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step insert_alert");
    return sqlite3_last_insert_rowid(db_);
}

int64_t SqliteStore::insert_heartbeat_alert_if_absent(const AlertRecord& alert)
{
    // One statement, so the existence check and the insert cannot interleave
    // with another writer (or another server node on a shared database).
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,"
                             "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url) "
                             "SELECT ?1,'Heartbeat',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11 "
                             "WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE agent_id=?1 AND indicator='Heartbeat' "
                             "AND deleted_at=0);",
                             -1, &st.s, nullptr),
          db_, "prepare insert_heartbeat_alert_if_absent");
    sqlite3_bind_text(st.s, 1, alert.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, alert.old_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, alert.new_status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, alert.message.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 5, alert.created_at);
    sqlite3_bind_text(st.s, 6, alert.acknowledged_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 7, alert.acknowledged_at);
    sqlite3_bind_int64(st.s, 8, alert.deleted_at);
    sqlite3_bind_text(st.s, 9, alert.note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 10, alert.escalated_at);
    sqlite3_bind_text(st.s, 11, alert.runbook_url.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step insert_heartbeat_alert_if_absent");
    return sqlite3_changes(db_) > 0 ? sqlite3_last_insert_rowid(db_) : 0;
}

std::vector<AlertRecord> SqliteStore::list_alerts(bool include_deleted)
{
    const char* sql =
        include_deleted ? "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,acknowledged_by,"
                          "acknowledged_at,deleted_at,note,escalated_at,runbook_url FROM alerts ORDER BY created_at "
                          "DESC,alert_id DESC;"
                        : "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,acknowledged_by,"
                          "acknowledged_at,deleted_at,note,escalated_at,runbook_url FROM alerts WHERE deleted_at=0 "
                          "ORDER BY created_at "
                          "DESC,alert_id DESC;";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql, -1, &st.s, nullptr), db_, "prepare list_alerts");
    std::vector<AlertRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_alert(st.s));
    return out;
}

std::vector<AlertRecord> SqliteStore::list_unacknowledged_alerts()
{
    Stmt st;
    check(
        sqlite3_prepare_v2(db_,
                           "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,"
                           "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url FROM alerts WHERE "
                           "deleted_at=0 AND acknowledged_at=0 ORDER BY created_at DESC,alert_id DESC;",
                           -1, &st.s, nullptr),
        db_, "prepare list_unacknowledged_alerts");
    std::vector<AlertRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_alert(st.s));
    return out;
}

namespace
{
    // Alert columns plus the agent's runbook, read by row_to_alert.
    constexpr const char* ALERT_JOIN_SELECT =
        "SELECT a.alert_id,a.agent_id,a.indicator,a.old_status,a.new_status,a.message,a.created_at,"
        "a.acknowledged_by,a.acknowledged_at,a.deleted_at,a.note,a.escalated_at,a.runbook_url,"
        "COALESCE(g.runbook_markdown,'') FROM alerts a LEFT JOIN agents g ON g.agent_id=a.agent_id";
} // namespace

std::vector<AlertRecord> SqliteStore::query_alerts(const AlertQuery& query)
{
    std::string sql = ALERT_JOIN_SELECT;
    sql += " WHERE 1=1";
    if (!query.include_deleted)
        sql += " AND a.deleted_at=0";
    if (query.unacknowledged_only)
        sql += " AND a.acknowledged_at=0";
    if (query.visible_to_user_id > 0)
        sql += " AND a.agent_id IN (SELECT ag.agent_id FROM agent_groups ag JOIN user_groups ug ON "
               "ug.group_id=ag.group_id WHERE ug.user_id=?)";
    if (!query.alert_ids.empty())
    {
        sql += " AND a.alert_id IN (?";
        for (std::size_t i = 1; i < query.alert_ids.size(); ++i)
            sql += ",?";
        sql += ")";
    }
    if (query.before)
        sql += " AND (a.created_at,a.alert_id) < (?,?)";
    sql += " ORDER BY a.created_at DESC,a.alert_id DESC";
    // SQLite needs a LIMIT before OFFSET; -1 means unlimited.
    if (query.limit > 0 || query.offset > 0)
        sql += " LIMIT ? OFFSET ?";
    sql += ";";

    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare query_alerts");
    int bind = 1;
    if (query.visible_to_user_id > 0)
        sqlite3_bind_int64(st.s, bind++, query.visible_to_user_id);
    for (const auto id : query.alert_ids)
        sqlite3_bind_int64(st.s, bind++, id);
    if (query.before)
    {
        sqlite3_bind_int64(st.s, bind++, query.before->created_at);
        sqlite3_bind_int64(st.s, bind++, query.before->alert_id);
    }
    if (query.limit > 0 || query.offset > 0)
    {
        sqlite3_bind_int64(st.s, bind++, query.limit > 0 ? query.limit : -1);
        sqlite3_bind_int64(st.s, bind++, query.offset);
    }
    std::vector<AlertRecord> out;
    while (step_row(st.s, db_, "step query_alerts"))
        out.push_back(row_to_alert(st.s));
    return out;
}

std::optional<AlertRecord> SqliteStore::get_alert(int64_t alert_id)
{
    const std::string sql = std::string(ALERT_JOIN_SELECT) + " WHERE a.alert_id=?;";
    Stmt st;
    check(sqlite3_prepare_v2(db_, sql.c_str(), -1, &st.s, nullptr), db_, "prepare get_alert");
    sqlite3_bind_int64(st.s, 1, alert_id);
    if (step_row(st.s, db_, "step get_alert"))
        return row_to_alert(st.s);
    return std::nullopt;
}

void SqliteStore::acknowledge_alert(int64_t alert_id, const std::string& username, int64_t acknowledged_at,
                                    const std::string& note)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE alerts SET acknowledged_by=?,acknowledged_at=?,note=? WHERE alert_id=? AND "
                             "deleted_at=0;",
                             -1, &st.s, nullptr),
          db_, "prepare acknowledge_alert");
    sqlite3_bind_text(st.s, 1, username.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, acknowledged_at);
    sqlite3_bind_text(st.s, 3, note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 4, alert_id);
    check(sqlite3_step(st.s), db_, "step acknowledge_alert");
}

void SqliteStore::bulk_acknowledge_alerts(const std::vector<int64_t>& alert_ids, const std::string& username,
                                          int64_t acknowledged_at, const std::string& note)
{
    // All or nothing: a failure part-way must not leave half the alerts changed.
    sqlite::Transaction tx(db_);
    for (const auto id : alert_ids)
        acknowledge_alert(id, username, acknowledged_at, note);
    tx.commit();
}

void SqliteStore::bulk_soft_delete_alerts(const std::vector<int64_t>& alert_ids, int64_t deleted_at)
{
    sqlite::Transaction tx(db_);
    for (const auto id : alert_ids)
        soft_delete_alert(id, deleted_at);
    tx.commit();
}

void SqliteStore::soft_delete_alert(int64_t alert_id, int64_t deleted_at)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE alerts SET deleted_at=? WHERE alert_id=?;", -1, &st.s, nullptr), db_,
          "prepare soft_delete_alert");
    sqlite3_bind_int64(st.s, 1, deleted_at);
    sqlite3_bind_int64(st.s, 2, alert_id);
    check(sqlite3_step(st.s), db_, "step soft_delete_alert");
}

void SqliteStore::clear_active_alerts_for_agent(const std::string& agent_id, int64_t cleared_at)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE alerts SET acknowledged_by='maintenance',acknowledged_at=? WHERE agent_id=? "
                             "AND acknowledged_at=0 AND deleted_at=0;",
                             -1, &st.s, nullptr),
          db_, "prepare clear_active_alerts_for_agent");
    sqlite3_bind_int64(st.s, 1, cleared_at);
    sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step clear_active_alerts_for_agent");
}

void SqliteStore::set_agent_description(const std::string& agent_id, const std::string& description)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE agents SET description=? WHERE agent_id=?;", -1, &st.s, nullptr), db_,
          "prepare set_agent_description");
    sqlite3_bind_text(st.s, 1, description.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step set_agent_description");
}

void SqliteStore::set_agent_runbook(const std::string& agent_id, const std::string& markdown)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE agents SET runbook_markdown=? WHERE agent_id=?;", -1, &st.s, nullptr), db_,
          "prepare set_agent_runbook");
    sqlite3_bind_text(st.s, 1, markdown.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step set_agent_runbook");
}

std::vector<std::string> SqliteStore::get_offline_unalerted_agent_ids()
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT a.agent_id FROM agents a WHERE a.approved=1 AND a.connected=0 "
                             "AND a.maintenance=0 AND a.last_seen>0 "
                             "AND NOT EXISTS ("
                             "  SELECT 1 FROM alerts al WHERE al.agent_id=a.agent_id "
                             "  AND al.indicator='Heartbeat' AND al.deleted_at=0"
                             ");",
                             -1, &st.s, nullptr),
          db_, "prepare get_offline_unalerted_agent_ids");
    std::vector<std::string> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(text_col(st.s, 0));
    return out;
}

bool SqliteStore::has_open_alert(const std::string& agent_id, const std::string& indicator,
                                 const std::string& new_status)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT 1 FROM alerts WHERE agent_id=? AND indicator=? AND new_status=? "
                             "AND deleted_at=0 AND acknowledged_at=0 LIMIT 1;",
                             -1, &st.s, nullptr),
          db_, "prepare has_open_alert");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, new_status.c_str(), -1, SQLITE_TRANSIENT);
    // step_row throws on SQLITE_BUSY or any other error, so a failed read never
    // looks like "no open alert" and lets the pipeline insert a duplicate.
    return step_row(st.s, db_, __func__);
}

void SqliteStore::archive_heartbeat_alerts_for_agent(const std::string& agent_id, int64_t deleted_at)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE alerts SET deleted_at=? WHERE agent_id=? AND indicator='Heartbeat' "
                             "AND deleted_at=0;",
                             -1, &st.s, nullptr),
          db_, "prepare archive_heartbeat_alerts_for_agent");
    sqlite3_bind_int64(st.s, 1, deleted_at);
    sqlite3_bind_text(st.s, 2, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step archive_heartbeat_alerts_for_agent");
}

void SqliteStore::escalate_old_alerts(int64_t cutoff_ms, int64_t now_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "UPDATE alerts SET escalated_at=? WHERE deleted_at=0 AND acknowledged_at=0 AND "
                             "escalated_at=0 AND created_at<?;",
                             -1, &st.s, nullptr),
          db_, "prepare escalate_old_alerts");
    sqlite3_bind_int64(st.s, 1, now_ms);
    sqlite3_bind_int64(st.s, 2, cutoff_ms);
    check(sqlite3_step(st.s), db_, "step escalate_old_alerts");
}

int64_t SqliteStore::count_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT COUNT(*) FROM metrics WHERE agent_id=? AND timestamp_ms>=? AND timestamp_ms<=?;",
                             -1, &st.s, nullptr),
          db_, "prepare count_metrics_in_window");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, since_ms);
    sqlite3_bind_int64(st.s, 3, until_ms);
    if (step_row(st.s, db_, __func__))
        return sqlite3_column_int64(st.s, 0);
    return 0;
}

int64_t SqliteStore::create_maintenance_window(const MaintenanceWindowRecord& rec)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO maintenance_windows(agent_id,start_ms,end_ms,reason,created_by,created_at) "
                             "VALUES(?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare create_maintenance_window");
    sqlite3_bind_text(st.s, 1, rec.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, rec.start_ms);
    sqlite3_bind_int64(st.s, 3, rec.end_ms);
    sqlite3_bind_text(st.s, 4, rec.reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 5, rec.created_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 6, rec.created_at);
    check(sqlite3_step(st.s), db_, "step create_maintenance_window");
    return sqlite3_last_insert_rowid(db_);
}

std::vector<MaintenanceWindowRecord> SqliteStore::list_maintenance_windows()
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at FROM "
                             "maintenance_windows ORDER BY start_ms DESC,window_id DESC;",
                             -1, &st.s, nullptr),
          db_, "prepare list_maintenance_windows");
    std::vector<MaintenanceWindowRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_maintenance_window(st.s));
    return out;
}

void SqliteStore::delete_maintenance_window(int64_t window_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM maintenance_windows WHERE window_id=?;", -1, &st.s, nullptr), db_,
          "prepare delete_maintenance_window");
    sqlite3_bind_int64(st.s, 1, window_id);
    check(sqlite3_step(st.s), db_, "step delete_maintenance_window");
}

std::vector<MaintenanceWindowRecord> SqliteStore::active_maintenance_windows(int64_t now_ms)
{
    Stmt st;
    check(
        sqlite3_prepare_v2(db_,
                           "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at FROM "
                           "maintenance_windows WHERE start_ms<=? AND end_ms>? ORDER BY start_ms DESC,window_id DESC;",
                           -1, &st.s, nullptr),
        db_, "prepare active_maintenance_windows");
    sqlite3_bind_int64(st.s, 1, now_ms);
    sqlite3_bind_int64(st.s, 2, now_ms);
    std::vector<MaintenanceWindowRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_maintenance_window(st.s));
    return out;
}

std::string SqliteStore::get_setting(const std::string& key, const std::string& fallback)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "SELECT value FROM server_settings WHERE key=?;", -1, &st.s, nullptr), db_,
          "prepare get_setting");
    sqlite3_bind_text(st.s, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    if (step_row(st.s, db_, __func__))
        return text_col(st.s, 0);
    return fallback;
}

void SqliteStore::set_setting(const std::string& key, const std::string& value)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO server_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET "
                             "value=excluded.value;",
                             -1, &st.s, nullptr),
          db_, "prepare set_setting");
    sqlite3_bind_text(st.s, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, value.c_str(), -1, SQLITE_TRANSIENT);
    check(sqlite3_step(st.s), db_, "step set_setting");
}

namespace
{
    SilenceRecord row_to_silence(sqlite3_stmt* s)
    {
        SilenceRecord r;
        r.silence_id = sqlite3_column_int64(s, 0);
        r.agent_id = text_col(s, 1);
        r.indicator = text_col(s, 2);
        r.reason = text_col(s, 3);
        r.until_ms = sqlite3_column_int64(s, 4);
        r.created_by = text_col(s, 5);
        r.created_at = sqlite3_column_int64(s, 6);
        return r;
    }
} // namespace

int64_t SqliteStore::create_silence(const SilenceRecord& rec)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO silences(agent_id,indicator,reason,until_ms,created_by,created_at) "
                             "VALUES(?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare create_silence");
    sqlite3_bind_text(st.s, 1, rec.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, rec.indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, rec.reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 4, rec.until_ms);
    sqlite3_bind_text(st.s, 5, rec.created_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 6, rec.created_at);
    check(sqlite3_step(st.s), db_, "step create_silence");
    return sqlite3_last_insert_rowid(db_);
}

std::vector<SilenceRecord> SqliteStore::list_silences()
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT silence_id,agent_id,indicator,reason,until_ms,created_by,created_at "
                             "FROM silences ORDER BY created_at DESC,silence_id DESC;",
                             -1, &st.s, nullptr),
          db_, "prepare list_silences");
    std::vector<SilenceRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_silence(st.s));
    return out;
}

void SqliteStore::delete_silence(int64_t silence_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM silences WHERE silence_id=?;", -1, &st.s, nullptr), db_,
          "prepare delete_silence");
    sqlite3_bind_int64(st.s, 1, silence_id);
    check(sqlite3_step(st.s), db_, "step delete_silence");
}

bool SqliteStore::is_silenced(const std::string& agent_id, const std::string& indicator, int64_t now_ms)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT 1 FROM silences "
                             "WHERE (agent_id='*' OR agent_id=?) "
                             "  AND (indicator='*' OR indicator=?) "
                             "  AND until_ms > ? LIMIT 1;",
                             -1, &st.s, nullptr),
          db_, "prepare is_silenced");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 3, now_ms);
    return step_row(st.s, db_, __func__);
}

void SqliteStore::prune_metrics_before(int64_t cutoff_ms)
{
    // Batches keep each statement (and the WAL it writes) bounded on a large table.
    for (;;)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db_,
                                 "DELETE FROM metrics WHERE id IN "
                                 "(SELECT id FROM metrics WHERE timestamp_ms < ? LIMIT ?);",
                                 -1, &st.s, nullptr),
              db_, "prepare prune_metrics_before");
        sqlite3_bind_int64(st.s, 1, cutoff_ms);
        sqlite3_bind_int(st.s, 2, kPruneBatchRows);
        check(sqlite3_step(st.s), db_, "step prune_metrics_before");
        if (sqlite3_changes(db_) < kPruneBatchRows)
            return;
    }
}

namespace
{
    // Runs a DELETE that takes one integer parameter (the cutoff).
    void delete_with_cutoff(sqlite3* db, const char* sql, int64_t cutoff_ms, const char* what)
    {
        Stmt st;
        check(sqlite3_prepare_v2(db, sql, -1, &st.s, nullptr), db, what);
        sqlite3_bind_int64(st.s, 1, cutoff_ms);
        check(sqlite3_step(st.s), db, what);
    }
} // namespace

void SqliteStore::prune_status_history_before(int64_t cutoff_ms)
{
    // The newest row per indicator is the indicator's current state: keep it.
    delete_with_cutoff(db_,
                       "DELETE FROM status_history WHERE created_at < ? AND id NOT IN "
                       "(SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator);",
                       cutoff_ms, "prune_status_history_before");
}

void SqliteStore::prune_alerts_before(int64_t cutoff_ms)
{
    // Open alerts (not acknowledged, not soft-deleted) are never pruned.
    delete_with_cutoff(db_, "DELETE FROM alerts WHERE created_at < ? AND (acknowledged_at > 0 OR deleted_at > 0);",
                       cutoff_ms, "prune_alerts_before");
}

void SqliteStore::prune_log_matches_before(int64_t cutoff_ms)
{
    delete_with_cutoff(db_, "DELETE FROM log_matches WHERE created_at < ?;", cutoff_ms, "prune_log_matches_before");
}

void SqliteStore::prune_silences_before(int64_t cutoff_ms)
{
    delete_with_cutoff(db_, "DELETE FROM silences WHERE until_ms < ?;", cutoff_ms, "prune_silences_before");
}

void SqliteStore::prune_maintenance_windows_before(int64_t cutoff_ms)
{
    delete_with_cutoff(db_, "DELETE FROM maintenance_windows WHERE end_ms < ?;", cutoff_ms,
                       "prune_maintenance_windows_before");
}

void SqliteStore::insert_log_match(const LogMatchRecord& rec)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO log_matches(agent_id,indicator_name,path,matched_line,severity,created_at) "
                             "VALUES(?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare insert_log_match");
    sqlite3_bind_text(st.s, 1, rec.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, rec.indicator_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, rec.path.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, rec.matched_line.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 5, rec.severity.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 6, rec.created_at);
    check(sqlite3_step(st.s), db_, "step insert_log_match");
}

std::vector<LogMatchRecord> SqliteStore::list_log_matches(const std::string& agent_id, int limit)
{
    if (limit <= 0)
        return {};
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT match_id,agent_id,indicator_name,path,matched_line,severity,created_at "
                             "FROM log_matches WHERE agent_id=? ORDER BY created_at DESC,match_id DESC LIMIT ?;",
                             -1, &st.s, nullptr),
          db_, "prepare list_log_matches");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 2, limit);
    std::vector<LogMatchRecord> out;
    while (step_row(st.s, db_, __func__))
    {
        LogMatchRecord r;
        r.match_id = sqlite3_column_int64(st.s, 0);
        r.agent_id = text_col(st.s, 1);
        r.indicator_name = text_col(st.s, 2);
        r.path = text_col(st.s, 3);
        r.matched_line = text_col(st.s, 4);
        r.severity = text_col(st.s, 5);
        r.created_at = sqlite3_column_int64(st.s, 6);
        out.push_back(std::move(r));
    }
    return out;
}

// ── Views ─────────────────────────────────────────────────────────────────────

namespace
{
    nlohmann::json view_to_config_json(const ViewRecord& rec)
    {
        nlohmann::json j;
        j["agent_ids"] = rec.agent_ids;
        j["group_id"] = rec.group_id;
        return j;
    }

    ViewRecord row_to_view(sqlite3_stmt* s)
    {
        ViewRecord r;
        r.view_id = sqlite3_column_int64(s, 0);
        r.name = text_col(s, 1);
        r.owner_user_id = sqlite3_column_int64(s, 2);
        r.owner_username = text_col(s, 3);
        r.is_public = sqlite3_column_int(s, 4) != 0;
        r.group_id = sqlite3_column_int64(s, 5);
        r.created_at = sqlite3_column_int64(s, 6);
        try
        {
            const auto cfg = nlohmann::json::parse(text_col(s, 7));
            if (cfg.contains("agent_ids") && cfg["agent_ids"].is_array())
                r.agent_ids = cfg["agent_ids"].get<std::vector<std::string>>();
            if (r.group_id == 0 && cfg.contains("group_id"))
                r.group_id = cfg["group_id"].get<int64_t>();
        }
        catch (...)
        {
        }
        return r;
    }
} // namespace

int64_t SqliteStore::create_view(const ViewRecord& rec)
{
    const auto cfg = view_to_config_json(rec).dump();
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO views(name,owner_user_id,is_public,group_id,config_json,created_at) "
                             "VALUES(?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare create_view");
    sqlite3_bind_text(st.s, 1, rec.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, rec.owner_user_id);
    sqlite3_bind_int(st.s, 3, rec.is_public ? 1 : 0);
    sqlite3_bind_int64(st.s, 4, rec.group_id);
    sqlite3_bind_text(st.s, 5, cfg.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 6, rec.created_at);
    check(sqlite3_step(st.s), db_, "step create_view");
    return sqlite3_last_insert_rowid(db_);
}

std::optional<ViewRecord> SqliteStore::get_view(int64_t view_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.username,''),v.is_public,"
                             "v.group_id,v.created_at,v.config_json "
                             "FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id "
                             "WHERE v.view_id=?;",
                             -1, &st.s, nullptr),
          db_, "prepare get_view");
    sqlite3_bind_int64(st.s, 1, view_id);
    if (!step_row(st.s, db_, __func__))
        return std::nullopt;
    return row_to_view(st.s);
}

std::vector<ViewRecord> SqliteStore::list_views(int64_t user_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.username,''),v.is_public,"
                             "v.group_id,v.created_at,v.config_json "
                             "FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id "
                             "WHERE ? <= 0 OR v.owner_user_id=? OR v.is_public=1 OR EXISTS ("
                             "SELECT 1 FROM user_groups ug WHERE ug.user_id=? AND ug.group_id=v.group_id) "
                             "ORDER BY v.created_at ASC,v.view_id ASC;",
                             -1, &st.s, nullptr),
          db_, "prepare list_views");
    sqlite3_bind_int64(st.s, 1, user_id);
    sqlite3_bind_int64(st.s, 2, user_id);
    sqlite3_bind_int64(st.s, 3, user_id);
    std::vector<ViewRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_view(st.s));
    return out;
}

void SqliteStore::update_view(const ViewRecord& rec)
{
    const auto cfg = view_to_config_json(rec).dump();
    Stmt st;
    check(sqlite3_prepare_v2(db_, "UPDATE views SET name=?,is_public=?,group_id=?,config_json=? WHERE view_id=?;", -1,
                             &st.s, nullptr),
          db_, "prepare update_view");
    sqlite3_bind_text(st.s, 1, rec.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 2, rec.is_public ? 1 : 0);
    sqlite3_bind_int64(st.s, 3, rec.group_id);
    sqlite3_bind_text(st.s, 4, cfg.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 5, rec.view_id);
    check(sqlite3_step(st.s), db_, "step update_view");
}

void SqliteStore::delete_view(int64_t view_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM views WHERE view_id=?;", -1, &st.s, nullptr), db_,
          "prepare delete_view");
    sqlite3_bind_int64(st.s, 1, view_id);
    check(sqlite3_step(st.s), db_, "step delete_view");
}

// ── Runbooks ──────────────────────────────────────────────────────────────────

namespace
{
    RunbookRecord row_to_runbook(sqlite3_stmt* s)
    {
        RunbookRecord r;
        r.runbook_id = sqlite3_column_int64(s, 0);
        r.agent_id = text_col(s, 1);
        r.indicator = text_col(s, 2);
        r.status = text_col(s, 3);
        r.url = text_col(s, 4);
        r.markdown = text_col(s, 5);
        r.notes = text_col(s, 6);
        r.created_by = text_col(s, 7);
        r.created_at = sqlite3_column_int64(s, 8);
        return r;
    }
} // namespace

int64_t SqliteStore::create_runbook(const RunbookRecord& rec)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "INSERT INTO runbooks(agent_id,indicator,status,url,markdown,notes,created_by,created_at) "
                             "VALUES(?,?,?,?,?,?,?,?);",
                             -1, &st.s, nullptr),
          db_, "prepare create_runbook");
    sqlite3_bind_text(st.s, 1, rec.agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, rec.indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, rec.status.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, rec.url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 5, rec.markdown.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 6, rec.notes.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 7, rec.created_by.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 8, rec.created_at);
    check(sqlite3_step(st.s), db_, "step create_runbook");
    return sqlite3_last_insert_rowid(db_);
}

std::vector<RunbookRecord> SqliteStore::list_runbooks()
{
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at "
                             "FROM runbooks ORDER BY created_at ASC,runbook_id ASC;",
                             -1, &st.s, nullptr),
          db_, "prepare list_runbooks");
    std::vector<RunbookRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_runbook(st.s));
    return out;
}

void SqliteStore::delete_runbook(int64_t runbook_id)
{
    Stmt st;
    check(sqlite3_prepare_v2(db_, "DELETE FROM runbooks WHERE runbook_id=?;", -1, &st.s, nullptr), db_,
          "prepare delete_runbook");
    sqlite3_bind_int64(st.s, 1, runbook_id);
    check(sqlite3_step(st.s), db_, "step delete_runbook");
}

std::vector<RunbookRecord> SqliteStore::get_runbook_candidates(const std::string& agent_id,
                                                               const std::string& indicator, const std::string& status)
{
    // SEC-11: only this agent's runbooks or generic ones (agent_id='') may be
    // attached, so an alert never carries another agent's runbook URL. An
    // agent's own runbook beats a generic one (#53); within each, the exact
    // indicator beats its kind ("disk" for "disk:/"), which beats '*'; then the
    // newest wins. The kind only counts when it is a built-in kind, so a custom
    // "Auth" runbook never matches "Auth:Failure". When there is no kind to
    // match, the exact indicator is bound again (a harmless duplicate).
    const auto kind = indicators::kind_of(indicator);
    const auto kind_param = indicators::is_known_kind(kind) ? kind : indicator;
    Stmt st;
    check(sqlite3_prepare_v2(db_,
                             "SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at "
                             "FROM runbooks "
                             "WHERE (agent_id=?1 OR agent_id='') AND (indicator=?2 OR indicator=?3 OR indicator='*') "
                             "AND status=?4 "
                             "ORDER BY CASE WHEN agent_id='' THEN 1 ELSE 0 END, "
                             "CASE WHEN indicator=?2 THEN 0 WHEN indicator=?3 THEN 1 ELSE 2 END, runbook_id DESC;",
                             -1, &st.s, nullptr),
          db_, "prepare get_runbook_candidates");
    sqlite3_bind_text(st.s, 1, agent_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, indicator.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, kind_param.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, status.c_str(), -1, SQLITE_TRANSIENT);
    std::vector<RunbookRecord> out;
    while (step_row(st.s, db_, __func__))
        out.push_back(row_to_runbook(st.s));
    return out;
}

std::optional<RunbookRecord> SqliteStore::get_runbook(const std::string& agent_id, const std::string& indicator,
                                                      const std::string& status)
{
    auto candidates = get_runbook_candidates(agent_id, indicator, status);
    if (candidates.empty())
        return std::nullopt;
    return std::move(candidates.front());
}

// The returned store is safe to share between threads (see SynchronizedStore).
std::unique_ptr<Store> make_store(const std::string& db_type, const std::string& db_path_or_dsn)
{
    // The PostgreSQL target is a DSN that may carry a password: never log it raw.
    const auto logged_target = db_type == "postgres" ? redact_dsn(db_path_or_dsn) : db_path_or_dsn;
    LOGF_DEBUG("Creating store db_type=%s target=%s", db_type.c_str(), logged_target.c_str());
    if (db_type == "sqlite")
        return std::make_unique<SynchronizedStore>(std::make_unique<SqliteStore>(db_path_or_dsn));
#ifdef HAVE_LIBPQ
    if (db_type == "postgres")
        return std::make_unique<SynchronizedStore>(std::make_unique<PostgresStore>(db_path_or_dsn));
#endif
    throw std::runtime_error("Unsupported db_type: " + db_type + " (compile with postgres support)");
}

} // namespace thewatcher::server
