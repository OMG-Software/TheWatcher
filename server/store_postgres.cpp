#ifdef HAVE_LIBPQ

#include "store_postgres.hpp"

#include "common/SingleLog.hpp"
#include "dsn_redaction.hpp"
#include "indicators.hpp"
#include "session_token.hpp"
#include "view_config.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include <sodium.h>

namespace thewatcher::server
{

// ── libpq helpers ─────────────────────────────────────────────────────────────

namespace
{
    // RAII wrapper for PGresult.
    struct Res
    {
        PGresult* r = nullptr;
        explicit Res(PGresult* p)
            : r(p)
        {
        }
        ~Res()
        {
            if (r)
                PQclear(r);
        }
        Res(const Res&) = delete;
        Res& operator=(const Res&) = delete;
        PGresult* operator->()
        {
            return r;
        }
    };

    void check_res(PGresult* res, const char* ctx)
    {
        const auto status = PQresultStatus(res);
        if (status != PGRES_COMMAND_OK && status != PGRES_TUPLES_OK)
        {
            // Do NOT call PQclear here — the caller wraps res in a Res RAII
            // guard whose destructor will free it during stack unwinding.
            // Calling PQclear here would cause a double-free.
            const auto message = std::string(ctx) + ": " + PQresultErrorMessage(res);
            // SQLSTATE 23505 is unique_violation.
            const char* sqlstate = PQresultErrorField(res, PG_DIAG_SQLSTATE);
            if (sqlstate != nullptr && std::string_view(sqlstate) == "23505")
                throw UniqueViolation(message);
            throw std::runtime_error(message);
        }
    }

    std::string col(PGresult* r, int row, int col_idx)
    {
        if (PQgetisnull(r, row, col_idx))
            return {};
        return PQgetvalue(r, row, col_idx);
    }

    int64_t col_int64(PGresult* r, int row, int col_idx)
    {
        if (PQgetisnull(r, row, col_idx))
            return 0;
        return std::stoll(PQgetvalue(r, row, col_idx));
    }

    int col_int(PGresult* r, int row, int col_idx)
    {
        if (PQgetisnull(r, row, col_idx))
            return 0;
        return std::stoi(PQgetvalue(r, row, col_idx));
    }

    double col_double(PGresult* r, int row, int col_idx)
    {
        if (PQgetisnull(r, row, col_idx))
            return 0.0;
        return std::stod(PQgetvalue(r, row, col_idx));
    }

    bool col_bool(PGresult* r, int row, int col_idx)
    {
        if (PQgetisnull(r, row, col_idx))
            return false;
        const char* v = PQgetvalue(r, row, col_idx);
        return v[0] == 't' || v[0] == '1';
    }

    // Decode hex BYTEA (\xABCD…) from text mode.
    std::vector<uint8_t> col_bytea(PGresult* r, int row, int col_idx)
    {
        if (PQgetisnull(r, row, col_idx))
            return {};
        const char* val = PQgetvalue(r, row, col_idx);
        // libpq text-mode BYTEA returns \x<hex> in PostgreSQL 9.0+
        if (val[0] == '\\' && val[1] == 'x')
        {
            val += 2;
            size_t hex_len = strlen(val);
            std::vector<uint8_t> out(hex_len / 2);
            for (size_t i = 0; i < out.size(); ++i)
            {
                unsigned int byte = 0;
                sscanf(val + 2 * i, "%02x", &byte);
                out[i] = static_cast<uint8_t>(byte);
            }
            return out;
        }
        // fallback: treat as raw bytes
        const auto* p = reinterpret_cast<const uint8_t*>(val);
        return std::vector<uint8_t>(p, p + strlen(val));
    }

    // Encode bytes to \x<hex> for BYTEA parameter.
    std::string to_bytea_hex(const std::vector<uint8_t>& data)
    {
        std::string out;
        out.reserve(2 + data.size() * 2);
        out = "\\x";
        static constexpr char HEX[] = "0123456789abcdef";
        for (uint8_t b : data)
        {
            out.push_back(HEX[b >> 4]);
            out.push_back(HEX[b & 0xF]);
        }
        return out;
    }

    std::string s(int64_t v)
    {
        return std::to_string(v);
    }
    std::string s(int v)
    {
        return std::to_string(v);
    }
    std::string s(double v)
    {
        // Use enough precision to survive a round-trip.
        char buf[64];
        snprintf(buf, sizeof(buf), "%.17g", v);
        return buf;
    }
    std::string s(bool v)
    {
        return v ? "true" : "false";
    }

    AgentRecord row_to_agent(PGresult* r, int row)
    {
        AgentRecord a;
        a.agent_id = col(r, row, 0);
        a.hostname = col(r, row, 1);
        a.platform = col(r, row, 2);
        a.curve_public_key_z85 = col(r, row, 3);
        a.approved = col_bool(r, row, 4);
        a.rejected = col_bool(r, row, 5);
        a.connected = col_bool(r, row, 6);
        a.maintenance = col_bool(r, row, 7);
        a.maintenance_reason = col(r, row, 8);
        a.maintenance_until = col_int64(r, row, 9);
        a.collection_interval = col_int(r, row, 10);
        a.process_limit = col_int(r, row, 11);
        a.first_seen = col_int64(r, row, 12);
        a.last_seen = col_int64(r, row, 13);
        a.cpu_warning_pct_of_avg = col_double(r, row, 14);
        a.cpu_degraded_pct_of_avg = col_double(r, row, 15);
        a.cpu_critical_pct_of_avg = col_double(r, row, 16);
        a.memory_warning_pct_of_avg = col_double(r, row, 17);
        a.memory_degraded_pct_of_avg = col_double(r, row, 18);
        a.memory_critical_pct_of_avg = col_double(r, row, 19);
        a.disk_warning_pct_of_avg = col_double(r, row, 20);
        a.disk_degraded_pct_of_avg = col_double(r, row, 21);
        a.disk_critical_pct_of_avg = col_double(r, row, 22);
        a.network_warning_pct_of_avg = col_double(r, row, 23);
        a.network_degraded_pct_of_avg = col_double(r, row, 24);
        a.network_critical_pct_of_avg = col_double(r, row, 25);
        const auto cfg_json = col(r, row, 26);
        if (!cfg_json.empty())
        {
            try
            {
                a.collector_config = nlohmann::json::parse(cfg_json).get<CollectorConfig>();
            }
            catch (...)
            {
                a.collector_config = default_collector_config();
            }
        }
        a.description = col(r, row, 27);
        a.heartbeat_interval = col_int(r, row, 28);
        a.runbook_markdown = col(r, row, 29);
        a.ip_address = col(r, row, 30);
        return a;
    }

    AlertRecord row_to_alert(PGresult* r, int row)
    {
        return {
            col_int64(r, row, 0),                                // alert_id
            col(r, row, 1),                                      // agent_id
            col(r, row, 2),                                      // indicator
            col(r, row, 3),                                      // old_status
            col(r, row, 4),                                      // new_status
            col(r, row, 5),                                      // message
            col_int64(r, row, 6),                                // created_at
            col(r, row, 7),                                      // acknowledged_by
            col_int64(r, row, 8),                                // acknowledged_at
            col_int64(r, row, 9),                                // deleted_at
            col(r, row, 10),                                     // note
            col_int64(r, row, 11),                               // escalated_at
            col(r, row, 12),                                     // runbook_url
            PQnfields(r) > 13 ? col(r, row, 13) : std::string{}, // runbook_markdown (joined from agents)
        };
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

// ── Construction ──────────────────────────────────────────────────────────────

namespace
{
    // Arbitrary application-wide key for the schema migration advisory lock.
    constexpr int64_t kMigrationLockKey = 0x7477'6D69'6772'6174LL;
} // namespace

PostgresStore::PostgresStore(const std::string& dsn)
    : conn_(dsn) // owns the handle from here on, so a throw below cannot leak it
{
    LOG_FUNCTION_TRACE
    LOGF_DEBUG("Opened PostgreSQL store dsn=%s", redact_dsn(dsn).c_str());
    if (sodium_init() < 0)
        throw std::runtime_error("libsodium initialization failed");
    // Several server nodes may start together (HA pair, rolling restart). One
    // transaction holds a transaction-scoped advisory lock while it migrates
    // and bootstraps, so the second node waits for the first instead of racing
    // it on CREATE or on the admin user, and a failed start leaves nothing half
    // done. The lock is transaction-scoped so it also works behind pgBouncer in
    // transaction pooling mode, where a session lock would not.
    postgres::Transaction tx(conn_);
    {
        const auto key = s(kMigrationLockKey);
        const char* params[] = {key.c_str()};
        Res lock(
            conn_.exec_params("SELECT pg_advisory_xact_lock($1::bigint)", 1, nullptr, params, nullptr, nullptr, 0));
        check_res(lock.r, "migration lock");
    }
    init_schema();
    migrate_session_tokens();
    bootstrap_defaults();
    tx.commit();
}

PostgresStore::~PostgresStore()
{
    LOG_FUNCTION_TRACE
    LOG_DEBUG("Closing PostgreSQL store");
}

int PostgresStore::backend_pid() const noexcept
{
    return PQbackendPID(conn_);
}

void PostgresStore::exec(const char* sql)
{
    LOGF_TRACE("Executing SQL prefix=%.80s", sql);
    Res res(conn_.exec(sql));
    check_res(res.r, "exec");
}

bool PostgresStore::column_exists(const std::string& table, const std::string& column)
{
    const char* params[2] = {table.c_str(), column.c_str()};
    Res res(conn_.exec_params("SELECT 1 FROM information_schema.columns "
                              "WHERE table_name=$1 AND column_name=$2 AND table_schema=current_schema();",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "column_exists");
    return PQntuples(res.r) > 0;
}

void PostgresStore::add_column_if_missing(const std::string& table, const std::string& column, const char* ddl)
{
    if (!column_exists(table, column))
        exec(ddl);
}

void PostgresStore::init_schema()
{
    LOG_FUNCTION_TRACE
    exec(R"(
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
    )");
    add_column_if_missing("agents", "rejected",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS rejected BOOLEAN NOT NULL DEFAULT FALSE;");
    add_column_if_missing("agents", "description",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "connected",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS connected BOOLEAN NOT NULL DEFAULT FALSE;");
    add_column_if_missing("agents", "maintenance",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS maintenance BOOLEAN NOT NULL DEFAULT FALSE;");
    add_column_if_missing("agents", "maintenance_reason",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS maintenance_reason TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "maintenance_until",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS maintenance_until BIGINT NOT NULL DEFAULT 0;");
    add_column_if_missing(
        "agents", "collection_interval",
        "ALTER TABLE agents ADD COLUMN IF NOT EXISTS collection_interval INTEGER NOT NULL DEFAULT 30;");
    add_column_if_missing("agents", "process_limit",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS process_limit INTEGER NOT NULL DEFAULT 25;");
    // Threshold columns: a database from before they existed must gain them,
    // exactly as SqliteStore migrates its agents table.
    for (const char* indicator : {"cpu", "memory", "disk", "network"})
    {
        const std::string name = indicator;
        add_column_if_missing("agents", name + "_warning_pct_of_avg",
                              ("ALTER TABLE agents ADD COLUMN IF NOT EXISTS " + name +
                               "_warning_pct_of_avg DOUBLE PRECISION NOT NULL DEFAULT 125.0;")
                                  .c_str());
        add_column_if_missing("agents", name + "_degraded_pct_of_avg",
                              ("ALTER TABLE agents ADD COLUMN IF NOT EXISTS " + name +
                               "_degraded_pct_of_avg DOUBLE PRECISION NOT NULL DEFAULT 150.0;")
                                  .c_str());
        add_column_if_missing("agents", name + "_critical_pct_of_avg",
                              ("ALTER TABLE agents ADD COLUMN IF NOT EXISTS " + name +
                               "_critical_pct_of_avg DOUBLE PRECISION NOT NULL DEFAULT 200.0;")
                                  .c_str());
    }
    add_column_if_missing(
        "agents", "collector_config_json",
        "ALTER TABLE agents ADD COLUMN IF NOT EXISTS collector_config_json TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "heartbeat_interval",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS heartbeat_interval INTEGER NOT NULL DEFAULT 5;");
    add_column_if_missing("agents", "runbook_markdown",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS runbook_markdown TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("agents", "ip_address",
                          "ALTER TABLE agents ADD COLUMN IF NOT EXISTS ip_address TEXT NOT NULL DEFAULT '';");
    exec(R"(
        CREATE TABLE IF NOT EXISTS metrics (
            id           BIGSERIAL PRIMARY KEY,
            agent_id     TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            timestamp_ms BIGINT NOT NULL,
            metrics_cbor BYTEA NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_metrics_agent_ts ON metrics(agent_id, timestamp_ms DESC);");
    // The retention prune filters on timestamp alone, across all agents.
    exec("CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(timestamp_ms);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS groups (
            group_id BIGSERIAL PRIMARY KEY,
            name     TEXT NOT NULL UNIQUE,
            built_in BOOLEAN NOT NULL DEFAULT FALSE
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS users (
            user_id       BIGSERIAL PRIMARY KEY,
            username      TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role          TEXT NOT NULL,
            built_in      BOOLEAN NOT NULL DEFAULT FALSE,
            disabled      BOOLEAN NOT NULL DEFAULT FALSE
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS user_groups (
            user_id  BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            group_id BIGINT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
            PRIMARY KEY(user_id, group_id)
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS agent_groups (
            agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            group_id BIGINT NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
            PRIMARY KEY(agent_id, group_id)
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            user_id    BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            created_at BIGINT NOT NULL,
            expires_at BIGINT NOT NULL
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS status_history (
            id         BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator  TEXT NOT NULL,
            old_status TEXT NOT NULL,
            new_status TEXT NOT NULL,
            message    TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_status_history_agent_indicator "
         "ON status_history(agent_id, indicator, created_at DESC);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS pending_status (
            agent_id      TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator     TEXT NOT NULL,
            target_status TEXT NOT NULL,
            count         INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(agent_id, indicator)
        );
    )");
    exec(R"(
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
    )");
    add_column_if_missing("alerts", "note",
                          "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("alerts", "escalated_at",
                          "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_at BIGINT NOT NULL DEFAULT 0;");
    add_column_if_missing("alerts", "runbook_url",
                          "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS runbook_url TEXT NOT NULL DEFAULT '';");
    exec("CREATE INDEX IF NOT EXISTS idx_alerts_active "
         "ON alerts(deleted_at, acknowledged_at, created_at DESC);");
    // Indexes for the hot paths (#77): the offline/heartbeat alert lookups,
    // the ON DELETE CASCADE from groups, and session expiry/revocation.
    exec("CREATE INDEX IF NOT EXISTS idx_alerts_agent_indicator ON alerts(agent_id, indicator, deleted_at);");
    exec("CREATE INDEX IF NOT EXISTS idx_agent_groups_group ON agent_groups(group_id);");
    exec("CREATE INDEX IF NOT EXISTS idx_user_groups_group ON user_groups(group_id);");
    exec("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);");
    exec("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS maintenance_windows (
            window_id  BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL DEFAULT '*',
            start_ms   BIGINT NOT NULL,
            end_ms     BIGINT NOT NULL,
            reason     TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_maint_windows_time "
         "ON maintenance_windows(start_ms, end_ms);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS server_settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
    )");
    exec(R"(
        CREATE TABLE IF NOT EXISTS silences (
            silence_id BIGSERIAL PRIMARY KEY,
            agent_id   TEXT NOT NULL DEFAULT '*',
            indicator  TEXT NOT NULL DEFAULT '*',
            reason     TEXT NOT NULL DEFAULT '',
            until_ms   BIGINT NOT NULL,
            created_by TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_silences_until ON silences(until_ms);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS log_matches (
            match_id       BIGSERIAL PRIMARY KEY,
            agent_id       TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
            indicator_name TEXT NOT NULL,
            path           TEXT NOT NULL DEFAULT '',
            matched_line   TEXT NOT NULL DEFAULT '',
            severity       TEXT NOT NULL DEFAULT 'red',
            created_at     BIGINT NOT NULL
        );
    )");
    exec("CREATE INDEX IF NOT EXISTS idx_log_matches_agent_ts "
         "ON log_matches(agent_id, created_at DESC);");
    exec(R"(
        CREATE TABLE IF NOT EXISTS views (
            view_id       BIGSERIAL PRIMARY KEY,
            name          TEXT NOT NULL,
            owner_user_id BIGINT NOT NULL DEFAULT 0,
            is_public     BOOLEAN NOT NULL DEFAULT FALSE,
            group_id      BIGINT NOT NULL DEFAULT 0,
            config_json   TEXT NOT NULL DEFAULT '{}',
            created_at    BIGINT NOT NULL
        );
    )");
    add_column_if_missing("views", "group_id",
                          "ALTER TABLE views ADD COLUMN IF NOT EXISTS group_id BIGINT NOT NULL DEFAULT 0;");
    exec(R"(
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
    )");
    add_column_if_missing("runbooks", "agent_id",
                          "ALTER TABLE runbooks ADD COLUMN IF NOT EXISTS agent_id TEXT NOT NULL DEFAULT '';");
    add_column_if_missing("runbooks", "markdown",
                          "ALTER TABLE runbooks ADD COLUMN IF NOT EXISTS markdown TEXT NOT NULL DEFAULT '';");
}

// Sessions now hold the SHA-256 of their token, so rows written by older
// versions (raw tokens) can never match a lookup again. They are deleted once.
// Runs inside the constructor's migration transaction, which holds the
// migration advisory lock: it must not open or commit a transaction of its own,
// because a nested COMMIT would end the outer transaction and release that lock
// before bootstrap_defaults() ran, letting two starting nodes both create the
// default admin. The marker insert and the delete are therefore atomic with the
// rest of the migration: the marker's presence means "rows are hashed", so a
// later start never deletes again, and a failure rolls everything back.
void PostgresStore::migrate_session_tokens()
{
    const char* params[] = {session_tokens_hashed_setting};
    Res marker(conn_.exec_params("INSERT INTO server_settings(key,value) VALUES($1,'1') ON CONFLICT DO NOTHING;", 1,
                                 nullptr, params, nullptr, nullptr, 0));
    check_res(marker.r, "migrate_session_tokens marker");
    const char* inserted = PQcmdTuples(marker.r);
    if (inserted == nullptr || std::atoi(inserted) == 0)
        return; // already migrated: nothing was written
    Res del(conn_.exec("DELETE FROM sessions;"));
    check_res(del.r, "migrate_session_tokens delete");
    const char* affected = PQcmdTuples(del.r);
    const int cleared = affected != nullptr ? std::atoi(affected) : 0;
    if (cleared > 0)
        LOGF_NOTICE("Session tokens are now stored hashed: cleared %d session(s), users sign in again once", cleared);
}

// Views stored before group scoping keep their group only in config_json, with
// group_id 0 in the column, so a filter on the column misses them. Copy the group
// into the column once at startup; the column is then the single source of truth.
void PostgresStore::backfill_view_groups()
{
    Res res(conn_.exec("SELECT view_id,config_json FROM views WHERE group_id=0;"));
    check_res(res.r, "backfill_view_groups");
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        const auto cfg = nlohmann::json::parse(col(res.r, i, 1), nullptr, false);
        if (!cfg.is_object() || !cfg.contains("group_id") || !cfg["group_id"].is_number_integer() ||
            cfg["group_id"].get<int64_t>() <= 0)
            continue;
        const auto p_group = s(cfg["group_id"].get<int64_t>());
        const auto p_view = s(col_int64(res.r, i, 0));
        const char* params[] = {p_group.c_str(), p_view.c_str()};
        Res up(conn_.exec_params("UPDATE views SET group_id=$1 WHERE view_id=$2 AND group_id=0;", 2, nullptr, params,
                                 nullptr, nullptr, 0));
        check_res(up.r, "backfill_view_groups update");
    }
}

void PostgresStore::bootstrap_defaults()
{
    LOG_FUNCTION_TRACE
    backfill_view_groups();
    // Runs inside the constructor's migration transaction, so no other node can
    // bootstrap at the same time and a failure leaves no half-created admin.
    // create_group is idempotent via INSERT ... ON CONFLICT
    const auto admin_group = create_group("Admins");
    Res res(conn_.exec("SELECT user_id FROM users WHERE username='thewatcher';"));
    check_res(res.r, "bootstrap check admin");
    if (PQntuples(res.r) == 0)
    {
        const auto admin_id = create_user("thewatcher", hash_default_password(), "global_admin");
        const auto p_uid = s(admin_id);
        const auto p_gid = s(admin_group);
        const char* params[] = {p_uid.c_str(), p_gid.c_str()};
        Res link(conn_.exec_params("INSERT INTO user_groups(user_id,group_id) VALUES($1,$2);", 2, nullptr, params,
                                   nullptr, nullptr, 0));
        check_res(link.r, "bootstrap admin group");
        exec("UPDATE users SET built_in=TRUE WHERE username='thewatcher';");
        LOG_INFO("Bootstrapped default admin user thewatcher");
    }
    exec("UPDATE groups SET built_in=TRUE WHERE name='Admins';");
}

// ── Agents ────────────────────────────────────────────────────────────────────

void PostgresStore::upsert_agent(const AgentRecord& rec)
{
    const auto cfg_json = nlohmann::json(rec.collector_config).dump();
    // All s() conversions must outlive the params[] array; store them first.
    const auto p_approved = s(rec.approved);
    const auto p_rejected = s(rec.rejected);
    const auto p_connected = s(rec.connected);
    const auto p_maint = s(rec.maintenance);
    const auto p_munt = s(rec.maintenance_until);
    const auto p_ci = s(rec.collection_interval);
    const auto p_hi = s(rec.heartbeat_interval);
    const auto p_pl = s(rec.process_limit);
    const auto p_fs = s(rec.first_seen);
    const auto p_ls = s(rec.last_seen);
    const auto p_cw = s(rec.cpu_warning_pct_of_avg);
    const auto p_cd = s(rec.cpu_degraded_pct_of_avg);
    const auto p_cc = s(rec.cpu_critical_pct_of_avg);
    const auto p_mw = s(rec.memory_warning_pct_of_avg);
    const auto p_md = s(rec.memory_degraded_pct_of_avg);
    const auto p_mc = s(rec.memory_critical_pct_of_avg);
    const auto p_dw = s(rec.disk_warning_pct_of_avg);
    const auto p_dd = s(rec.disk_degraded_pct_of_avg);
    const auto p_dc = s(rec.disk_critical_pct_of_avg);
    const auto p_nw = s(rec.network_warning_pct_of_avg);
    const auto p_nd = s(rec.network_degraded_pct_of_avg);
    const auto p_nc = s(rec.network_critical_pct_of_avg);
    const char* params[] = {
        rec.agent_id.c_str(),
        rec.hostname.c_str(),
        rec.platform.c_str(),
        rec.curve_public_key_z85.c_str(),
        p_approved.c_str(),
        p_rejected.c_str(),
        p_connected.c_str(),
        p_maint.c_str(),
        rec.maintenance_reason.c_str(),
        p_munt.c_str(),
        p_ci.c_str(),
        p_pl.c_str(),
        p_fs.c_str(),
        p_ls.c_str(),
        p_cw.c_str(),
        p_cd.c_str(),
        p_cc.c_str(),
        p_mw.c_str(),
        p_md.c_str(),
        p_mc.c_str(),
        p_dw.c_str(),
        p_dd.c_str(),
        p_dc.c_str(),
        p_nw.c_str(),
        p_nd.c_str(),
        p_nc.c_str(),
        cfg_json.c_str(),
        rec.description.c_str(),
        p_hi.c_str(),
        rec.runbook_markdown.c_str(),
        rec.ip_address.c_str(),
    };
    Res res(conn_.exec_params(R"(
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
    )",
                              31, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "upsert_agent");
}

namespace
{
    constexpr const char* AGENT_SELECT =
        "SELECT agent_id,hostname,platform,curve_public_key_z85,approved,rejected,connected,maintenance,"
        "maintenance_reason,maintenance_until,collection_interval,process_limit,first_seen,last_seen,"
        "cpu_warning_pct_of_avg,cpu_degraded_pct_of_avg,cpu_critical_pct_of_avg,"
        "memory_warning_pct_of_avg,memory_degraded_pct_of_avg,memory_critical_pct_of_avg,"
        "disk_warning_pct_of_avg,disk_degraded_pct_of_avg,disk_critical_pct_of_avg,"
        "network_warning_pct_of_avg,network_degraded_pct_of_avg,network_critical_pct_of_avg,"
        "collector_config_json,description,heartbeat_interval,runbook_markdown,ip_address FROM agents";
} // namespace

std::optional<AgentRecord> PostgresStore::get_agent(const std::string& agent_id)
{
    const char* params[] = {agent_id.c_str()};
    Res res(conn_.exec_params((std::string(AGENT_SELECT) + " WHERE agent_id=$1;").c_str(), 1, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "get_agent");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return row_to_agent(res.r, 0);
}

std::vector<AgentRecord> PostgresStore::list_agents()
{
    Res res(conn_.exec((std::string(AGENT_SELECT) + " ORDER BY last_seen DESC,agent_id;").c_str()));
    check_res(res.r, "list_agents");
    std::vector<AgentRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(row_to_agent(res.r, i));
    return out;
}

std::vector<AgentRecord> PostgresStore::list_approved_agents()
{
    Res res(conn_.exec(
        (std::string(AGENT_SELECT) + " WHERE approved=TRUE AND rejected=FALSE ORDER BY last_seen DESC,agent_id;")
            .c_str()));
    check_res(res.r, "list_approved_agents");
    std::vector<AgentRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(row_to_agent(res.r, i));
    return out;
}

std::vector<AgentRecord> PostgresStore::list_pending_agents()
{
    Res res(conn_.exec(
        (std::string(AGENT_SELECT) + " WHERE approved=FALSE AND rejected=FALSE ORDER BY first_seen DESC,agent_id;")
            .c_str()));
    check_res(res.r, "list_pending_agents");
    std::vector<AgentRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(row_to_agent(res.r, i));
    return out;
}

void PostgresStore::approve_agent(const std::string& agent_id)
{
    const char* params[] = {agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET approved=TRUE,rejected=FALSE WHERE agent_id=$1;", 1, nullptr, params,
                              nullptr, nullptr, 0));
    check_res(res.r, "approve_agent");
}

bool PostgresStore::reject_agent(const std::string& agent_id)
{
    const char* params[] = {agent_id.c_str()};
    Res res(conn_.exec_params(
        "UPDATE agents SET approved=FALSE,rejected=TRUE WHERE agent_id=$1 AND approved=FALSE AND rejected=FALSE;", 1,
        nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "reject_agent");
    return std::string(PQcmdTuples(res.r)) != "0";
}

bool PostgresStore::approve_pending_agent(const std::string& agent_id, const std::vector<int64_t>& group_ids)
{
    postgres::Transaction tx(conn_);
    const char* params[] = {agent_id.c_str()};
    Res res(conn_.exec_params(
        "UPDATE agents SET approved=TRUE,rejected=FALSE WHERE agent_id=$1 AND approved=FALSE AND rejected=FALSE;", 1,
        nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "approve_pending_agent");
    if (std::string(PQcmdTuples(res.r)) == "0")
        return false; // unknown, approved or rejected: the guard rolls back
    replace_agent_groups(agent_id, group_ids);
    tx.commit();
    return true;
}

void PostgresStore::delete_agent(const std::string& agent_id)
{
    // Rolls back unless commit() ran, so a failure part-way leaves the agent
    // and its silences, windows, runbooks and views all in place.
    struct Transaction
    {
        explicit Transaction(PostgresStore& store)
            : store_(store)
        {
            store_.exec("BEGIN;");
        }
        ~Transaction()
        {
            if (!committed_)
            {
                Res res(PQexec(store_.conn_, "ROLLBACK;"));
            }
        }
        Transaction(const Transaction&) = delete;
        Transaction& operator=(const Transaction&) = delete;
        void commit()
        {
            store_.exec("COMMIT;");
            committed_ = true;
        }
        PostgresStore& store_;
        bool committed_ = false;
    } tx(*this);

    const char* params[] = {agent_id.c_str()};
    // silences, maintenance_windows and runbooks have no foreign key to agents.
    for (const char* sql :
         {"DELETE FROM silences WHERE agent_id=$1;", "DELETE FROM maintenance_windows WHERE agent_id=$1;",
          "DELETE FROM runbooks WHERE agent_id=$1;", "DELETE FROM agents WHERE agent_id=$1;"})
    {
        Res res(conn_.exec_params(sql, 1, nullptr, params, nullptr, nullptr, 0));
        check_res(res.r, "delete_agent");
    }

    // Views keep their agent ids inside config_json: drop the deleted id and
    // rewrite the row. A config that cannot be decoded and mentions the id
    // throws, which rolls the whole delete back (see remove_agent_from_view_config).
    std::vector<std::pair<std::string, std::string>> rewritten;
    {
        Res res(conn_.exec("SELECT view_id,config_json FROM views;"));
        check_res(res.r, "delete_agent views");
        for (int i = 0; i < PQntuples(res.r); ++i)
        {
            if (auto updated = remove_agent_from_view_config(col(res.r, i, 1), agent_id))
                rewritten.emplace_back(col(res.r, i, 0), std::move(*updated));
        }
    }
    for (const auto& [view_id, config_json] : rewritten)
    {
        const char* view_params[] = {config_json.c_str(), view_id.c_str()};
        Res res(conn_.exec_params("UPDATE views SET config_json=$1 WHERE view_id=$2::bigint;", 2, nullptr, view_params,
                                  nullptr, nullptr, 0));
        check_res(res.r, "delete_agent view update");
    }

    tx.commit();
}

void PostgresStore::mark_agents_offline_before(int64_t cutoff_ms)
{
    const auto p_cutoff = s(cutoff_ms);
    const char* params[] = {p_cutoff.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET connected=FALSE WHERE approved=TRUE AND connected=TRUE "
                              "AND last_seen>0 AND last_seen<$1 AND maintenance=FALSE;",
                              1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "mark_agents_offline_before");
}

void PostgresStore::mark_agent_offline(const std::string& agent_id)
{
    const char* params[] = {agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET connected=FALSE WHERE agent_id=$1;", 1, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "mark_agent_offline");
}

void PostgresStore::set_agent_maintenance(const std::string& agent_id, bool maintenance, const std::string& reason,
                                          int64_t until_ms)
{
    const auto p_maint = s(maintenance);
    const auto p_until = s(until_ms);
    const char* params[] = {p_maint.c_str(), reason.c_str(), p_until.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params(
        "UPDATE agents SET maintenance=$1::boolean,maintenance_reason=$2,maintenance_until=$3 WHERE agent_id=$4;", 4,
        nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "set_agent_maintenance");
}

void PostgresStore::set_agent_thresholds(const AgentRecord& rec)
{
    const auto p1 = s(rec.cpu_warning_pct_of_avg);
    const auto p2 = s(rec.cpu_degraded_pct_of_avg);
    const auto p3 = s(rec.cpu_critical_pct_of_avg);
    const auto p4 = s(rec.memory_warning_pct_of_avg);
    const auto p5 = s(rec.memory_degraded_pct_of_avg);
    const auto p6 = s(rec.memory_critical_pct_of_avg);
    const auto p7 = s(rec.disk_warning_pct_of_avg);
    const auto p8 = s(rec.disk_degraded_pct_of_avg);
    const auto p9 = s(rec.disk_critical_pct_of_avg);
    const auto p10 = s(rec.network_warning_pct_of_avg);
    const auto p11 = s(rec.network_degraded_pct_of_avg);
    const auto p12 = s(rec.network_critical_pct_of_avg);
    const char* params[] = {p1.c_str(),  p2.c_str(),  p3.c_str(),          p4.c_str(), p5.c_str(),
                            p6.c_str(),  p7.c_str(),  p8.c_str(),          p9.c_str(), p10.c_str(),
                            p11.c_str(), p12.c_str(), rec.agent_id.c_str()};
    Res res(conn_.exec_params(R"(
        UPDATE agents SET
            cpu_warning_pct_of_avg=$1,cpu_degraded_pct_of_avg=$2,cpu_critical_pct_of_avg=$3,
            memory_warning_pct_of_avg=$4,memory_degraded_pct_of_avg=$5,memory_critical_pct_of_avg=$6,
            disk_warning_pct_of_avg=$7,disk_degraded_pct_of_avg=$8,disk_critical_pct_of_avg=$9,
            network_warning_pct_of_avg=$10,network_degraded_pct_of_avg=$11,network_critical_pct_of_avg=$12
        WHERE agent_id=$13;
    )",
                              13, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "set_agent_thresholds");
}

void PostgresStore::set_agent_collector_config(const std::string& agent_id, const CollectorConfig& config)
{
    const auto cfg_json = nlohmann::json(config).dump();
    const char* params[] = {cfg_json.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET collector_config_json=$1 WHERE agent_id=$2;", 2, nullptr, params,
                              nullptr, nullptr, 0));
    check_res(res.r, "set_agent_collector_config");
}

void PostgresStore::touch_agent(const std::string& agent_id, int64_t last_seen_ms, bool connected,
                                const std::string& ip_address)
{
    const auto p_ls = s(last_seen_ms);
    const char* params[] = {p_ls.c_str(), connected ? "true" : "false", ip_address.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET last_seen=$1,connected=$2::boolean,"
                              "ip_address=CASE WHEN $3::text<>'' THEN $3::text ELSE ip_address END WHERE agent_id=$4;",
                              4, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "touch_agent");
}

void PostgresStore::update_agent_int(const char* sql, const char* ctx, const std::string& agent_id, int value)
{
    const auto p_value = s(value);
    const char* params[] = {p_value.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params(sql, 2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, ctx);
}

void PostgresStore::set_agent_collection_interval(const std::string& agent_id, int seconds)
{
    update_agent_int("UPDATE agents SET collection_interval=$1 WHERE agent_id=$2;", "set_agent_collection_interval",
                     agent_id, seconds);
}

void PostgresStore::set_agent_heartbeat_interval(const std::string& agent_id, int seconds)
{
    update_agent_int("UPDATE agents SET heartbeat_interval=$1 WHERE agent_id=$2;", "set_agent_heartbeat_interval",
                     agent_id, seconds);
}

void PostgresStore::set_agent_process_limit(const std::string& agent_id, int limit)
{
    update_agent_int("UPDATE agents SET process_limit=$1 WHERE agent_id=$2;", "set_agent_process_limit", agent_id,
                     limit);
}

bool PostgresStore::save_agent_configuration(const std::string& agent_id, const AgentConfigUpdate& update)
{
    postgres::Transaction tx(conn_);
    const auto p_ci = s(update.collection_interval);
    const auto p_hi = s(update.heartbeat_interval);
    const auto p_pl = s(update.process_limit);
    const auto cfg_json = nlohmann::json(update.collector_config).dump();
    // A null runbook parameter keeps the stored runbook.
    const char* runbook = update.runbook_markdown ? update.runbook_markdown->c_str() : nullptr;
    const char* params[] = {p_ci.c_str(), p_hi.c_str(), p_pl.c_str(), cfg_json.c_str(), runbook, agent_id.c_str()};
    {
        Res res(conn_.exec_params("UPDATE agents SET collection_interval=$1,heartbeat_interval=$2,process_limit=$3,"
                                  "collector_config_json=$4,runbook_markdown=COALESCE($5::text,runbook_markdown) "
                                  "WHERE agent_id=$6;",
                                  6, nullptr, params, nullptr, nullptr, 0));
        check_res(res.r, "save_agent_configuration");
        if (std::string(PQcmdTuples(res.r)) == "0")
            return false; // unknown agent: the guard rolls back the empty transaction
    }
    if (update.group_ids)
        replace_agent_groups(agent_id, *update.group_ids);
    tx.commit();
    return true;
}

void PostgresStore::set_agent_description(const std::string& agent_id, const std::string& description)
{
    const char* params[] = {description.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET description=$1 WHERE agent_id=$2;", 2, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "set_agent_description");
}

// ── Groups ────────────────────────────────────────────────────────────────────

void PostgresStore::set_agent_runbook(const std::string& agent_id, const std::string& markdown)
{
    const char* params[] = {markdown.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE agents SET runbook_markdown=$1 WHERE agent_id=$2;", 2, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "set_agent_runbook");
}

std::vector<GroupRecord> PostgresStore::list_groups()
{
    Res res(conn_.exec("SELECT group_id,name,built_in FROM groups ORDER BY name COLLATE \"C\";"));
    check_res(res.r, "list_groups");
    std::vector<GroupRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col_bool(res.r, i, 2)});
    return out;
}

int64_t PostgresStore::create_group(const std::string& name)
{
    const char* params[] = {name.c_str()};
    Res res(conn_.exec_params(
        "INSERT INTO groups(name) VALUES($1) ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name RETURNING group_id;", 1,
        nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_group");
    return col_int64(res.r, 0, 0);
}

std::optional<int64_t> PostgresStore::create_group_if_absent(const std::string& name)
{
    const char* params[] = {name.c_str()};
    // DO NOTHING returns no row when the name exists, so one statement decides who inserted.
    Res res(conn_.exec_params("INSERT INTO groups(name) VALUES($1) ON CONFLICT(name) DO NOTHING RETURNING group_id;", 1,
                              nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_group_if_absent");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return col_int64(res.r, 0, 0);
}

std::vector<int64_t> PostgresStore::get_agent_groups(const std::string& agent_id)
{
    const char* params[] = {agent_id.c_str()};
    Res res(conn_.exec_params("SELECT group_id FROM agent_groups WHERE agent_id=$1 ORDER BY group_id;", 1, nullptr,
                              params, nullptr, nullptr, 0));
    check_res(res.r, "get_agent_groups");
    std::vector<int64_t> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(col_int64(res.r, i, 0));
    return out;
}

void PostgresStore::replace_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids)
{
    // Lock the parent row first. Without it two connections replacing an empty
    // membership set both delete nothing, both insert, and the union survives.
    // With it the second one waits for the first to commit, then deletes what
    // the first inserted, so the result is always one of the requested sets.
    // The caller holds the transaction that keeps the lock until commit.
    const char* lock_params[] = {agent_id.c_str()};
    Res lock(conn_.exec_params("SELECT 1 FROM agents WHERE agent_id=$1 FOR UPDATE;", 1, nullptr, lock_params, nullptr,
                               nullptr, 0));
    check_res(lock.r, "set_agent_groups lock");
    const char* del_params[] = {agent_id.c_str()};
    Res del(
        conn_.exec_params("DELETE FROM agent_groups WHERE agent_id=$1;", 1, nullptr, del_params, nullptr, nullptr, 0));
    check_res(del.r, "set_agent_groups delete");
    for (auto gid : group_ids)
    {
        const auto p_gid = s(gid);
        const char* params[] = {agent_id.c_str(), p_gid.c_str()};
        Res ins(conn_.exec_params("INSERT INTO agent_groups(agent_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
                                  2, nullptr, params, nullptr, nullptr, 0));
        check_res(ins.r, "set_agent_groups insert");
    }
}

void PostgresStore::set_agent_groups(const std::string& agent_id, const std::vector<int64_t>& group_ids)
{
    // Atomic: a failed insert (for example an unknown group id) rolls the
    // delete back, so the agent keeps its previous groups.
    postgres::Transaction tx(conn_);
    replace_agent_groups(agent_id, group_ids);
    tx.commit();
}

// ── Users ─────────────────────────────────────────────────────────────────────

std::optional<UserRecord> PostgresStore::get_user_by_username(const std::string& username)
{
    const char* params[] = {username.c_str()};
    Res res(
        conn_.exec_params("SELECT user_id,username,password_hash,role,built_in,disabled FROM users WHERE username=$1;",
                          1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_user_by_username");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return UserRecord{col_int64(res.r, 0, 0), col(res.r, 0, 1),      col(res.r, 0, 2),
                      col(res.r, 0, 3),       col_bool(res.r, 0, 4), col_bool(res.r, 0, 5)};
}

std::vector<UserRecord> PostgresStore::list_users()
{
    Res res(conn_.exec(
        "SELECT user_id,username,password_hash,role,built_in,disabled FROM users ORDER BY username COLLATE \"C\";"));
    check_res(res.r, "list_users");
    std::vector<UserRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col(res.r, i, 2), col(res.r, i, 3),
                       col_bool(res.r, i, 4), col_bool(res.r, i, 5)});
    return out;
}

int64_t PostgresStore::create_user(const std::string& username, const std::string& password_hash,
                                   const std::string& role)
{
    const char* params[] = {username.c_str(), password_hash.c_str(), role.c_str()};
    Res res(conn_.exec_params("INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3) RETURNING user_id;", 3,
                              nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_user");
    return col_int64(res.r, 0, 0);
}

void PostgresStore::set_user_groups(int64_t user_id, const std::vector<int64_t>& group_ids)
{
    postgres::Transaction tx(conn_); // atomic: see set_agent_groups
    const auto p_uid = s(user_id);
    // Lock the parent row first, for the reason given in replace_agent_groups.
    const char* lock_params[] = {p_uid.c_str()};
    Res lock(conn_.exec_params("SELECT 1 FROM users WHERE user_id=$1::bigint FOR UPDATE;", 1, nullptr, lock_params,
                               nullptr, nullptr, 0));
    check_res(lock.r, "set_user_groups lock");
    const char* del_params[] = {p_uid.c_str()};
    Res del(
        conn_.exec_params("DELETE FROM user_groups WHERE user_id=$1;", 1, nullptr, del_params, nullptr, nullptr, 0));
    check_res(del.r, "set_user_groups delete");
    for (auto gid : group_ids)
    {
        const auto p_gid = s(gid);
        const char* params[] = {p_uid.c_str(), p_gid.c_str()};
        Res ins(conn_.exec_params("INSERT INTO user_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;", 2,
                                  nullptr, params, nullptr, nullptr, 0));
        check_res(ins.r, "set_user_groups insert");
    }
    tx.commit();
}

std::vector<int64_t> PostgresStore::get_user_groups(int64_t user_id)
{
    const auto p_uid = s(user_id);
    const char* params[] = {p_uid.c_str()};
    Res res(conn_.exec_params("SELECT group_id FROM user_groups WHERE user_id=$1 ORDER BY group_id;", 1, nullptr,
                              params, nullptr, nullptr, 0));
    check_res(res.r, "get_user_groups");
    std::vector<int64_t> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(col_int64(res.r, i, 0));
    return out;
}

namespace
{
    // Condition true when removing or demoting the row would leave no enabled
    // global admin. The legacy role name 'admin' still counts, for databases
    // that predate the six-role model.
    constexpr const char* WOULD_REMOVE_LAST_ADMIN =
        "(role IN ('global_admin','admin') AND disabled=FALSE AND "
        "(SELECT COUNT(*) FROM users WHERE role IN ('global_admin','admin') AND disabled=FALSE) <= 1)";

    // Arbitrary application-wide key for the advisory lock that serialises
    // changes able to remove a global admin.
    constexpr const char* USER_ADMIN_LOCK_SQL = "SELECT pg_advisory_xact_lock(7467001);";

    // A transaction that holds the user-admin advisory lock until it ends.
    // Two concurrent removals therefore run one after the other, and the
    // second one sees the first one's committed result when it counts admins
    // (READ COMMITTED takes a fresh snapshot for every statement). It is a
    // postgres::Transaction underneath, so the connection knows it is inside a
    // transaction and never resets it mid-way, and it rolls back unless
    // commit() was called.
    class UserAdminTransaction
    {
    public:
        explicit UserAdminTransaction(postgres::Connection& conn)
            : tx_(conn)
        {
            // If taking the lock throws, tx_ is destroyed with the exception and rolls back.
            Res res(conn.exec(USER_ADMIN_LOCK_SQL));
            check_res(res.r, "lock user admin changes");
        }

        void commit()
        {
            tx_.commit();
        }

    private:
        postgres::Transaction tx_;
    };

    int affected_rows(PGresult* res)
    {
        const char* affected = PQcmdTuples(res);
        return affected != nullptr ? std::atoi(affected) : 0;
    }

    struct TargetState
    {
        std::string role;
        std::vector<int64_t> groups;
    };

    // The role and groups of a non-built-in user, or nullopt when the id is
    // unknown or built-in. The rows are locked (FOR UPDATE) until the
    // transaction ends, and the caller already holds the user-admin advisory
    // lock that every membership or role change takes, so the state cannot move
    // between this read and the write that follows.
    std::optional<TargetState> read_target(postgres::Connection& conn, int64_t user_id)
    {
        const auto p = s(user_id);
        const char* params[] = {p.c_str()};
        Res user(conn.exec_params("SELECT role FROM users WHERE user_id=$1 AND built_in=FALSE FOR UPDATE;", 1, nullptr,
                                  params, nullptr, nullptr, 0));
        check_res(user.r, "read_target");
        if (PQntuples(user.r) == 0)
            return std::nullopt;
        TargetState target;
        target.role = col(user.r, 0, 0);
        Res groups(conn.exec_params("SELECT group_id FROM user_groups WHERE user_id=$1 ORDER BY group_id FOR UPDATE;",
                                    1, nullptr, params, nullptr, nullptr, 0));
        check_res(groups.r, "read_target groups");
        for (int i = 0; i < PQntuples(groups.r); ++i)
            target.groups.push_back(col_int64(groups.r, i, 0));
        return target;
    }

    // 1 when the scope may act on the user (always for an unrestricted actor),
    // 0 for an unknown or built-in user, kOutOfScope otherwise. The transaction
    // is already open.
    int account_scope_verdict(postgres::Connection& conn, int64_t user_id, const UserScope& scope)
    {
        if (!scope.restricted)
            return 1;
        const auto target = read_target(conn, user_id);
        if (!target)
            return 0;
        return within_scope(scope, target->role, target->groups, ScopeKind::Account) ? 1 : kOutOfScope;
    }

    // True when the user exists, is not built-in, and is the only enabled
    // global admin. Used to tell a refused change from an unknown id.
    bool is_last_global_admin(postgres::Connection& conn, int64_t user_id)
    {
        const auto p = s(user_id);
        const char* params[] = {p.c_str()};
        const auto sql =
            std::string("SELECT 1 FROM users WHERE user_id=$1 AND built_in=FALSE AND ") + WOULD_REMOVE_LAST_ADMIN + ";";
        Res res(conn.exec_params(sql.c_str(), 1, nullptr, params, nullptr, nullptr, 0));
        check_res(res.r, "is_last_global_admin");
        return PQntuples(res.r) > 0;
    }
} // namespace

// Disables a non-built-in user. Returns the affected row count, so 0 means an
// unknown id or a built-in user, and kLastGlobalAdmin means this is the only
// enabled global admin. Throws on SQL error.
int PostgresStore::disable_user(int64_t user_id, const UserScope& scope)
{
    const auto p = s(user_id);
    const char* params[] = {p.c_str()};
    UserAdminTransaction tx(conn_);
    if (const auto verdict = account_scope_verdict(conn_, user_id, scope); verdict != 1)
        return verdict;
    // SEC-14: the built-in admin must not be disableable — deleting it would
    // let the next bootstrap recreate it with the public default password.
    const auto sql = std::string("UPDATE users SET disabled=TRUE WHERE user_id=$1 AND built_in=FALSE AND NOT ") +
                     WOULD_REMOVE_LAST_ADMIN + ";";
    Res res(conn_.exec_params(sql.c_str(), 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "disable_user");
    auto changed = affected_rows(res.r);
    if (changed == 0 && is_last_global_admin(conn_, user_id))
        changed = kLastGlobalAdmin;
    tx.commit();
    return changed;
}

int PostgresStore::enable_user(int64_t user_id, const UserScope& scope)
{
    const auto p = s(user_id);
    const char* params[] = {p.c_str()};
    UserAdminTransaction tx(conn_);
    if (const auto verdict = account_scope_verdict(conn_, user_id, scope); verdict != 1)
        return verdict;
    Res res(conn_.exec_params("UPDATE users SET disabled=FALSE WHERE user_id=$1;", 1, nullptr, params, nullptr, nullptr,
                              0));
    check_res(res.r, "enable_user");
    const auto changed = affected_rows(res.r);
    tx.commit();
    return changed;
}

// Deletes a non-built-in user. Returns the affected row count, so 0 means an
// unknown id or a built-in user, and kLastGlobalAdmin means this is the only
// enabled global admin. Throws on SQL error.
int PostgresStore::delete_user(int64_t user_id, const UserScope& scope)
{
    const auto p = s(user_id);
    const char* params[] = {p.c_str()};
    UserAdminTransaction tx(conn_);
    if (const auto verdict = account_scope_verdict(conn_, user_id, scope); verdict != 1)
        return verdict;
    // SEC-14: same built_in guard as SQLite — never delete the bootstrap admin.
    const auto sql =
        std::string("DELETE FROM users WHERE user_id=$1 AND built_in=FALSE AND NOT ") + WOULD_REMOVE_LAST_ADMIN + ";";
    Res res(conn_.exec_params(sql.c_str(), 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "delete_user");
    auto changed = affected_rows(res.r);
    if (changed == 0 && is_last_global_admin(conn_, user_id))
        changed = kLastGlobalAdmin;
    tx.commit();
    return changed;
}

// Sets role and/or groups in one transaction. Returns 1 on success, 0 for an
// unknown or built-in user, kOutOfScope when a restricted scope may not make
// the change, and kLastGlobalAdmin when the new role would leave no enabled
// global admin. An unknown group id throws and rolls everything back. The
// target's role and groups are read (and locked) inside the transaction, so a
// scoped edit is checked against the state it then writes.
int PostgresStore::update_user_access(int64_t user_id, const std::optional<std::string>& role,
                                      const std::optional<std::vector<int64_t>>& group_ids, const UserScope& scope)
{
    const auto p_uid = s(user_id);
    UserAdminTransaction tx(conn_);
    const auto target = read_target(conn_, user_id);
    if (!target)
        return 0;

    const auto plan = plan_access_update(scope, role, group_ids, target->role, target->groups);
    if (plan.verdict != 1)
        return plan.verdict;

    if (plan.role)
    {
        // Keeping an admin role cannot remove the last admin, so only a
        // demotion needs the guard.
        const bool keeps_admin = keeps_admin_role(*plan.role);
        const auto sql = std::string("UPDATE users SET role=$1 WHERE user_id=$2 AND built_in=FALSE") +
                         (keeps_admin ? ";" : std::string(" AND NOT ") + WOULD_REMOVE_LAST_ADMIN + ";");
        const char* params[] = {plan.role->c_str(), p_uid.c_str()};
        Res res(conn_.exec_params(sql.c_str(), 2, nullptr, params, nullptr, nullptr, 0));
        check_res(res.r, "update_user_access role");
        if (affected_rows(res.r) == 0)
            return is_last_global_admin(conn_, user_id) ? kLastGlobalAdmin : 0;
    }
    if (plan.groups)
    {
        const char* del_params[] = {p_uid.c_str()};
        Res del(conn_.exec_params("DELETE FROM user_groups WHERE user_id=$1;", 1, nullptr, del_params, nullptr, nullptr,
                                  0));
        check_res(del.r, "update_user_access delete groups");
        for (const auto group_id : *plan.groups)
        {
            const auto p_gid = s(group_id);
            const char* params[] = {p_uid.c_str(), p_gid.c_str()};
            Res ins(conn_.exec_params("INSERT INTO user_groups(user_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING;",
                                      2, nullptr, params, nullptr, nullptr, 0));
            check_res(ins.r, "update_user_access insert group");
        }
    }
    tx.commit();
    return 1;
}

void PostgresStore::update_user_password(int64_t user_id, const std::string& password_hash)
{
    const auto p_uid = s(user_id);
    const char* params[] = {password_hash.c_str(), p_uid.c_str()};
    Res res(conn_.exec_params("UPDATE users SET password_hash=$1 WHERE user_id=$2;", 2, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "update_user_password");
}

// ── Sessions ──────────────────────────────────────────────────────────────────

void PostgresStore::create_session(const SessionRecord& session)
{
    const auto token_hash = hash_session_token(session.token);
    const auto p_uid = s(session.user_id);
    const auto p_cat = s(session.created_at);
    const auto p_eat = s(session.expires_at);
    const char* params[] = {token_hash.c_str(), p_uid.c_str(), p_cat.c_str(), p_eat.c_str()};
    Res res(
        conn_.exec_params("INSERT INTO sessions(token,user_id,created_at,expires_at) VALUES($1,$2,$3,$4) "
                          "ON CONFLICT(token) DO UPDATE SET user_id=EXCLUDED.user_id,created_at=EXCLUDED.created_at,"
                          "expires_at=EXCLUDED.expires_at;",
                          4, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_session");
}

// Returns the session only while it is unexpired and its user is enabled;
// otherwise nullopt. Throws on SQL error.
std::optional<SessionRecord> PostgresStore::get_session(const std::string& token, int64_t now_ms)
{
    const auto token_hash = hash_session_token(token);
    const auto p_now = s(now_ms);
    const char* params[] = {token_hash.c_str(), p_now.c_str()};
    Res res(conn_.exec_params(R"(
        SELECT s.token,s.user_id,u.username,u.role,s.created_at,s.expires_at
        FROM sessions s JOIN users u ON u.user_id=s.user_id
        WHERE s.token=$1 AND s.expires_at>$2 AND u.disabled=FALSE;
    )",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_session");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    // The row holds the hash; the caller's own token goes back out so that
    // passing it to another store call hashes it only once.
    return SessionRecord{token,
                         col_int64(res.r, 0, 1),
                         col(res.r, 0, 2),
                         col(res.r, 0, 3),
                         col_int64(res.r, 0, 4),
                         col_int64(res.r, 0, 5)};
}

void PostgresStore::delete_session(const std::string& token)
{
    const auto token_hash = hash_session_token(token);
    const char* params[] = {token_hash.c_str()};
    Res res(conn_.exec_params("DELETE FROM sessions WHERE token=$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "delete_session");
}

// Revokes all of a user's sessions except keep_token (empty keeps none).
int PostgresStore::delete_sessions_for_user(int64_t user_id, const std::string& keep_token)
{
    const auto p_uid = s(user_id);
    const auto kept_hash = hash_kept_session_token(keep_token);
    const char* params[] = {p_uid.c_str(), kept_hash.c_str()};
    Res res(conn_.exec_params("DELETE FROM sessions WHERE user_id=$1 AND token<>$2;", 2, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "delete_sessions_for_user");
    const char* affected = PQcmdTuples(res.r);
    return affected != nullptr ? std::atoi(affected) : 0;
}

int PostgresStore::delete_expired_sessions(int64_t now_ms)
{
    const auto p_now = s(now_ms);
    const char* params[] = {p_now.c_str()};
    // SKIP LOCKED: an expired row that another transaction holds (a password
    // change holds the caller's session FOR SHARE while it deletes the user's
    // other sessions) is left for a later purge instead of waited for, so the
    // purge can never hold some of a user's rows while waiting on another.
    Res res(conn_.exec_params("DELETE FROM sessions WHERE token IN "
                              "(SELECT token FROM sessions WHERE expires_at<=$1::bigint FOR UPDATE SKIP LOCKED);",
                              1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "delete_expired_sessions");
    const char* affected = PQcmdTuples(res.r);
    return affected != nullptr ? std::atoi(affected) : 0;
}

bool PostgresStore::create_session_if_credentials_current(const SessionRecord& session,
                                                          const std::string& password_hash)
{
    const auto token_hash = hash_session_token(session.token);
    const auto p_uid = s(session.user_id);
    const auto p_cat = s(session.created_at);
    const auto p_eat = s(session.expires_at);
    const char* params[] = {token_hash.c_str(), p_uid.c_str(), p_cat.c_str(), p_eat.c_str(), password_hash.c_str()};
    // Under READ COMMITTED a plain INSERT ... SELECT reads users from the
    // statement's snapshot without locking the row, so a reset or disable that
    // commits (and deletes the user's sessions) in between would leave this
    // new session behind. FOR SHARE locks the row first: it conflicts with the
    // reset's UPDATE (FOR NO KEY UPDATE; FOR KEY SHARE would not), so a login
    // that arrives during a change waits for it and then re-checks the updated
    // row (and inserts nothing), while a login that wins commits before the
    // change's UPDATE can proceed. The change then deletes the sessions in a
    // later statement, with a fresh snapshot that sees this row.
    Res res(conn_.exec_params("WITH u AS (SELECT user_id FROM users "
                              "WHERE user_id=$2::bigint AND password_hash=$5 AND disabled=FALSE FOR SHARE) "
                              "INSERT INTO sessions(token,user_id,created_at,expires_at) "
                              "SELECT $1::text,user_id,$3::bigint,$4::bigint FROM u "
                              "ON CONFLICT DO NOTHING;",
                              5, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_session_if_credentials_current");
    const char* affected = PQcmdTuples(res.r);
    return affected != nullptr && std::atoi(affected) > 0;
}

std::optional<int> PostgresStore::update_user_password_and_revoke_sessions(int64_t user_id,
                                                                           const std::string& password_hash,
                                                                           const std::string& keep_token)
{
    const auto p_uid = s(user_id);
    // UPDATE first, then DELETE as a separate statement in the same
    // transaction: the DELETE gets a new snapshot after the UPDATE holds the
    // row lock, so it sees every session a concurrent login committed first.
    postgres::Transaction tx(conn_);
    const char* upd_params[] = {password_hash.c_str(), p_uid.c_str()};
    Res upd(conn_.exec_params("UPDATE users SET password_hash=$1 WHERE user_id=$2::bigint;", 2, nullptr, upd_params,
                              nullptr, nullptr, 0));
    check_res(upd.r, "update_user_password_and_revoke_sessions update");
    const char* changed = PQcmdTuples(upd.r);
    if (changed == nullptr || std::atoi(changed) == 0)
    {
        tx.commit();
        return std::nullopt; // no such user
    }
    const auto kept_hash = hash_kept_session_token(keep_token);
    const char* del_params[] = {p_uid.c_str(), kept_hash.c_str()};
    Res del(conn_.exec_params("DELETE FROM sessions WHERE user_id=$1::bigint AND token<>$2;", 2, nullptr, del_params,
                              nullptr, nullptr, 0));
    check_res(del.r, "update_user_password_and_revoke_sessions delete");
    const char* affected = PQcmdTuples(del.r);
    const int revoked = affected != nullptr ? std::atoi(affected) : 0;
    tx.commit();
    return revoked;
}

PasswordChangeResult PostgresStore::update_user_password_if_current_and_revoke_sessions(
    int64_t user_id, const std::string& expected_hash, const std::string& new_hash, const std::string& caller_token,
    const WallClock& clock)
{
    const auto p_uid = s(user_id);
    // An empty caller_token hashes to "" and matches no session.
    const auto caller_hash = hash_kept_session_token(caller_token);
    postgres::Transaction tx(conn_);
    // The statements below can wait for row locks, and time passes while they
    // do, so expiry is judged on a fresh reading again before the commit.
    const auto p_now = s(clock());
    // Every condition is in the one statement. If an admin reset or a disable
    // holds the row lock, this waits for it and re-evaluates the WHERE against
    // the committed row (READ COMMITTED), so a changed hash or a disabled
    // user updates nothing. A disable also deletes the caller's session, and a
    // later enable does not bring it back, so the EXISTS still fails after a
    // disable and enable that both committed before this statement started.
    // A session is valid while expires_at > now, the same test get_session
    // applies, so an expired session cannot finish a change either.
    const char* upd_params[] = {new_hash.c_str(), p_uid.c_str(), expected_hash.c_str(), caller_hash.c_str(),
                                p_now.c_str()};
    Res upd(conn_.exec_params("UPDATE users SET password_hash=$1 "
                              "WHERE user_id=$2::bigint AND password_hash=$3 AND disabled=FALSE "
                              "AND EXISTS (SELECT 1 FROM sessions "
                              "WHERE sessions.token=$4 AND sessions.user_id=users.user_id "
                              "AND sessions.expires_at>$5::bigint);",
                              5, nullptr, upd_params, nullptr, nullptr, 0));
    check_res(upd.r, "update_user_password_if_current update");
    const char* changed = PQcmdTuples(upd.r);
    if (changed == nullptr || std::atoi(changed) == 0)
    {
        // Nothing written; the guard rolls back. A changed hash is reported
        // before an ended session, because an admin reset also revokes the
        // caller's session and the conflict is the more useful answer.
        const char* stored_params[] = {p_uid.c_str()};
        Res stored(conn_.exec_params("SELECT password_hash FROM users WHERE user_id=$1::bigint;", 1, nullptr,
                                     stored_params, nullptr, nullptr, 0));
        check_res(stored.r, "update_user_password_if_current stored hash");
        if (PQntuples(stored.r) == 0)
            return {PasswordChangeResult::Status::UserNotFound, 0};
        if (expected_hash != PQgetvalue(stored.r, 0, 0))
            return {PasswordChangeResult::Status::PasswordChanged, 0};
        return {PasswordChangeResult::Status::SessionEnded, 0};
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
    const char* lock_params[] = {caller_hash.c_str(), p_uid.c_str()};
    Res lock(conn_.exec_params("SELECT expires_at FROM sessions WHERE token=$1 AND user_id=$2::bigint FOR SHARE;", 2,
                               nullptr, lock_params, nullptr, nullptr, 0));
    check_res(lock.r, "update_user_password_if_current lock session");
    if (PQntuples(lock.r) == 0)
        return {PasswordChangeResult::Status::SessionEnded, 0}; // the guard rolls back the UPDATE
    const int64_t caller_expires_at = std::stoll(PQgetvalue(lock.r, 0, 0));
    const char* del_params[] = {p_uid.c_str(), caller_hash.c_str()};
    Res del(conn_.exec_params("DELETE FROM sessions WHERE user_id=$1::bigint AND token<>$2;", 2, nullptr, del_params,
                              nullptr, nullptr, 0));
    check_res(del.r, "update_user_password_if_current delete");
    // Final check, after every statement that could wait: the caller's
    // session must still be valid now (expires_at > now, as get_session
    // checks). Otherwise the guard rolls back the UPDATE and the DELETE.
    if (caller_expires_at <= clock())
        return {PasswordChangeResult::Status::SessionEnded, 0};
    const char* affected = PQcmdTuples(del.r);
    const int revoked = affected != nullptr ? std::atoi(affected) : 0;
    tx.commit();
    return {PasswordChangeResult::Status::Changed, revoked};
}

std::optional<int> PostgresStore::enable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope)
{
    const auto p_uid = s(user_id);
    // Advisory lock and scope check first, as in enable_user; then the users row and the sessions rows, in the
    // order every other session-revoking change uses.
    UserAdminTransaction tx(conn_);
    if (const auto verdict = account_scope_verdict(conn_, user_id, scope); verdict != 1)
        return verdict == 0 ? std::nullopt : std::optional<int>(verdict); // kOutOfScope is reported as a value
    const char* params[] = {p_uid.c_str()};
    // Only a disabled user changes, so a retried enable is not a transition.
    Res upd(conn_.exec_params("UPDATE users SET disabled=FALSE WHERE user_id=$1::bigint AND disabled=TRUE;", 1, nullptr,
                              params, nullptr, nullptr, 0));
    check_res(upd.r, "enable_user_and_revoke_sessions update");
    if (affected_rows(upd.r) > 0)
    {
        Res del(conn_.exec_params("DELETE FROM sessions WHERE user_id=$1::bigint;", 1, nullptr, params, nullptr,
                                  nullptr, 0));
        check_res(del.r, "enable_user_and_revoke_sessions delete");
        const int revoked = affected_rows(del.r);
        tx.commit();
        return revoked;
    }
    Res exists(
        conn_.exec_params("SELECT 1 FROM users WHERE user_id=$1::bigint;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(exists.r, "enable_user_and_revoke_sessions exists");
    if (PQntuples(exists.r) == 0)
        return std::nullopt;
    tx.commit();
    return 0; // already enabled: success, nothing revoked, nothing written
}

int PostgresStore::disable_user_and_revoke_sessions(int64_t user_id, const UserScope& scope)
{
    const auto p_uid = s(user_id);
    const char* params[] = {p_uid.c_str()};
    // Same order as disable_user (advisory lock, scope check, guarded UPDATE of the users row), then the
    // sessions rows: the same two-statement order as the password reset, for the same reason. The built-in
    // admin and the last enabled global admin are refused exactly as in disable_user.
    UserAdminTransaction tx(conn_);
    if (const auto verdict = account_scope_verdict(conn_, user_id, scope); verdict != 1)
        return verdict;
    const auto sql =
        std::string("UPDATE users SET disabled=TRUE WHERE user_id=$1::bigint AND built_in=FALSE AND NOT ") +
        WOULD_REMOVE_LAST_ADMIN + ";";
    Res upd(conn_.exec_params(sql.c_str(), 1, nullptr, params, nullptr, nullptr, 0));
    check_res(upd.r, "disable_user_and_revoke_sessions update");
    auto affected = affected_rows(upd.r);
    if (affected > 0)
    {
        Res del(conn_.exec_params("DELETE FROM sessions WHERE user_id=$1::bigint;", 1, nullptr, params, nullptr,
                                  nullptr, 0));
        check_res(del.r, "disable_user_and_revoke_sessions delete");
    }
    else if (is_last_global_admin(conn_, user_id))
    {
        affected = kLastGlobalAdmin;
    }
    tx.commit();
    return affected;
}

// ── Metrics ───────────────────────────────────────────────────────────────────

void PostgresStore::insert_metrics(const MetricsRow& row)
{
    const auto hex = to_bytea_hex(row.metrics_cbor);
    const auto p_ts = s(row.timestamp_ms);
    const char* params[] = {row.agent_id.c_str(), p_ts.c_str(), hex.c_str()};
    Res res(conn_.exec_params("INSERT INTO metrics(agent_id,timestamp_ms,metrics_cbor) VALUES($1,$2,$3);", 3, nullptr,
                              params, nullptr, nullptr, 0));
    check_res(res.r, "insert_metrics");
}

std::vector<MetricsRow> PostgresStore::get_metrics(const std::string& agent_id, int limit)
{
    if (limit <= 0)
        return {}; // same on every backend: a non-positive limit returns nothing
    const auto p_lim = s(limit);
    const char* params[] = {agent_id.c_str(), p_lim.c_str()};
    Res res(conn_.exec_params("SELECT agent_id,timestamp_ms,metrics_cbor FROM metrics WHERE agent_id=$1 "
                              "ORDER BY timestamp_ms DESC,id DESC LIMIT $2;",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_metrics");
    std::vector<MetricsRow> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        MetricsRow r;
        r.agent_id = col(res.r, i, 0);
        r.timestamp_ms = col_int64(res.r, i, 1);
        r.metrics_cbor = col_bytea(res.r, i, 2);
        out.push_back(std::move(r));
    }
    return out;
}

std::vector<MetricsRow> PostgresStore::get_metrics_in_window(const std::string& agent_id, int64_t since_ms,
                                                             int64_t until_ms, int limit)
{
    if (limit <= 0)
        return {};
    // The newest `limit` rows (a baseline built from stale data is wrong),
    // returned oldest first: identical to SqliteStore.
    const auto p_since = s(since_ms);
    const auto p_until = s(until_ms);
    const auto p_lim = s(limit);
    const char* params[] = {agent_id.c_str(), p_since.c_str(), p_until.c_str(), p_lim.c_str()};
    Res res(conn_.exec_params("SELECT agent_id,timestamp_ms,metrics_cbor FROM ("
                              "SELECT id,agent_id,timestamp_ms,metrics_cbor FROM metrics "
                              "WHERE agent_id=$1 AND timestamp_ms>=$2 AND timestamp_ms<=$3 "
                              "ORDER BY timestamp_ms DESC,id DESC LIMIT $4) newest "
                              "ORDER BY timestamp_ms ASC,id ASC;",
                              4, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_metrics_in_window");
    std::vector<MetricsRow> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        MetricsRow r;
        r.agent_id = col(res.r, i, 0);
        r.timestamp_ms = col_int64(res.r, i, 1);
        r.metrics_cbor = col_bytea(res.r, i, 2);
        out.push_back(std::move(r));
    }
    return out;
}

std::vector<MetricsRow> PostgresStore::latest_metrics()
{
    Res res(conn_.exec(R"(
        SELECT agent_id, timestamp_ms, metrics_cbor FROM (
            SELECT DISTINCT ON (m.agent_id) m.agent_id, m.timestamp_ms, m.metrics_cbor
            FROM metrics m
            ORDER BY m.agent_id, m.timestamp_ms DESC, m.id DESC
        ) latest
        ORDER BY agent_id COLLATE "C";
    )"));
    check_res(res.r, "latest_metrics");
    std::vector<MetricsRow> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        MetricsRow r;
        r.agent_id = col(res.r, i, 0);
        r.timestamp_ms = col_int64(res.r, i, 1);
        r.metrics_cbor = col_bytea(res.r, i, 2);
        out.push_back(std::move(r));
    }
    return out;
}

void PostgresStore::prune_metrics_before(int64_t cutoff_ms)
{
    // Batches keep each statement (and its locks and WAL) bounded on a large table.
    const auto p = s(cutoff_ms);
    const auto p_batch = s(kPruneBatchRows);
    const char* params[] = {p.c_str(), p_batch.c_str()};
    for (;;)
    {
        Res res(conn_.exec_params("DELETE FROM metrics WHERE id IN "
                                  "(SELECT id FROM metrics WHERE timestamp_ms<$1 LIMIT $2);",
                                  2, nullptr, params, nullptr, nullptr, 0));
        check_res(res.r, "prune_metrics_before");
        if (std::atoi(PQcmdTuples(res.r)) < kPruneBatchRows)
            return;
    }
}

void PostgresStore::prune_status_history_before(int64_t cutoff_ms)
{
    // The newest row per indicator is the indicator's current state: keep it.
    const auto p = s(cutoff_ms);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM status_history WHERE created_at<$1 AND id NOT IN "
                              "(SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator);",
                              1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "prune_status_history_before");
}

void PostgresStore::prune_alerts_before(int64_t cutoff_ms)
{
    // Open alerts (not acknowledged, not soft-deleted) are never pruned.
    const auto p = s(cutoff_ms);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM alerts WHERE created_at<$1 AND (acknowledged_at>0 OR deleted_at>0);", 1,
                              nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "prune_alerts_before");
}

void PostgresStore::prune_log_matches_before(int64_t cutoff_ms)
{
    const auto p = s(cutoff_ms);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM log_matches WHERE created_at<$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "prune_log_matches_before");
}

void PostgresStore::prune_silences_before(int64_t cutoff_ms)
{
    const auto p = s(cutoff_ms);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM silences WHERE until_ms<$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "prune_silences_before");
}

void PostgresStore::prune_maintenance_windows_before(int64_t cutoff_ms)
{
    const auto p = s(cutoff_ms);
    const char* params[] = {p.c_str()};
    Res res(
        conn_.exec_params("DELETE FROM maintenance_windows WHERE end_ms<$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "prune_maintenance_windows_before");
}

int64_t PostgresStore::count_metrics_in_window(const std::string& agent_id, int64_t since_ms, int64_t until_ms)
{
    const auto p_since = s(since_ms);
    const auto p_until = s(until_ms);
    const char* params[] = {agent_id.c_str(), p_since.c_str(), p_until.c_str()};
    Res res(
        conn_.exec_params("SELECT COUNT(*) FROM metrics WHERE agent_id=$1 AND timestamp_ms>=$2 AND timestamp_ms<=$3;",
                          3, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "count_metrics_in_window");
    return col_int64(res.r, 0, 0);
}

// ── Status history ────────────────────────────────────────────────────────────

void PostgresStore::insert_status_history(const StatusHistoryRow& row)
{
    const auto p_cat = s(row.created_at);
    const char* params[] = {row.agent_id.c_str(),   row.indicator.c_str(), row.old_status.c_str(),
                            row.new_status.c_str(), row.message.c_str(),   p_cat.c_str()};
    Res res(conn_.exec_params("INSERT INTO status_history(agent_id,indicator,old_status,new_status,message,created_at) "
                              "VALUES($1,$2,$3,$4,$5,$6);",
                              6, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "insert_status_history");
}

std::optional<StatusHistoryRow> PostgresStore::latest_status_for_indicator(const std::string& agent_id,
                                                                           const std::string& indicator)
{
    const char* params[] = {agent_id.c_str(), indicator.c_str()};
    Res res(conn_.exec_params(
        "SELECT id,agent_id,indicator,old_status,new_status,message,created_at "
        "FROM status_history WHERE agent_id=$1 AND indicator=$2 ORDER BY created_at DESC,id DESC LIMIT 1;",
        2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "latest_status_for_indicator");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return StatusHistoryRow{col_int64(res.r, 0, 0), col(res.r, 0, 1), col(res.r, 0, 2),      col(res.r, 0, 3),
                            col(res.r, 0, 4),       col(res.r, 0, 5), col_int64(res.r, 0, 6)};
}

std::vector<StatusHistoryRow> PostgresStore::latest_status_per_indicator(const std::string& agent_id)
{
    const char* params[] = {agent_id.c_str()};
    Res res(
        conn_.exec_params("SELECT id,agent_id,indicator,old_status,new_status,message,created_at FROM status_history "
                          "WHERE agent_id=$1 AND id IN (SELECT MAX(id) FROM status_history WHERE agent_id=$1 "
                          "GROUP BY indicator);",
                          1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "latest_status_per_indicator");
    std::vector<StatusHistoryRow> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col(res.r, i, 2), col(res.r, i, 3), col(res.r, i, 4),
                       col(res.r, i, 5), col_int64(res.r, i, 6)});
    return out;
}

std::vector<IndicatorStatusRow> PostgresStore::latest_indicator_status_all()
{
    // MAX(id) is the newest row of each (agent, indicator); "C" collation keeps the order the same as SQLite's.
    Res res(conn_.exec("SELECT agent_id,indicator,new_status FROM status_history WHERE id IN "
                       "(SELECT MAX(id) FROM status_history GROUP BY agent_id, indicator) "
                       "ORDER BY agent_id COLLATE \"C\", indicator COLLATE \"C\";"));
    check_res(res.r, "latest_indicator_status_all");
    std::vector<IndicatorStatusRow> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col(res.r, i, 0), col(res.r, i, 1), col(res.r, i, 2)});
    return out;
}

std::vector<StatusHistoryRow> PostgresStore::list_status_history(const std::string& agent_id, int limit)
{
    if (limit <= 0)
        return {};
    const auto p_lim = s(limit);
    const char* params[] = {agent_id.c_str(), p_lim.c_str()};
    Res res(conn_.exec_params("SELECT id,agent_id,indicator,old_status,new_status,message,created_at "
                              "FROM status_history WHERE agent_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2;",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "list_status_history");
    std::vector<StatusHistoryRow> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col(res.r, i, 2), col(res.r, i, 3), col(res.r, i, 4),
                       col(res.r, i, 5), col_int64(res.r, i, 6)});
    return out;
}

// ── Pending status ────────────────────────────────────────────────────────────

std::optional<PendingStatusRecord> PostgresStore::get_pending_status(const std::string& agent_id,
                                                                     const std::string& indicator)
{
    const char* params[] = {agent_id.c_str(), indicator.c_str()};
    Res res(conn_.exec_params(
        "SELECT agent_id,indicator,target_status,count FROM pending_status WHERE agent_id=$1 AND indicator=$2;", 2,
        nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_pending_status");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return PendingStatusRecord{col(res.r, 0, 0), col(res.r, 0, 1), col(res.r, 0, 2), col_int(res.r, 0, 3)};
}

void PostgresStore::set_pending_status(const std::string& agent_id, const std::string& indicator,
                                       const std::string& target_status, int count)
{
    const auto p_count = s(count);
    const char* params[] = {agent_id.c_str(), indicator.c_str(), target_status.c_str(), p_count.c_str()};
    Res res(conn_.exec_params(R"(
        INSERT INTO pending_status(agent_id,indicator,target_status,count)
        VALUES($1,$2,$3,$4)
        ON CONFLICT(agent_id,indicator) DO UPDATE SET target_status=$3,count=$4;
    )",
                              4, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "set_pending_status");
}

void PostgresStore::clear_pending_status(const std::string& agent_id, const std::string& indicator)
{
    const char* params[] = {agent_id.c_str(), indicator.c_str()};
    Res res(conn_.exec_params("DELETE FROM pending_status WHERE agent_id=$1 AND indicator=$2;", 2, nullptr, params,
                              nullptr, nullptr, 0));
    check_res(res.r, "clear_pending_status");
}

// ── Alerts ────────────────────────────────────────────────────────────────────

int64_t PostgresStore::insert_alert(const AlertRecord& alert)
{
    const auto p_cat = s(alert.created_at);
    const auto p_aat = s(alert.acknowledged_at);
    const auto p_dat = s(alert.deleted_at);
    const auto p_eat = s(alert.escalated_at);
    const char* params[] = {alert.agent_id.c_str(),
                            alert.indicator.c_str(),
                            alert.old_status.c_str(),
                            alert.new_status.c_str(),
                            alert.message.c_str(),
                            p_cat.c_str(),
                            alert.acknowledged_by.c_str(),
                            p_aat.c_str(),
                            p_dat.c_str(),
                            alert.note.c_str(),
                            p_eat.c_str(),
                            alert.runbook_url.c_str()};
    Res res(conn_.exec_params(R"(
        INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,
            acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
        RETURNING alert_id;
    )",
                              12, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "insert_alert");
    return col_int64(res.r, 0, 0);
}

int64_t PostgresStore::insert_heartbeat_alert_if_absent(const AlertRecord& alert)
{
    // READ COMMITTED lets two server nodes both see "no live alert" and both
    // insert. A transaction-scoped advisory lock keyed on the agent serialises
    // them: the second node waits, then its INSERT's fresh snapshot sees the
    // first node's committed row. No unique index, so this also works on a
    // database that already holds duplicates. (SQLite has a single writer, so
    // its single statement is enough.)
    postgres::Transaction tx(conn_);
    {
        const std::string lock_key = "thewatcher:heartbeat:" + alert.agent_id;
        const char* lock_params[] = {lock_key.c_str()};
        Res lock(conn_.exec_params("SELECT pg_advisory_xact_lock(hashtext($1));", 1, nullptr, lock_params, nullptr,
                                   nullptr, 0));
        check_res(lock.r, "insert_heartbeat_alert_if_absent lock");
    }
    const auto p_cat = s(alert.created_at);
    const auto p_aat = s(alert.acknowledged_at);
    const auto p_dat = s(alert.deleted_at);
    const auto p_eat = s(alert.escalated_at);
    const char* params[] = {alert.agent_id.c_str(),
                            alert.old_status.c_str(),
                            alert.new_status.c_str(),
                            alert.message.c_str(),
                            p_cat.c_str(),
                            alert.acknowledged_by.c_str(),
                            p_aat.c_str(),
                            p_dat.c_str(),
                            alert.note.c_str(),
                            p_eat.c_str(),
                            alert.runbook_url.c_str()};
    Res res(conn_.exec_params(R"(
        INSERT INTO alerts(agent_id,indicator,old_status,new_status,message,created_at,
            acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url)
        SELECT $1::text,'Heartbeat',$2,$3,$4,$5::bigint,$6,$7::bigint,$8::bigint,$9,$10::bigint,$11
        WHERE NOT EXISTS (
            SELECT 1 FROM alerts WHERE agent_id=$1::text AND indicator='Heartbeat' AND deleted_at=0
        )
        RETURNING alert_id;
    )",
                              11, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "insert_heartbeat_alert_if_absent");
    const int64_t alert_id = PQntuples(res.r) > 0 ? col_int64(res.r, 0, 0) : 0;
    tx.commit();
    return alert_id;
}

namespace
{
    constexpr const char* ALERT_SELECT =
        "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,"
        "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url FROM alerts";
} // namespace

std::vector<AlertRecord> PostgresStore::list_alerts(bool include_deleted)
{
    const char* sql = include_deleted ? "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,"
                                        "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url "
                                        "FROM alerts ORDER BY created_at DESC,alert_id DESC;"
                                      : "SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,"
                                        "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url "
                                        "FROM alerts WHERE deleted_at=0 ORDER BY created_at DESC,alert_id DESC;";
    Res res(conn_.exec(sql));
    check_res(res.r, "list_alerts");
    std::vector<AlertRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(row_to_alert(res.r, i));
    return out;
}

std::vector<AlertRecord> PostgresStore::list_unacknowledged_alerts()
{
    Res res(conn_.exec("SELECT alert_id,agent_id,indicator,old_status,new_status,message,created_at,"
                       "acknowledged_by,acknowledged_at,deleted_at,note,escalated_at,runbook_url "
                       "FROM alerts WHERE deleted_at=0 AND acknowledged_at=0 ORDER BY created_at DESC,alert_id DESC;"));
    check_res(res.r, "list_unacknowledged_alerts");
    std::vector<AlertRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(row_to_alert(res.r, i));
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

std::vector<AlertRecord> PostgresStore::query_alerts(const AlertQuery& query)
{
    std::string sql = ALERT_JOIN_SELECT;
    sql += " WHERE TRUE";
    // Parameters are collected in order; each placeholder gets the next number.
    std::vector<std::string> values;
    const auto placeholder = [&values](std::string value) {
        values.push_back(std::move(value));
        return "$" + std::to_string(values.size());
    };
    if (!query.include_deleted)
        sql += " AND a.deleted_at=0";
    if (query.unacknowledged_only)
        sql += " AND a.acknowledged_at=0";
    if (query.visible_to_user_id > 0)
        sql += " AND a.agent_id IN (SELECT ag.agent_id FROM agent_groups ag JOIN user_groups ug ON "
               "ug.group_id=ag.group_id WHERE ug.user_id=" +
               placeholder(s(query.visible_to_user_id)) + "::bigint)";
    if (!query.alert_ids.empty())
    {
        // A PostgreSQL array literal such as {1,2,3}.
        std::string ids = "{";
        for (std::size_t i = 0; i < query.alert_ids.size(); ++i)
            ids += (i ? "," : "") + std::to_string(query.alert_ids[i]);
        ids += "}";
        sql += " AND a.alert_id = ANY(" + placeholder(ids) + "::bigint[])";
    }
    if (query.before)
        sql += " AND (a.created_at,a.alert_id) < (" + placeholder(s(query.before->created_at)) + "::bigint," +
               placeholder(s(query.before->alert_id)) + "::bigint)";
    sql += " ORDER BY a.created_at DESC,a.alert_id DESC";
    if (query.limit > 0)
        sql += " LIMIT " + placeholder(s(query.limit)) + "::bigint";
    if (query.offset > 0)
        sql += " OFFSET " + placeholder(s(query.offset)) + "::bigint";
    sql += ";";

    std::vector<const char*> params;
    for (const auto& v : values)
        params.push_back(v.c_str());
    Res res(
        conn_.exec_params(sql.c_str(), static_cast<int>(params.size()), nullptr, params.data(), nullptr, nullptr, 0));
    check_res(res.r, "query_alerts");
    std::vector<AlertRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(row_to_alert(res.r, i));
    return out;
}

std::optional<AlertRecord> PostgresStore::get_alert(int64_t alert_id)
{
    const std::string sql = std::string(ALERT_JOIN_SELECT) + " WHERE a.alert_id=$1;";
    const auto p = s(alert_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params(sql.c_str(), 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_alert");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return row_to_alert(res.r, 0);
}

void PostgresStore::acknowledge_alert(int64_t alert_id, const std::string& username, int64_t acknowledged_at,
                                      const std::string& note)
{
    const auto p_id = s(alert_id);
    const auto p_aat = s(acknowledged_at);
    const char* params[] = {username.c_str(), p_aat.c_str(), note.c_str(), p_id.c_str()};
    Res res(conn_.exec_params(
        "UPDATE alerts SET acknowledged_by=$1,acknowledged_at=$2,note=$3 WHERE alert_id=$4 AND deleted_at=0;", 4,
        nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "acknowledge_alert");
}

void PostgresStore::bulk_acknowledge_alerts(const std::vector<int64_t>& alert_ids, const std::string& username,
                                            int64_t acknowledged_at, const std::string& note)
{
    // All or nothing: a failure part-way must not leave half the alerts changed.
    postgres::Transaction tx(conn_);
    for (const auto id : alert_ids)
        acknowledge_alert(id, username, acknowledged_at, note);
    tx.commit();
}

void PostgresStore::soft_delete_alert(int64_t alert_id, int64_t deleted_at)
{
    const auto p_id = s(alert_id);
    const auto p_dat = s(deleted_at);
    const char* params[] = {p_dat.c_str(), p_id.c_str()};
    Res res(conn_.exec_params("UPDATE alerts SET deleted_at=$1 WHERE alert_id=$2;", 2, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "soft_delete_alert");
}

void PostgresStore::bulk_soft_delete_alerts(const std::vector<int64_t>& alert_ids, int64_t deleted_at)
{
    postgres::Transaction tx(conn_);
    for (const auto id : alert_ids)
        soft_delete_alert(id, deleted_at);
    tx.commit();
}

void PostgresStore::clear_active_alerts_for_agent(const std::string& agent_id, int64_t cleared_at)
{
    const auto p_cat = s(cleared_at);
    const char* params[] = {p_cat.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params("UPDATE alerts SET acknowledged_by='maintenance',acknowledged_at=$1 "
                              "WHERE agent_id=$2 AND acknowledged_at=0 AND deleted_at=0;",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "clear_active_alerts_for_agent");
}

std::vector<std::string> PostgresStore::get_offline_unalerted_agent_ids()
{
    Res res(conn_.exec(R"(
        SELECT a.agent_id FROM agents a WHERE a.approved=TRUE AND a.connected=FALSE
        AND a.maintenance=FALSE AND a.last_seen>0
        AND NOT EXISTS (
            SELECT 1 FROM alerts al WHERE al.agent_id=a.agent_id
            AND al.indicator='Heartbeat' AND al.deleted_at=0
        );
    )"));
    check_res(res.r, "get_offline_unalerted_agent_ids");
    std::vector<std::string> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(col(res.r, i, 0));
    return out;
}

bool PostgresStore::has_open_alert(const std::string& agent_id, const std::string& indicator,
                                   const std::string& new_status)
{
    const char* params[] = {agent_id.c_str(), indicator.c_str(), new_status.c_str()};
    Res res(conn_.exec_params("SELECT 1 FROM alerts WHERE agent_id=$1 AND indicator=$2 AND new_status=$3 "
                              "AND deleted_at=0 AND acknowledged_at=0 LIMIT 1;",
                              3, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "has_open_alert");
    return PQntuples(res.r) > 0;
}

void PostgresStore::archive_heartbeat_alerts_for_agent(const std::string& agent_id, int64_t deleted_at)
{
    const auto p_dat = s(deleted_at);
    const char* params[] = {p_dat.c_str(), agent_id.c_str()};
    Res res(conn_.exec_params(
        "UPDATE alerts SET deleted_at=$1 WHERE agent_id=$2 AND indicator='Heartbeat' AND deleted_at=0;", 2, nullptr,
        params, nullptr, nullptr, 0));
    check_res(res.r, "archive_heartbeat_alerts_for_agent");
}

void PostgresStore::escalate_old_alerts(int64_t cutoff_ms, int64_t now_ms)
{
    const auto p_now = s(now_ms);
    const auto p_cutoff = s(cutoff_ms);
    const char* params[] = {p_now.c_str(), p_cutoff.c_str()};
    Res res(conn_.exec_params("UPDATE alerts SET escalated_at=$1 WHERE deleted_at=0 AND acknowledged_at=0 "
                              "AND escalated_at=0 AND created_at<$2;",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "escalate_old_alerts");
}

// ── Maintenance windows ───────────────────────────────────────────────────────

int64_t PostgresStore::create_maintenance_window(const MaintenanceWindowRecord& rec)
{
    const auto p_start = s(rec.start_ms);
    const auto p_end = s(rec.end_ms);
    const auto p_cat = s(rec.created_at);
    const char* params[] = {rec.agent_id.c_str(), p_start.c_str(),        p_end.c_str(),
                            rec.reason.c_str(),   rec.created_by.c_str(), p_cat.c_str()};
    Res res(conn_.exec_params("INSERT INTO maintenance_windows(agent_id,start_ms,end_ms,reason,created_by,created_at) "
                              "VALUES($1,$2,$3,$4,$5,$6) RETURNING window_id;",
                              6, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_maintenance_window");
    return col_int64(res.r, 0, 0);
}

std::vector<MaintenanceWindowRecord> PostgresStore::list_maintenance_windows()
{
    Res res(conn_.exec("SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at "
                       "FROM maintenance_windows ORDER BY start_ms DESC,window_id DESC;"));
    check_res(res.r, "list_maintenance_windows");
    std::vector<MaintenanceWindowRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col_int64(res.r, i, 2), col_int64(res.r, i, 3),
                       col(res.r, i, 4), col(res.r, i, 5), col_int64(res.r, i, 6)});
    return out;
}

void PostgresStore::delete_maintenance_window(int64_t window_id)
{
    const auto p = s(window_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM maintenance_windows WHERE window_id=$1;", 1, nullptr, params, nullptr,
                              nullptr, 0));
    check_res(res.r, "delete_maintenance_window");
}

std::vector<MaintenanceWindowRecord> PostgresStore::active_maintenance_windows(int64_t now_ms)
{
    const auto p = s(now_ms);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params(
        "SELECT window_id,agent_id,start_ms,end_ms,reason,created_by,created_at "
        "FROM maintenance_windows WHERE start_ms<=$1 AND end_ms>$1 ORDER BY start_ms DESC,window_id DESC;",
        1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "active_maintenance_windows");
    std::vector<MaintenanceWindowRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col_int64(res.r, i, 2), col_int64(res.r, i, 3),
                       col(res.r, i, 4), col(res.r, i, 5), col_int64(res.r, i, 6)});
    return out;
}

// ── Settings ──────────────────────────────────────────────────────────────────

std::string PostgresStore::get_setting(const std::string& key, const std::string& fallback)
{
    const char* params[] = {key.c_str()};
    Res res(
        conn_.exec_params("SELECT value FROM server_settings WHERE key=$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_setting");
    if (PQntuples(res.r) == 0)
        return fallback;
    return col(res.r, 0, 0);
}

void PostgresStore::set_setting(const std::string& key, const std::string& value)
{
    const char* params[] = {key.c_str(), value.c_str()};
    Res res(conn_.exec_params("INSERT INTO server_settings(key,value) VALUES($1,$2) "
                              "ON CONFLICT(key) DO UPDATE SET value=$2;",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "set_setting");
}

// ── Silences ──────────────────────────────────────────────────────────────────

int64_t PostgresStore::create_silence(const SilenceRecord& rec)
{
    const auto p_until = s(rec.until_ms);
    const auto p_cat = s(rec.created_at);
    const char* params[] = {rec.agent_id.c_str(), rec.indicator.c_str(),  rec.reason.c_str(),
                            p_until.c_str(),      rec.created_by.c_str(), p_cat.c_str()};
    Res res(conn_.exec_params("INSERT INTO silences(agent_id,indicator,reason,until_ms,created_by,created_at) "
                              "VALUES($1,$2,$3,$4,$5,$6) RETURNING silence_id;",
                              6, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_silence");
    return col_int64(res.r, 0, 0);
}

std::vector<SilenceRecord> PostgresStore::list_silences()
{
    Res res(conn_.exec("SELECT silence_id,agent_id,indicator,reason,until_ms,created_by,created_at "
                       "FROM silences ORDER BY created_at DESC,silence_id DESC;"));
    check_res(res.r, "list_silences");
    std::vector<SilenceRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back({col_int64(res.r, i, 0), col(res.r, i, 1), col(res.r, i, 2), col(res.r, i, 3),
                       col_int64(res.r, i, 4), col(res.r, i, 5), col_int64(res.r, i, 6)});
    return out;
}

void PostgresStore::delete_silence(int64_t silence_id)
{
    const auto p = s(silence_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM silences WHERE silence_id=$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "delete_silence");
}

bool PostgresStore::is_silenced(const std::string& agent_id, const std::string& indicator, int64_t now_ms)
{
    const auto p_now = s(now_ms);
    const char* params[] = {agent_id.c_str(), indicator.c_str(), p_now.c_str()};
    Res res(conn_.exec_params(R"(
        SELECT 1 FROM silences
        WHERE (agent_id=$1 OR agent_id='*')
          AND (indicator=$2 OR indicator='*')
          AND until_ms>$3
        LIMIT 1;
    )",
                              3, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "is_silenced");
    return PQntuples(res.r) > 0;
}

// ── Log matches ───────────────────────────────────────────────────────────────

void PostgresStore::insert_log_match(const LogMatchRecord& rec)
{
    const auto p_cat = s(rec.created_at);
    const char* params[] = {rec.agent_id.c_str(),     rec.indicator_name.c_str(), rec.path.c_str(),
                            rec.matched_line.c_str(), rec.severity.c_str(),       p_cat.c_str()};
    Res res(conn_.exec_params("INSERT INTO log_matches(agent_id,indicator_name,path,matched_line,severity,created_at) "
                              "VALUES($1,$2,$3,$4,$5,$6);",
                              6, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "insert_log_match");
}

std::vector<LogMatchRecord> PostgresStore::list_log_matches(const std::string& agent_id, int limit)
{
    if (limit <= 0)
        return {};
    const auto p_lim = s(limit);
    const char* params[] = {agent_id.c_str(), p_lim.c_str()};
    Res res(conn_.exec_params("SELECT match_id,agent_id,indicator_name,path,matched_line,severity,created_at "
                              "FROM log_matches WHERE agent_id=$1 ORDER BY created_at DESC,match_id DESC LIMIT $2;",
                              2, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "list_log_matches");
    std::vector<LogMatchRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        LogMatchRecord r;
        r.match_id = col_int64(res.r, i, 0);
        r.agent_id = col(res.r, i, 1);
        r.indicator_name = col(res.r, i, 2);
        r.path = col(res.r, i, 3);
        r.matched_line = col(res.r, i, 4);
        r.severity = col(res.r, i, 5);
        r.created_at = col_int64(res.r, i, 6);
        out.push_back(std::move(r));
    }
    return out;
}

// ── Views ─────────────────────────────────────────────────────────────────────

namespace
{
    ViewRecord pg_row_to_view(PGresult* r, int row)
    {
        ViewRecord v;
        v.view_id = col_int64(r, row, 0);
        v.name = col(r, row, 1);
        v.owner_user_id = col_int64(r, row, 2);
        v.owner_username = col(r, row, 3);
        v.is_public = col_bool(r, row, 4);
        v.group_id = col_int64(r, row, 5);
        v.created_at = col_int64(r, row, 6);
        try
        {
            const auto cfg = nlohmann::json::parse(col(r, row, 7));
            if (cfg.contains("agent_ids") && cfg["agent_ids"].is_array())
                v.agent_ids = cfg["agent_ids"].get<std::vector<std::string>>();
            if (v.group_id == 0 && cfg.contains("group_id"))
                v.group_id = cfg["group_id"].get<int64_t>();
        }
        catch (...)
        {
        }
        return v;
    }
} // namespace

int64_t PostgresStore::create_view(const ViewRecord& rec)
{
    nlohmann::json cfg;
    cfg["agent_ids"] = rec.agent_ids;
    cfg["group_id"] = rec.group_id;
    const auto cfg_json = cfg.dump();
    const auto p_uid = s(rec.owner_user_id);
    const auto p_pub = s(rec.is_public);
    const auto p_group = s(rec.group_id);
    const auto p_cat = s(rec.created_at);
    const char* params[] = {rec.name.c_str(), p_uid.c_str(),    p_pub.c_str(),
                            p_group.c_str(),  cfg_json.c_str(), p_cat.c_str()};
    Res res(conn_.exec_params("INSERT INTO views(name,owner_user_id,is_public,group_id,config_json,created_at) "
                              "VALUES($1,$2,$3::boolean,$4,$5,$6) RETURNING view_id;",
                              6, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_view");
    return col_int64(res.r, 0, 0);
}

std::optional<ViewRecord> PostgresStore::get_view(int64_t view_id)
{
    const auto p = s(view_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params(R"(
        SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.username,''),v.is_public,v.group_id,v.created_at,v.config_json
        FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id
        WHERE v.view_id=$1;
    )",
                              1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_view");
    if (PQntuples(res.r) == 0)
        return std::nullopt;
    return pg_row_to_view(res.r, 0);
}

std::vector<ViewRecord> PostgresStore::list_views(int64_t user_id)
{
    const auto p = s(user_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params(R"(
        SELECT v.view_id,v.name,v.owner_user_id,COALESCE(u.username,''),v.is_public,v.group_id,v.created_at,v.config_json
        FROM views v LEFT JOIN users u ON u.user_id=v.owner_user_id
        WHERE $1::bigint <= 0 OR v.owner_user_id=$1 OR v.is_public=TRUE
           OR EXISTS (SELECT 1 FROM user_groups ug WHERE ug.user_id=$1 AND ug.group_id=v.group_id)
        ORDER BY v.created_at ASC,v.view_id ASC;
    )",
                              1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "list_views");
    std::vector<ViewRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
        out.push_back(pg_row_to_view(res.r, i));
    return out;
}

void PostgresStore::update_view(const ViewRecord& rec)
{
    nlohmann::json cfg;
    cfg["agent_ids"] = rec.agent_ids;
    cfg["group_id"] = rec.group_id;
    const auto cfg_json = cfg.dump();
    const auto p_pub = s(rec.is_public);
    const auto p_group = s(rec.group_id);
    const auto p_id = s(rec.view_id);
    const char* params[] = {rec.name.c_str(), p_pub.c_str(), p_group.c_str(), cfg_json.c_str(), p_id.c_str()};
    Res res(
        conn_.exec_params("UPDATE views SET name=$1,is_public=$2::boolean,group_id=$3,config_json=$4 WHERE view_id=$5;",
                          5, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "update_view");
}

void PostgresStore::delete_view(int64_t view_id)
{
    const auto p = s(view_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM views WHERE view_id=$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "delete_view");
}

// ── Runbooks ──────────────────────────────────────────────────────────────────

int64_t PostgresStore::create_runbook(const RunbookRecord& rec)
{
    const auto p_cat = s(rec.created_at);
    const char* params[] = {rec.agent_id.c_str(), rec.indicator.c_str(), rec.status.c_str(),     rec.url.c_str(),
                            rec.markdown.c_str(), rec.notes.c_str(),     rec.created_by.c_str(), p_cat.c_str()};
    Res res(
        conn_.exec_params("INSERT INTO runbooks(agent_id,indicator,status,url,markdown,notes,created_by,created_at) "
                          "VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING runbook_id;",
                          8, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "create_runbook");
    return col_int64(res.r, 0, 0);
}

std::vector<RunbookRecord> PostgresStore::list_runbooks()
{
    Res res(conn_.exec("SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at "
                       "FROM runbooks ORDER BY created_at ASC,runbook_id ASC;"));
    check_res(res.r, "list_runbooks");
    std::vector<RunbookRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        RunbookRecord r;
        r.runbook_id = col_int64(res.r, i, 0);
        r.agent_id = col(res.r, i, 1);
        r.indicator = col(res.r, i, 2);
        r.status = col(res.r, i, 3);
        r.url = col(res.r, i, 4);
        r.markdown = col(res.r, i, 5);
        r.notes = col(res.r, i, 6);
        r.created_by = col(res.r, i, 7);
        r.created_at = col_int64(res.r, i, 8);
        out.push_back(std::move(r));
    }
    return out;
}

void PostgresStore::delete_runbook(int64_t runbook_id)
{
    const auto p = s(runbook_id);
    const char* params[] = {p.c_str()};
    Res res(conn_.exec_params("DELETE FROM runbooks WHERE runbook_id=$1;", 1, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "delete_runbook");
}

std::vector<RunbookRecord> PostgresStore::get_runbook_candidates(const std::string& agent_id,
                                                                 const std::string& indicator,
                                                                 const std::string& status)
{
    // SEC-11 and #53: same selection rules as SqliteStore::get_runbook_candidates.
    const auto kind = indicators::kind_of(indicator);
    const auto kind_param = indicators::is_known_kind(kind) ? kind : indicator;
    const char* params[] = {agent_id.c_str(), indicator.c_str(), kind_param.c_str(), status.c_str()};
    Res res(conn_.exec_params(R"(
        SELECT runbook_id,agent_id,indicator,status,url,markdown,notes,created_by,created_at
        FROM runbooks
        WHERE (agent_id=$1 OR agent_id='') AND (indicator=$2 OR indicator=$3 OR indicator='*') AND status=$4
        ORDER BY CASE WHEN agent_id='' THEN 1 ELSE 0 END,
                 CASE WHEN indicator=$2 THEN 0 WHEN indicator=$3 THEN 1 ELSE 2 END, runbook_id DESC;
    )",
                              4, nullptr, params, nullptr, nullptr, 0));
    check_res(res.r, "get_runbook_candidates");
    std::vector<RunbookRecord> out;
    for (int i = 0; i < PQntuples(res.r); ++i)
    {
        RunbookRecord r;
        r.runbook_id = col_int64(res.r, i, 0);
        r.agent_id = col(res.r, i, 1);
        r.indicator = col(res.r, i, 2);
        r.status = col(res.r, i, 3);
        r.url = col(res.r, i, 4);
        r.markdown = col(res.r, i, 5);
        r.notes = col(res.r, i, 6);
        r.created_by = col(res.r, i, 7);
        r.created_at = col_int64(res.r, i, 8);
        out.push_back(std::move(r));
    }
    return out;
}

std::optional<RunbookRecord> PostgresStore::get_runbook(const std::string& agent_id, const std::string& indicator,
                                                        const std::string& status)
{
    auto candidates = get_runbook_candidates(agent_id, indicator, status);
    if (candidates.empty())
        return std::nullopt;
    return std::move(candidates.front());
}

} // namespace thewatcher::server

#endif // HAVE_LIBPQ
