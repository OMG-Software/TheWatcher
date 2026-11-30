// PostgreSQL-specific store behaviour: migration, reconnection, schema
// handling and multi-node use. The shared Store contract (every scenario in
// store_test.cpp) is run against PostgreSQL by the store_postgres_suite test.
//
// Each scenario gets its own throwaway schema (postgres_test_support.hpp), so
// the tests are isolated, order-independent and safe to re-run on a used
// database. See docs/development.md for how to point them at a server.
#ifdef HAVE_LIBPQ

#include "../server/postgres_raii.hpp"
#include "../server/session_token.hpp"
#include "../server/store_postgres.hpp"
#include "../server/store_synchronized.hpp"
#include "postgres_test_support.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <libpq-fe.h>

using namespace thewatcher;
using namespace thewatcher::server;
using thewatcher::server::test::run_sql;
using thewatcher::server::test::TestSchema;

namespace
{

// A conninfo value in single quotes, with backslash and quote escaped as libpq
// expects in keyword/value form.
std::string quote_conninfo_value(std::string_view value)
{
    std::string quoted = "'";
    for (const char c : value)
    {
        if (c == '\\' || c == '\'')
            quoted += '\\';
        quoted += c;
    }
    return quoted + "'";
}

// A name that is unique across runs: a per-process counter plus the clock.
// Uniqueness is all the tests need, so there is no random source.
std::string unique_name(const std::string& prefix)
{
    static std::atomic<unsigned> counter{0};
    const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
    return prefix + std::to_string(ticks) + "-" + std::to_string(counter++);
}

// Returns `dsn` with `extra` added to its server `options` (after any it
// already has). libpq parses the DSN, so keyword/value and URI forms both
// work; the result is always keyword/value. Throws std::invalid_argument if
// libpq cannot parse the DSN.
std::string dsn_with_server_options(const std::string& dsn, const std::string& extra)
{
    char* error = nullptr;
    const std::unique_ptr<PQconninfoOption, decltype(&PQconninfoFree)> parsed(PQconninfoParse(dsn.c_str(), &error),
                                                                              &PQconninfoFree);
    const std::unique_ptr<char, decltype(&PQfreemem)> error_owner(error, &PQfreemem);
    if (!parsed)
        throw std::invalid_argument(std::string("test DSN does not parse: ") +
                                    (error != nullptr ? error : "out of memory"));
    std::string options = extra;
    std::string result;
    // Only settings the DSN names have a value; libpq fills in no defaults.
    for (const PQconninfoOption* option = parsed.get(); option->keyword != nullptr; ++option)
    {
        if (option->val == nullptr)
            continue;
        if (std::string_view(option->keyword) == "options")
        {
            if (*option->val != '\0')
                options = std::string(option->val) + " " + extra;
            continue;
        }
        result += std::string(option->keyword) + "=" + quote_conninfo_value(option->val) + " ";
    }
    return result + "options=" + quote_conninfo_value(options);
}

// Every setting a conninfo string (keyword/value or URI form) names, parsed by
// libpq itself. An unparsable string gives an empty map.
std::map<std::string, std::string> conninfo_settings(const std::string& dsn)
{
    char* error = nullptr;
    const std::unique_ptr<PQconninfoOption, decltype(&PQconninfoFree)> parsed(PQconninfoParse(dsn.c_str(), &error),
                                                                              &PQconninfoFree);
    const std::unique_ptr<char, decltype(&PQfreemem)> error_owner(error, &PQfreemem);
    std::map<std::string, std::string> settings;
    if (!parsed)
        return settings;
    for (const PQconninfoOption* option = parsed.get(); option->keyword != nullptr; ++option)
        if (option->val != nullptr)
            settings[option->keyword] = option->val;
    return settings;
}

// A clock that always reads `ms`.
thewatcher::server::WallClock fixed_clock(int64_t ms)
{
    return [ms] {
        return ms;
    };
}

// A clock that reads `first` once and `later` on every read after that, so a
// store that reads the clock only once never sees `later`. The flag is shared
// so copies of the clock agree on whether it has been read.
thewatcher::server::WallClock clock_reaching(int64_t first, int64_t later)
{
    auto read_before = std::make_shared<bool>(false);
    return [first, later, read_before] {
        if (*read_before)
            return later;
        *read_before = true;
        return first;
    };
}

AgentRecord make_agent(const std::string& id)
{
    AgentRecord r;
    r.agent_id = id;
    r.hostname = "host-" + id;
    r.platform = "linux";
    r.curve_public_key_z85 = std::string(40, 'A');
    r.collection_interval = 30;
    r.process_limit = 50;
    r.first_seen = 1000;
    r.last_seen = 1000;
    return r;
}

// Runs a query that returns one value and returns it as text.
std::string query_scalar(const std::string& sql)
{
    postgres::Connection conn(test::postgres_test_dsn());
    PGresult* res = PQexec(conn, sql.c_str());
    std::string value;
    if (PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) > 0 && !PQgetisnull(res, 0, 0))
        value = PQgetvalue(res, 0, 0);
    PQclear(res);
    return value;
}

AlertRecord heartbeat_alert(const std::string& agent_id)
{
    AlertRecord alert;
    alert.agent_id = agent_id;
    alert.indicator = "Heartbeat";
    alert.old_status = "green";
    alert.new_status = "red";
    alert.created_at = 2000;
    return alert;
}

} // namespace

// ── Connecting ───────────────────────────────────────────────────────────────

SCENARIO("[postgres] Opening a store on an unreachable server fails with an error")
{
    GIVEN("a DSN that points at a closed port")
    {
        WHEN("a PostgresStore is constructed")
        {
            THEN("it throws instead of returning a half-usable store")
            {
                REQUIRE_THROWS(PostgresStore("host=127.0.0.1 port=1 dbname=none user=none connect_timeout=2"));
            }
        }
    }
}

// ── Migration ────────────────────────────────────────────────────────────────

SCENARIO("[postgres] A database created by an older version is migrated in place")
{
    test::TestSchema schema;
    GIVEN("a legacy schema whose tables lack the newer columns, holding one row each")
    {
        const auto& n = schema.name();
        run_sql("CREATE TABLE " + n +
                ".agents (agent_id TEXT PRIMARY KEY, hostname TEXT NOT NULL DEFAULT '', "
                "platform TEXT NOT NULL DEFAULT '', curve_public_key_z85 TEXT NOT NULL DEFAULT '', "
                "approved BOOLEAN NOT NULL DEFAULT FALSE, first_seen BIGINT NOT NULL DEFAULT 0, "
                "last_seen BIGINT NOT NULL DEFAULT 0)");
        run_sql("INSERT INTO " + n +
                ".agents(agent_id,hostname,approved,first_seen,last_seen) "
                "VALUES('old-agent','old-host',TRUE,5,6)");
        run_sql("CREATE TABLE " + n +
                ".alerts (alert_id BIGSERIAL PRIMARY KEY, "
                "agent_id TEXT NOT NULL REFERENCES " +
                n +
                ".agents(agent_id) ON DELETE CASCADE, "
                "indicator TEXT NOT NULL, old_status TEXT NOT NULL, new_status TEXT NOT NULL, "
                "message TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, "
                "acknowledged_by TEXT NOT NULL DEFAULT '', acknowledged_at BIGINT NOT NULL DEFAULT 0, "
                "deleted_at BIGINT NOT NULL DEFAULT 0)");
        run_sql("INSERT INTO " + n +
                ".alerts(agent_id,indicator,old_status,new_status,created_at) "
                "VALUES('old-agent','cpu','green','red',7)");
        run_sql("CREATE TABLE " + n +
                ".runbooks (runbook_id BIGSERIAL PRIMARY KEY, "
                "indicator TEXT NOT NULL DEFAULT '*', status TEXT NOT NULL, url TEXT NOT NULL, "
                "notes TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', "
                "created_at BIGINT NOT NULL DEFAULT 0)");
        run_sql("INSERT INTO " + n + ".runbooks(indicator,status,url) VALUES('cpu','red','http://old')");

        WHEN("a store is opened on it")
        {
            PostgresStore store(schema.dsn());

            THEN("the old rows survive and the new columns carry their defaults")
            {
                const auto agent = store.get_agent("old-agent");
                REQUIRE(agent.has_value());
                CHECK(agent->hostname == "old-host");
                CHECK(agent->approved);
                CHECK(agent->collection_interval == 30);
                CHECK(agent->runbook_markdown.empty());

                const auto alerts = store.list_alerts(false);
                REQUIRE(alerts.size() == 1);
                CHECK(alerts[0].note.empty());
                CHECK(alerts[0].escalated_at == 0);

                const auto runbooks = store.list_runbooks();
                REQUIRE(runbooks.size() == 1);
                CHECK(runbooks[0].agent_id.empty());
                CHECK(runbooks[0].url == "http://old");
            }

            AND_WHEN("the migrated database is opened again")
            {
                THEN("the migration is idempotent")
                {
                    REQUIRE_NOTHROW(PostgresStore(schema.dsn()));
                    PostgresStore again(schema.dsn());
                    REQUIRE(again.get_agent("old-agent").has_value());
                }
            }
        }
    }
}

SCENARIO("[postgres] The store lives in the schema its search_path selects, not in public")
{
    test::TestSchema schema;
    GIVEN("a DSN whose search_path is a private schema")
    {
        WHEN("the store is opened twice (the second open re-runs every migration)")
        {
            PostgresStore first(schema.dsn());
            first.upsert_agent(make_agent("schema-agent"));

            THEN("the second open does not fail trying to re-add existing columns")
            {
                REQUIRE_NOTHROW(PostgresStore(schema.dsn()));
            }

            AND_THEN("the tables are in the private schema")
            {
                CHECK(query_scalar("SELECT count(*) FROM information_schema.tables WHERE table_schema='" +
                                   schema.name() + "' AND table_name='agents'") == "1");
                CHECK(query_scalar("SELECT count(*) FROM " + schema.name() + ".agents") == "1");
            }
        }
    }
}

SCENARIO("[postgres] The hot-path indexes exist")
{
    test::TestSchema schema;
    GIVEN("a freshly migrated store")
    {
        PostgresStore store(schema.dsn());

        THEN("the indexes for pruning, alert lookups, group cascades and sessions exist")
        {
            for (const char* index : {"idx_metrics_ts", "idx_alerts_agent_indicator", "idx_agent_groups_group",
                                      "idx_user_groups_group", "idx_sessions_expires", "idx_sessions_user"})
            {
                INFO(index);
                CHECK(query_scalar("SELECT count(*) FROM pg_indexes WHERE schemaname='" + schema.name() +
                                   "' AND indexname='" + index + "'") == "1");
            }
        }
    }
}

SCENARIO("[postgres] Several nodes starting at once migrate the schema exactly once")
{
    test::TestSchema schema;
    GIVEN("an empty schema and four nodes starting together")
    {
        std::atomic<bool> go{false};
        std::atomic<int> failures{0};
        std::mutex error_mutex;
        std::string first_error; // why a node failed, so a red run says more than a count
        std::vector<std::thread> nodes;

        WHEN("each node opens a store on the same schema at the same moment")
        {
            for (int i = 0; i < 4; ++i)
            {
                nodes.emplace_back([&] {
                    while (!go.load())
                        std::this_thread::yield();
                    try
                    {
                        PostgresStore store(schema.dsn());
                    }
                    catch (const std::exception& e)
                    {
                        ++failures;
                        const std::scoped_lock lock(error_mutex);
                        if (first_error.empty())
                            first_error = e.what();
                    }
                });
            }
            go = true;
            for (auto& node : nodes)
                node.join();

            THEN("no node fails and there is exactly one default admin and one Admins group")
            {
                INFO("first node error: " << first_error);
                CHECK(failures == 0);
                CHECK(query_scalar("SELECT count(*) FROM " + schema.name() + ".users WHERE username='thewatcher'") ==
                      "1");
                CHECK(query_scalar("SELECT count(*) FROM " + schema.name() + ".groups WHERE name='Admins'") == "1");
                CHECK(query_scalar("SELECT count(*) FROM " + schema.name() + ".user_groups") == "1");
            }
        }
    }
}

// ── Reconnecting ─────────────────────────────────────────────────────────────

namespace
{
// Terminates every backend that belongs to the store tagged `application`, as
// a pgBouncer restart or a failover would, and waits until they are gone so
// the next statement cannot slip in before the server has acted on it.
void kill_connections(const std::string& application)
{
    run_sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='" + application +
            "' AND pid<>pg_backend_pid()");
    for (int i = 0; i < 100; ++i)
    {
        if (query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name='" + application + "'") == "0")
            return;
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    FAIL("the backend tagged " << application << " did not terminate");
}

// Cuts the store's connection once, at the moment the store is about to send
// the first statement that starts with `sql_prefix`: that is, while the call
// is in flight (and, for a transaction, after BEGIN and earlier statements).
// Returns a counter of how many times it fired.
std::shared_ptr<std::atomic<int>> cut_connection_at(PostgresStore& store, const std::string& application,
                                                    const std::string& sql_prefix)
{
    auto fired = std::make_shared<std::atomic<int>>(0);
    store.set_statement_hook([=](const char* sql) {
        if (std::string(sql).rfind(sql_prefix, 0) == 0 && fired->fetch_add(1) == 0)
            kill_connections(application);
    });
    return fired;
}
} // namespace

SCENARIO("[postgres] A write that dies with its connection is reported, not repeated, and the next call recovers")
{
    test::TestSchema schema;
    GIVEN("a store whose connection is cut while a write is in flight")
    {
        const std::string application = "tw_write_" + schema.name();
        PostgresStore store(schema.dsn(application));
        const auto fired = cut_connection_at(store, application, "INSERT INTO server_settings");

        WHEN("the write is made")
        {
            THEN("it fails and is not repeated, then the next calls reconnect by themselves")
            {
                // The one injected fault is consumed by this first call.
                REQUIRE_THROWS_AS(store.set_setting("reconnect", "lost"), std::runtime_error);
                CHECK(fired->load() == 1);
                CHECK(store.get_setting("reconnect", "absent") == "absent"); // the lost write was not applied
                REQUIRE_NOTHROW(store.set_setting("reconnect", "second"));
                CHECK(store.get_setting("reconnect", "absent") == "second");
            }
        }
    }
}

SCENARIO("[postgres] A read that dies with its connection is retried on a fresh one")
{
    test::TestSchema schema;
    GIVEN("a store with a setting, whose connection is cut while a read is in flight")
    {
        const std::string application = "tw_read_" + schema.name();
        PostgresStore store(schema.dsn(application));
        store.set_setting("reconnect", "kept");
        const auto fired = cut_connection_at(store, application, "SELECT value FROM server_settings");

        WHEN("the setting is read")
        {
            const auto value = store.get_setting("reconnect", "absent");

            THEN("the caller sees the stored value and never notices the cut")
            {
                CHECK(value == "kept");
                CHECK(fired->load() == 1);
            }
        }
    }
}

SCENARIO("[postgres] A store that was idle when its connection was cut keeps working")
{
    test::TestSchema schema;
    GIVEN("a store whose connection is terminated between two calls")
    {
        const std::string application = "tw_idle_" + schema.name();
        PostgresStore store(schema.dsn(application));
        store.upsert_agent(make_agent("idle-agent"));
        kill_connections(application);

        WHEN("a read is issued")
        {
            THEN("it succeeds on a fresh connection")
            {
                const auto agent = store.get_agent("idle-agent");
                REQUIRE(agent.has_value());
                CHECK(agent->hostname == "host-idle-agent");
            }
        }
    }
}

SCENARIO("[postgres] A connection cut inside a transaction fails the call and rolls the transaction back")
{
    test::TestSchema schema;
    GIVEN("an agent in one group and a transaction that moves it to another")
    {
        const std::string application = "tw_txn_" + schema.name();
        PostgresStore store(schema.dsn(application));
        store.upsert_agent(make_agent("txn-agent"));
        const auto old_group = store.create_group("txn-old");
        const auto new_group = store.create_group("txn-new");
        store.set_agent_groups("txn-agent", {old_group});
        // BEGIN and the DELETE have run; the connection dies before the INSERT.
        const auto fired = cut_connection_at(store, application, "INSERT INTO agent_groups");

        WHEN("the group list is replaced")
        {
            THEN("the call fails, the old membership is intact, and the store works again")
            {
                // The one injected fault is consumed by this first call.
                REQUIRE_THROWS_AS(store.set_agent_groups("txn-agent", {new_group}), std::runtime_error);
                CHECK(fired->load() == 1);
                CHECK(store.get_agent_groups("txn-agent") == std::vector<int64_t>{old_group});
                REQUIRE_NOTHROW(store.set_agent_groups("txn-agent", {new_group}));
                CHECK(store.get_agent_groups("txn-agent") == std::vector<int64_t>{new_group});
            }
        }
    }
}

// ── Multiple nodes ───────────────────────────────────────────────────────────

SCENARIO("[postgres] Two server nodes on one database share agent state and metrics")
{
    test::TestSchema schema;
    GIVEN("two stores connected to the same schema")
    {
        PostgresStore node_a(schema.dsn());
        PostgresStore node_b(schema.dsn());

        WHEN("node A records an agent and metrics")
        {
            node_a.upsert_agent(make_agent("shared-agent"));
            MetricsRow row;
            row.agent_id = "shared-agent";
            row.timestamp_ms = 5000;
            row.metrics_cbor = {0x01, 0x02, 0x03};
            node_a.insert_metrics(row);

            THEN("node B sees them at once, and a change by B is visible to A")
            {
                REQUIRE(node_b.get_agent("shared-agent").has_value());
                const auto metrics = node_b.get_metrics("shared-agent", 10);
                REQUIRE(metrics.size() == 1);
                CHECK(metrics[0].metrics_cbor == std::vector<uint8_t>{0x01, 0x02, 0x03});

                node_b.approve_agent("shared-agent");
                CHECK(node_a.get_agent("shared-agent")->approved);
            }
        }
    }
}

SCENARIO("[postgres] Two server nodes racing to raise a dead-agent alert create exactly one")
{
    test::TestSchema schema;
    GIVEN("two connections to one database and several offline agents")
    {
        PostgresStore node_a(schema.dsn());
        PostgresStore node_b(schema.dsn());
        std::vector<std::string> ids;
        for (int i = 0; i < 20; ++i)
        {
            ids.push_back("race-" + std::to_string(i));
            node_a.upsert_agent(make_agent(ids.back()));
        }

        WHEN("both nodes insert the heartbeat alert for every agent at the same time")
        {
            std::atomic<bool> go{false};
            std::atomic<int> errors{0};
            std::atomic<int> inserted{0};
            auto race = [&](PostgresStore& node) {
                while (!go.load())
                    std::this_thread::yield();
                for (const auto& id : ids)
                {
                    try
                    {
                        if (node.insert_heartbeat_alert_if_absent(heartbeat_alert(id)))
                            ++inserted;
                    }
                    catch (...)
                    {
                        ++errors;
                    }
                }
            };
            std::thread a(race, std::ref(node_a));
            std::thread b(race, std::ref(node_b));
            go = true;
            a.join();
            b.join();

            THEN("each agent has exactly one live heartbeat alert")
            {
                CHECK(errors == 0);
                CHECK(inserted == static_cast<int>(ids.size()));
                for (const auto& id : ids)
                {
                    int live = 0;
                    for (const auto& alert : node_a.list_alerts(false))
                        if (alert.agent_id == id && alert.indicator == "Heartbeat")
                            ++live;
                    CHECK(live == 1);
                }
            }
        }
    }
}

SCENARIO("[postgres] The open-alert check and the heartbeat insert behave as they do on SQLite")
{
    test::TestSchema schema;
    GIVEN("an agent with one unacknowledged cpu alert")
    {
        PostgresStore store(schema.dsn());
        store.upsert_agent(make_agent("a1"));
        AlertRecord alert;
        alert.agent_id = "a1";
        alert.indicator = "cpu";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.created_at = 1000;
        const auto id = store.insert_alert(alert);

        WHEN("the alert is open")
        {
            THEN("has_open_alert matches only the same agent, indicator and severity")
            {
                CHECK(store.has_open_alert("a1", "cpu", "red"));
                CHECK_FALSE(store.has_open_alert("a1", "cpu", "amber"));
                CHECK_FALSE(store.has_open_alert("a1", "memory", "red"));
                CHECK_FALSE(store.has_open_alert("a2", "cpu", "red"));
            }
        }

        WHEN("the alert is acknowledged")
        {
            store.acknowledge_alert(id, "admin", 2000);

            THEN("it is no longer open")
            {
                CHECK_FALSE(store.has_open_alert("a1", "cpu", "red"));
            }
        }

        WHEN("the alert is deleted")
        {
            store.soft_delete_alert(id, 2000);

            THEN("it is no longer open")
            {
                CHECK_FALSE(store.has_open_alert("a1", "cpu", "red"));
            }
        }

        WHEN("a heartbeat alert is inserted twice")
        {
            const auto first = store.insert_heartbeat_alert_if_absent(heartbeat_alert("a1"));
            const auto second = store.insert_heartbeat_alert_if_absent(heartbeat_alert("a1"));

            THEN("the first returns the new alert id and the second returns 0")
            {
                CHECK(first > 0);
                CHECK(second == 0);
                CHECK(store.has_open_alert("a1", "Heartbeat", "red"));
            }
        }
    }
}

// ── Threads ──────────────────────────────────────────────────────────────────

SCENARIO("[postgres] Eight threads can use one synchronized store at the same time")
{
    test::TestSchema schema;
    GIVEN("a shared store with an agent and two groups")
    {
        SynchronizedStore store(std::make_unique<PostgresStore>(schema.dsn()));
        const std::string id = "pg-concurrent";
        store.upsert_agent(make_agent(id));
        const auto group_a = store.create_group("pg-conc-A");
        const auto group_b = store.create_group("pg-conc-B");
        std::atomic<int> errors{0};

        WHEN("threads mix transactional and plain calls")
        {
            std::vector<std::thread> threads;
            for (int t = 0; t < 8; ++t)
            {
                threads.emplace_back([&, t] {
                    for (int i = 0; i < 25; ++i)
                    {
                        try
                        {
                            if ((t + i) % 3 == 0)
                                store.set_agent_groups(id, (i % 2) ? std::vector<int64_t>{group_a}
                                                                   : std::vector<int64_t>{group_a, group_b});
                            else if ((t + i) % 3 == 1)
                                store.touch_agent(id, i, true);
                            else
                                (void)store.get_agent(id);
                        }
                        catch (...)
                        {
                            ++errors;
                        }
                    }
                });
            }
            for (auto& th : threads)
                th.join();

            THEN("no call fails and the final state is consistent")
            {
                REQUIRE(errors == 0);
                const auto groups = store.get_agent_groups(id);
                REQUIRE((groups == std::vector<int64_t>{group_a} || groups == std::vector<int64_t>{group_a, group_b}));
            }
        }
    }
}

// ── #145: sessions and credentials ───────────────────────────────────────────

namespace
{

// Closing the connection rolls back anything still open, so a failed
// assertion cannot leave a row lock behind that blocks the worker thread.
struct PgSideConnection
{
    explicit PgSideConnection(const std::string& dsn)
        : conn(PQconnectdb(dsn.c_str()))
    {
    }
    PgSideConnection(const PgSideConnection&) = delete;
    PgSideConnection& operator=(const PgSideConnection&) = delete;
    ~PgSideConnection()
    {
        PQfinish(conn);
    }
    void run(const std::string& sql)
    {
        PGresult* res = PQexec(conn, sql.c_str());
        const auto status = PQresultStatus(res);
        PQclear(res);
        REQUIRE((status == PGRES_COMMAND_OK || status == PGRES_TUPLES_OK));
    }
    PGconn* conn;
};

// Runs one call on its own thread and always joins it on scope exit. Unlike
// std::async, destroying a call that is still blocked does not hang in a
// future destructor, so a hung call under test fails the checks instead.
// Declare it before any connection holding the lock it waits on, so that
// connection is closed first and the call can finish.
template <typename T>
class BackgroundCall
{
public:
    BackgroundCall() = default;
    BackgroundCall(const BackgroundCall&) = delete;
    BackgroundCall& operator=(const BackgroundCall&) = delete;
    ~BackgroundCall()
    {
        if (thread_.joinable())
            thread_.join();
    }

    template <typename Fn>
    void start(Fn fn)
    {
        promise_ = std::promise<T>();
        future_ = promise_.get_future();
        thread_ = std::thread([this, fn = std::move(fn)]() mutable {
            try
            {
                promise_.set_value(fn());
            }
            catch (...)
            {
                promise_.set_exception(std::current_exception());
            }
        });
    }
    // True while the call has not returned yet.
    bool running() const
    {
        return future_.wait_for(std::chrono::seconds(0)) == std::future_status::timeout;
    }
    T get()
    {
        T value = future_.get();
        thread_.join();
        return value;
    }

private:
    std::promise<T> promise_;
    std::future<T> future_;
    std::thread thread_;
};

// Polls (bounded) until the backend `waiter_pid` (the store connection the
// call under test runs on) is waiting on a lock that the fixture connection
// `holder_pid` holds, using a third connection. A lock wait anywhere else in
// the database does not count. Returns false if that pair never appeared, so a
// call that finished without blocking on the fixture's lock fails the overlap
// case.
bool wait_until_blocked_by(PGconn* observer, int waiter_pid, int holder_pid)
{
    const auto sql =
        "SELECT " + std::to_string(holder_pid) + " = ANY(pg_blocking_pids(" + std::to_string(waiter_pid) + "))";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline)
    {
        PGresult* res = PQexec(observer, sql.c_str());
        const bool blocked = PQresultStatus(res) == PGRES_TUPLES_OK && std::string(PQgetvalue(res, 0, 0)) == "t";
        PQclear(res);
        if (blocked)
            return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

} // namespace

SCENARIO("[postgres] A login waits for a concurrent credential change instead of creating a session")
{
    test::TestSchema schema;
    GIVEN("a user whose password or enabled flag is being changed in an open transaction")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        const auto old_hash = "old-hash-" + suffix;
        const auto user_id = store.create_user("race-" + suffix, old_hash, "global_viewer");
        SessionRecord session;
        session.token = "race-token-" + suffix;
        session.user_id = user_id;
        session.created_at = 1;
        session.expires_at = 4'000'000'000'000LL;

        // Declared before the side connection so that connection closes (and
        // releases its lock) first if an assertion fails.
        BackgroundCall<bool> login;
        PgSideConnection side(schema.dsn());
        PgSideConnection observer(schema.dsn());
        REQUIRE(PQstatus(side.conn) == CONNECTION_OK);
        REQUIRE(PQstatus(observer.conn) == CONNECTION_OK);
        // Read before the login thread starts using the store's connection.
        const int waiter_pid = store.backend_pid();
        const int holder_pid = PQbackendPID(side.conn);
        side.run("BEGIN");

        WHEN("the password is changed and not yet committed")
        {
            side.run("UPDATE users SET password_hash='new-hash-" + suffix +
                     "' WHERE user_id=" + std::to_string(user_id));
            login.start([&] {
                return store.create_session_if_credentials_current(session, old_hash);
            });
            const bool blocked = wait_until_blocked_by(observer.conn, waiter_pid, holder_pid) && login.running();
            side.run("COMMIT");
            const bool created = login.get();

            THEN("the login waited for the change and then created no session")
            {
                CHECK(blocked);
                CHECK_FALSE(created);
                CHECK(store.delete_sessions_for_user(user_id) == 0);
            }
        }

        WHEN("the user is disabled and not yet committed")
        {
            side.run("UPDATE users SET disabled=TRUE WHERE user_id=" + std::to_string(user_id));
            login.start([&] {
                return store.create_session_if_credentials_current(session, old_hash);
            });
            const bool blocked = wait_until_blocked_by(observer.conn, waiter_pid, holder_pid) && login.running();
            side.run("COMMIT");
            const bool created = login.get();

            THEN("the login waited for the change and then created no session")
            {
                CHECK(blocked);
                CHECK_FALSE(created);
                CHECK(store.delete_sessions_for_user(user_id) == 0);
            }
        }
        side.run("ROLLBACK");
        store.delete_user(user_id);
    }
}

SCENARIO("[postgres] Password change and disable report a missing user and revoke sessions")
{
    test::TestSchema schema;
    GIVEN("a user with a session")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        const auto user_id = store.create_user("rev-" + suffix, "hash-" + suffix, "global_viewer");
        SessionRecord session;
        session.token = "rev-token-" + suffix;
        session.user_id = user_id;
        session.created_at = 1;
        session.expires_at = 4'000'000'000'000LL;
        store.create_session(session);

        WHEN("the password is replaced")
        {
            const auto revoked = store.update_user_password_and_revoke_sessions(user_id, "new-" + suffix);

            THEN("the session is revoked and the hash changed")
            {
                REQUIRE(revoked.has_value());
                CHECK(*revoked == 1);
                CHECK_FALSE(store.get_session(session.token, 1));
                CHECK(store.get_user_by_username("rev-" + suffix)->password_hash == "new-" + suffix);
            }
        }

        WHEN("the password of an unknown user is replaced")
        {
            THEN("no user is reported as updated")
            {
                CHECK_FALSE(store.update_user_password_and_revoke_sessions(-1, "x").has_value());
            }
        }

        WHEN("the user is disabled")
        {
            const auto affected = store.disable_user_and_revoke_sessions(user_id);

            THEN("the user is disabled and the session is gone")
            {
                CHECK(affected == 1);
                CHECK_FALSE(store.get_session(session.token, 1));
            }
        }
        store.delete_user(user_id);
    }
}

SCENARIO("[postgres] A password reset or disable revokes a session a login committed first")
{
    test::TestSchema schema;
    GIVEN("a user, one connection for logins and another for credential changes")
    {
        PostgresStore login_store(schema.dsn());
        PostgresStore change_store(schema.dsn());
        const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        const auto old_hash = "old-hash-" + suffix;
        const auto user_id = change_store.create_user("order-" + suffix, old_hash, "global_viewer");
        const auto uid = std::to_string(user_id);
        SessionRecord session;
        session.token = "order-token-" + suffix;
        session.user_id = user_id;
        session.created_at = 1;
        session.expires_at = 4'000'000'000'000LL;

        // Declared before the side connection so that connection closes (and
        // releases its locks) first if an assertion fails.
        BackgroundCall<std::optional<int>> reset;
        BackgroundCall<int> disable;
        PgSideConnection login_tx(schema.dsn());
        PgSideConnection observer(schema.dsn());
        REQUIRE(PQstatus(login_tx.conn) == CONNECTION_OK);
        REQUIRE(PQstatus(observer.conn) == CONNECTION_OK);
        // Read before a change thread starts using the store's connection.
        const int waiter_pid = change_store.backend_pid();
        const int holder_pid = PQbackendPID(login_tx.conn);
        // The same lock-then-insert a login performs, but left open so the
        // change can start while the login is still in flight.
        const std::string held_login = "WITH u AS (SELECT user_id FROM users WHERE user_id=" + uid +
                                       " AND password_hash='" + old_hash +
                                       "' AND disabled=FALSE FOR SHARE) "
                                       "INSERT INTO sessions(token,user_id,created_at,expires_at) SELECT '" +
                                       session.token + "',user_id,1,4000000000000 FROM u";

        WHEN("the login commits and the password is reset afterwards")
        {
            REQUIRE(login_store.create_session_if_credentials_current(session, old_hash));
            const auto revoked = change_store.update_user_password_and_revoke_sessions(user_id, "new-" + suffix);

            THEN("the session is revoked")
            {
                REQUIRE(revoked.has_value());
                CHECK(*revoked == 1);
                CHECK(change_store.delete_sessions_for_user(user_id) == 0);
            }
        }

        WHEN("the login commits and the user is disabled afterwards")
        {
            REQUIRE(login_store.create_session_if_credentials_current(session, old_hash));
            const auto affected = change_store.disable_user_and_revoke_sessions(user_id);

            THEN("the session is revoked")
            {
                CHECK(affected == 1);
                CHECK(change_store.delete_sessions_for_user(user_id) == 0);
            }
        }

        WHEN("the password reset starts while the login still holds the row lock and commits later")
        {
            login_tx.run("BEGIN");
            login_tx.run(held_login);
            reset.start([&] {
                return change_store.update_user_password_and_revoke_sessions(user_id, "new-" + suffix);
            });
            const bool blocked = wait_until_blocked_by(observer.conn, waiter_pid, holder_pid) && reset.running();
            login_tx.run("COMMIT");
            const auto revoked = reset.get();

            THEN("the reset waited for the login and still deletes the session it committed")
            {
                CHECK(blocked);
                REQUIRE(revoked.has_value());
                CHECK(*revoked == 1);
                CHECK(change_store.delete_sessions_for_user(user_id) == 0);
                CHECK(change_store.get_user_by_username("order-" + suffix)->password_hash == "new-" + suffix);
            }
        }

        WHEN("the disable starts while the login still holds the row lock and commits later")
        {
            login_tx.run("BEGIN");
            login_tx.run(held_login);
            disable.start([&] {
                return change_store.disable_user_and_revoke_sessions(user_id);
            });
            const bool blocked = wait_until_blocked_by(observer.conn, waiter_pid, holder_pid) && disable.running();
            login_tx.run("COMMIT");
            const auto affected = disable.get();

            THEN("the disable waited for the login and still deletes the session it committed")
            {
                CHECK(blocked);
                CHECK(affected == 1);
                CHECK(change_store.delete_sessions_for_user(user_id) == 0);
            }
        }
        login_tx.run("ROLLBACK");
        change_store.delete_user(user_id);
    }
}

// ── Session tokens at rest (#145) ─────────────────────────────────────────────

namespace
{
// Reads the user's session tokens straight from the table through a side
// connection, so the test sees what is on disk rather than what the store
// hands back.
std::vector<std::string> stored_session_tokens(const std::string& dsn, int64_t user_id)
{
    PgSideConnection side(dsn);
    REQUIRE(PQstatus(side.conn) == CONNECTION_OK);
    const auto sql = "SELECT token FROM sessions WHERE user_id=" + std::to_string(user_id) + " ORDER BY token";
    PGresult* res = PQexec(side.conn, sql.c_str());
    REQUIRE(PQresultStatus(res) == PGRES_TUPLES_OK);
    std::vector<std::string> tokens;
    for (int row = 0; row < PQntuples(res); ++row)
        tokens.emplace_back(PQgetvalue(res, row, 0));
    PQclear(res);
    return tokens;
}

SessionRecord make_pg_session(int64_t user_id, const std::string& token, int64_t expires_at = 4'000'000'000'000LL)
{
    SessionRecord session;
    session.token = token;
    session.user_id = user_id;
    session.created_at = 1;
    session.expires_at = expires_at;
    return session;
}

std::string unique_suffix()
{
    return std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
}
} // namespace

SCENARIO("[postgres] Sessions are stored as SHA-256 hashes of their tokens")
{
    test::TestSchema schema;
    GIVEN("a user with a session created from a raw token")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = unique_suffix();
        const auto user_id = store.create_user("hash-" + suffix, "hash-of-password", "global_viewer");
        const auto first = "raw-first-" + suffix;
        const auto second = "raw-second-" + suffix;
        store.create_session(make_pg_session(user_id, first));

        THEN("the table holds the hex hash and no row equals the raw token")
        {
            const auto rows = stored_session_tokens(schema.dsn(), user_id);
            REQUIRE(rows.size() == 1);
            CHECK(rows[0] == hash_session_token(first));
            CHECK(rows[0] != first);
        }

        WHEN("the session is looked up with the raw token")
        {
            const auto found = store.get_session(first, 5000);

            THEN("the record carries the raw token, so passing it back never hashes twice")
            {
                REQUIRE(found.has_value());
                CHECK(found->token == first);
                CHECK(store.get_session(found->token, 5000).has_value());
                CHECK_FALSE(store.get_session(hash_session_token(first), 5000).has_value());
            }
        }

        WHEN("the session is deleted by its raw token")
        {
            store.delete_session(first);

            THEN("it is gone")
            {
                CHECK_FALSE(store.get_session(first, 5000).has_value());
                CHECK(stored_session_tokens(schema.dsn(), user_id).empty());
            }
        }

        WHEN("the user's other sessions are revoked while keeping the first")
        {
            store.create_session(make_pg_session(user_id, second));
            const auto revoked = store.delete_sessions_for_user(user_id, first);

            THEN("only the kept session survives")
            {
                CHECK(revoked == 1);
                CHECK(store.get_session(first, 5000).has_value());
                CHECK_FALSE(store.get_session(second, 5000).has_value());
            }
        }

        WHEN("a password change keeps the caller's raw token")
        {
            store.create_session(make_pg_session(user_id, second));
            const auto revoked = store.update_user_password_and_revoke_sessions(user_id, "new-hash-" + suffix, second);

            THEN("that session survives and the other is revoked")
            {
                REQUIRE(revoked.has_value());
                CHECK(*revoked == 1);
                CHECK(store.get_session(second, 5000).has_value());
                CHECK_FALSE(store.get_session(first, 5000).has_value());
            }
        }

        WHEN("every session of the user is revoked with no kept token")
        {
            store.create_session(make_pg_session(user_id, second));

            THEN("none is left")
            {
                CHECK(store.delete_sessions_for_user(user_id) == 2);
                CHECK(stored_session_tokens(schema.dsn(), user_id).empty());
            }
        }

        WHEN("an expired session is purged")
        {
            store.create_session(make_pg_session(user_id, second, 2000));
            store.delete_expired_sessions(5000);

            THEN("only the expired row is removed")
            {
                CHECK(stored_session_tokens(schema.dsn(), user_id) ==
                      std::vector<std::string>{hash_session_token(first)});
            }
        }

        store.delete_user(user_id);
    }
}

SCENARIO("[postgres] A session created after a credentials check is also stored hashed")
{
    test::TestSchema schema;
    GIVEN("a user and the password hash a login just verified")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = unique_suffix();
        const auto password_hash = "login-hash-" + suffix;
        const auto user_id = store.create_user("login-" + suffix, password_hash, "global_viewer");
        const auto token = "login-token-" + suffix;

        WHEN("create_session_if_credentials_current succeeds")
        {
            REQUIRE(store.create_session_if_credentials_current(make_pg_session(user_id, token), password_hash));

            THEN("the table holds only the hash and the raw token still looks up")
            {
                CHECK(stored_session_tokens(schema.dsn(), user_id) ==
                      std::vector<std::string>{hash_session_token(token)});
                const auto found = store.get_session(token, 5000);
                REQUIRE(found.has_value());
                CHECK(found->token == token);
            }
        }

        store.delete_user(user_id);
    }
}

SCENARIO("[postgres] Upgrading clears sessions stored as raw tokens, exactly once")
{
    test::TestSchema schema;
    GIVEN("a database from before token hashing holding a raw-token session")
    {
        const auto suffix = unique_suffix();
        int64_t user_id = 0;
        {
            PostgresStore store(schema.dsn());
            user_id = store.create_user("migrate-" + suffix, "hash-of-password", "global_viewer");
        }
        // A pre-upgrade database has no migration marker and raw token rows.
        {
            PgSideConnection side(schema.dsn());
            REQUIRE(PQstatus(side.conn) == CONNECTION_OK);
            side.run(std::string("DELETE FROM server_settings WHERE key='") + session_tokens_hashed_setting + "'");
            side.run("INSERT INTO sessions(token,user_id,created_at,expires_at) VALUES('legacy-raw-" + suffix + "'," +
                     std::to_string(user_id) + ",1,4000000000000)");
        }
        REQUIRE(stored_session_tokens(schema.dsn(), user_id) == std::vector<std::string>{"legacy-raw-" + suffix});

        WHEN("the upgraded server opens it")
        {
            PostgresStore upgraded(schema.dsn());

            THEN("the old session is gone and its raw token no longer authenticates")
            {
                CHECK(stored_session_tokens(schema.dsn(), user_id).empty());
                CHECK_FALSE(upgraded.get_session("legacy-raw-" + suffix, 5000).has_value());
            }

            AND_WHEN("a new session is created and the server is restarted")
            {
                upgraded.create_session(make_pg_session(user_id, "fresh-" + suffix));
                PostgresStore restarted(schema.dsn());

                THEN("the migration does not run again and the new session survives")
                {
                    CHECK(restarted.get_session("fresh-" + suffix, 5000).has_value());
                    CHECK(stored_session_tokens(schema.dsn(), user_id) ==
                          std::vector<std::string>{hash_session_token("fresh-" + suffix)});
                }
            }
        }

        PostgresStore cleanup(schema.dsn());
        cleanup.delete_user(user_id);
    }
}

// ── Concurrent membership replacement ─────────────────────────────────────────

namespace
{
// Releases `parties` threads at the same moment so two replacements really
// start together.
class StartGate
{
public:
    explicit StartGate(int parties)
        : remaining_(parties)
    {
    }
    void arrive_and_wait()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (--remaining_ == 0)
            cv_.notify_all();
        else
            cv_.wait(lock, [this] {
                return remaining_ == 0;
            });
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    int remaining_;
};
} // namespace

SCENARIO("[postgres] Two connections replacing an empty membership set never end with the union")
{
    test::TestSchema schema;
    GIVEN("an agent and a user with no groups, and two connections")
    {
        PostgresStore first(schema.dsn());
        PostgresStore second(schema.dsn());
        const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        const std::string agent_id = "pg-union-" + suffix;
        first.upsert_agent(make_agent(agent_id));
        const auto user_id = first.create_user("union-" + suffix, "hash", "global_viewer");
        const auto group_a = first.create_group("union-A-" + suffix);
        const auto group_b = first.create_group("union-B-" + suffix);

        WHEN("each connection replaces the memberships with a different set, many times in lock step")
        {
            int unions = 0;
            std::atomic<int> errors{0};
            for (int round = 0; round < 150; ++round)
            {
                first.set_agent_groups(agent_id, {});
                first.set_user_groups(user_id, {});
                StartGate gate(2);
                const auto run = [&](PostgresStore& store, int64_t group) {
                    try
                    {
                        gate.arrive_and_wait();
                        store.set_agent_groups(agent_id, {group});
                        store.set_user_groups(user_id, {group});
                    }
                    catch (...)
                    {
                        ++errors;
                    }
                };
                std::thread t1(run, std::ref(first), group_a);
                std::thread t2(run, std::ref(second), group_b);
                t1.join();
                t2.join();
                if (first.get_agent_groups(agent_id).size() != 1 || first.get_user_groups(user_id).size() != 1)
                    ++unions;
            }

            THEN("every round ends with exactly one of the requested sets")
            {
                CHECK(errors == 0);
                CHECK(unions == 0);
            }
        }
        first.delete_agent(agent_id);
        first.delete_user(user_id);
    }
}

// ── Self-service password change and enable (#145) ───────────────────────────

SCENARIO("[postgres] A self-service change applies only to the hash that was verified")
{
    test::TestSchema schema;
    GIVEN("a user with two sessions")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = unique_suffix();
        const auto old_hash = "old-" + suffix;
        const auto user_id = store.create_user("own-" + suffix, old_hash, "global_viewer");
        const auto keep = "own-keep-" + suffix;
        const auto other = "own-other-" + suffix;
        store.create_session(make_pg_session(user_id, keep));
        store.create_session(make_pg_session(user_id, other));
        using Status = PasswordChangeResult::Status;

        WHEN("the change names the stored hash")
        {
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(5000));

            THEN("the hash changes and only the other session is revoked")
            {
                CHECK(result.status == Status::Changed);
                CHECK(result.revoked == 1);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == "new-" + suffix);
                CHECK(store.get_session(keep, 5000).has_value());
                CHECK_FALSE(store.get_session(other, 5000).has_value());
            }
        }

        WHEN("an admin reset replaced the hash after it was verified")
        {
            store.update_user_password(user_id, "reset-" + suffix);
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(5000));

            THEN("the change is refused and nothing is revoked")
            {
                CHECK(result.status == Status::PasswordChanged);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == "reset-" + suffix);
                CHECK(store.get_session(keep, 5000).has_value());
                CHECK(store.get_session(other, 5000).has_value());
            }
        }

        WHEN("the user was disabled, and their sessions revoked, after the password was verified")
        {
            REQUIRE(store.disable_user_and_revoke_sessions(user_id) == 1);
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(5000));

            THEN("nothing changes and the store reports that the session ended")
            {
                CHECK(result.status == Status::SessionEnded);
                CHECK(result.revoked == 0);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == old_hash);
            }
        }

        WHEN("the user was disabled and enabled again after the password was verified")
        {
            REQUIRE(store.disable_user_and_revoke_sessions(user_id) == 1);
            REQUIRE(store.enable_user_and_revoke_sessions(user_id).has_value());
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(5000));

            THEN("nothing changes: the session that verified the password is gone")
            {
                CHECK(result.status == Status::SessionEnded);
                CHECK(result.revoked == 0);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == old_hash);
            }
        }

        WHEN("the user was disabled without their sessions being revoked")
        {
            REQUIRE(store.disable_user(user_id) == 1);
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(5000));

            THEN("nothing changes or is revoked while the user is disabled")
            {
                CHECK(result.status == Status::SessionEnded);
                CHECK(result.revoked == 0);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == old_hash);
                // Re-enabled without a revoke, both sessions are still there.
                REQUIRE(store.enable_user(user_id) == 1);
                CHECK(store.get_session(keep, 5000).has_value());
                CHECK(store.get_session(other, 5000).has_value());
            }
        }

        WHEN("the caller's session ended after the password was verified")
        {
            store.delete_session(keep);
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(5000));

            THEN("nothing changes and the user's other session is kept")
            {
                CHECK(result.status == Status::SessionEnded);
                CHECK(result.revoked == 0);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == old_hash);
                CHECK(store.get_session(other, 5000).has_value());
            }
        }

        WHEN("the user does not exist")
        {
            THEN("the store reports it")
            {
                CHECK(store.update_user_password_if_current_and_revoke_sessions(-1, "x", "y", keep, fixed_clock(5000))
                          .status == Status::UserNotFound);
            }
        }

        WHEN("the caller's session expired after the password was verified, before it was purged")
        {
            // make_pg_session expires at 4'000'000'000'000; at that instant the
            // session is no longer valid, although its row is still there.
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, fixed_clock(4'000'000'000'000LL));

            THEN("nothing changes and the store reports that the session ended")
            {
                CHECK(result.status == Status::SessionEnded);
                CHECK(result.revoked == 0);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == old_hash);
                CHECK(store.get_session(other, 5000).has_value());
            }
        }

        WHEN("the caller's session expires after the change first reads the clock, before it commits")
        {
            // The first reading is the last instant the session is valid; every
            // later reading is the expiry itself.
            const auto result = store.update_user_password_if_current_and_revoke_sessions(
                user_id, old_hash, "new-" + suffix, keep, clock_reaching(3'999'999'999'999LL, 4'000'000'000'000LL));

            THEN("nothing changes or is revoked and the store reports that the session ended")
            {
                CHECK(result.status == Status::SessionEnded);
                CHECK(result.revoked == 0);
                CHECK(store.get_user_by_username("own-" + suffix)->password_hash == old_hash);
                CHECK(store.get_session(other, 5000).has_value());
            }
        }
        store.delete_user(user_id);
    }
}

SCENARIO("[postgres] A self-service change waits for a sign-out of the caller's session on another node")
{
    test::TestSchema schema;
    GIVEN("a user with two sessions, one of which another connection is signing out")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = unique_suffix();
        const auto old_hash = "old-" + suffix;
        const auto user_id = store.create_user("out-" + suffix, old_hash, "global_viewer");
        const auto mine = "out-mine-" + suffix;
        const auto other = "out-other-" + suffix;
        // The caller's session expires at 10'000 on the clock the change reads;
        // the clock starts at 5'000 and only the test moves it.
        constexpr int64_t mine_expires_at = 10'000;
        std::atomic<int64_t> clock_ms{5'000};
        store.create_session(make_pg_session(user_id, mine, mine_expires_at));
        store.create_session(make_pg_session(user_id, other));
        using Status = PasswordChangeResult::Status;
        // Another server node's logout: its DELETE of the caller's session row
        // is made but not yet committed when the change starts.
        const auto delete_mine = "DELETE FROM sessions WHERE token='" + hash_session_token(mine) + "'";

        WHEN("the change runs before that sign-out commits")
        {
            // Declared first, so the connections close (rolling back and
            // releasing their locks) before the call is joined.
            BackgroundCall<PasswordChangeResult> change;
            PgSideConnection observer(schema.dsn());
            PgSideConnection logout(schema.dsn());
            logout.run("BEGIN");
            logout.run(delete_mine);
            const int waiter_pid = store.backend_pid();
            const int holder_pid = PQbackendPID(logout.conn);
            change.start([&] {
                return store.update_user_password_if_current_and_revoke_sessions(user_id, old_hash, "new-" + suffix,
                                                                                 mine, [&clock_ms] {
                                                                                     return clock_ms.load();
                                                                                 });
            });
            const bool blocked = wait_until_blocked_by(observer.conn, waiter_pid, holder_pid) && change.running();

            AND_WHEN("the sign-out commits")
            {
                logout.run("COMMIT");
                const auto result = change.get();

                THEN("the change waited for it and then changed nothing")
                {
                    CHECK(blocked);
                    CHECK(result.status == Status::SessionEnded);
                    CHECK(result.revoked == 0);
                    CHECK(store.get_user_by_username("out-" + suffix)->password_hash == old_hash);
                    CHECK(store.get_session(other, 5000).has_value());
                }
            }

            AND_WHEN("the sign-out rolls back only after the caller's session expired")
            {
                // The change read the clock before it blocked; time moves on
                // while it waits, which a row lock does not prevent.
                clock_ms = mine_expires_at;
                logout.run("ROLLBACK");
                const auto result = change.get();

                THEN("the change judges expiry after the wait and changes nothing")
                {
                    CHECK(blocked);
                    CHECK(result.status == Status::SessionEnded);
                    CHECK(result.revoked == 0);
                    CHECK(store.get_user_by_username("out-" + suffix)->password_hash == old_hash);
                    CHECK(store.get_session(other, 5000).has_value());
                    CHECK(store.get_session(mine, 5000).has_value()); // rolled back, not deleted
                }
            }

            AND_WHEN("the sign-out rolls back while the caller's session is still valid")
            {
                logout.run("ROLLBACK");
                const auto result = change.get();

                THEN("the change waited for it and then went ahead, keeping the caller's session")
                {
                    CHECK(blocked);
                    CHECK(result.status == Status::Changed);
                    CHECK(result.revoked == 1);
                    CHECK(store.get_user_by_username("out-" + suffix)->password_hash == "new-" + suffix);
                    CHECK(store.get_session(mine, 5000).has_value());
                    CHECK_FALSE(store.get_session(other, 5000).has_value());
                }
            }
        }
        store.delete_user(user_id);
    }
}

// A self-service password change holds the caller's session row FOR SHARE and
// then deletes the user's other sessions. A purge that waited for that row
// while holding the user's other expired rows would deadlock with it, so the
// purge must skip rows another transaction holds and leave them for later.
SCENARIO("[postgres] A purge skips an expired session another transaction holds instead of waiting for it")
{
    test::TestSchema schema;
    GIVEN("a user with two expired sessions, one of them locked by another transaction")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = unique_suffix();
        const auto user_id = store.create_user("purge-" + suffix, "hash", "global_viewer");
        const auto held = "purge-held-" + suffix;
        store.create_session(make_pg_session(user_id, held, 2'000));
        store.create_session(make_pg_session(user_id, "purge-loose-" + suffix, 2'000));

        WHEN("a purge runs while that transaction still holds the lock")
        {
            // Declared first, so the connections close (releasing the lock)
            // before the call is joined.
            BackgroundCall<int> purge;
            PgSideConnection observer(schema.dsn());
            PgSideConnection holder(schema.dsn());
            // This user's session rows, counted on a connection of its own.
            const auto rows_left = [&] {
                const auto sql = "SELECT COUNT(*) FROM sessions WHERE user_id=" + std::to_string(user_id);
                const std::unique_ptr<PGresult, decltype(&PQclear)> res(PQexec(observer.conn, sql.c_str()), &PQclear);
                REQUIRE(PQresultStatus(res.get()) == PGRES_TUPLES_OK);
                return std::stoi(PQgetvalue(res.get(), 0, 0));
            };
            holder.run("BEGIN");
            // What a self-service password change holds on the caller's session.
            holder.run("SELECT 1 FROM sessions WHERE token='" + hash_session_token(held) + "' FOR SHARE");
            purge.start([&] {
                return store.delete_expired_sessions(5'000);
            });
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            while (purge.running() && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            const bool finished_while_held = !purge.running();
            const auto left_while_held = rows_left();
            holder.run("COMMIT");
            const int removed = purge.get();
            const int removed_later = store.delete_expired_sessions(5'000);
            const auto left_at_end = rows_left();

            THEN("it removes the other expired session without waiting, and a later purge removes the held one")
            {
                CHECK(finished_while_held);
                CHECK(left_while_held == 1);
                CHECK(removed >= 1); // the shared test database may hold other expired rows
                CHECK(removed_later >= 1);
                CHECK(left_at_end == 0);
            }
        }
        store.delete_user(user_id);
    }
}

namespace
{
// Value of `SHOW transaction_isolation` on conn: inside a transaction block
// the block's level, outside one the level a single statement runs at.
std::string isolation_level(PGconn* conn)
{
    const std::unique_ptr<PGresult, decltype(&PQclear)> res(PQexec(conn, "SHOW transaction_isolation"), &PQclear);
    REQUIRE(PQresultStatus(res.get()) == PGRES_TUPLES_OK);
    return PQgetvalue(res.get(), 0, 0);
}
} // namespace

// Needs no server: libpq parses and rebuilds the DSN locally. The isolation
// test below opens a connection with an extra server option, and the test DSN
// may be in either libpq form, so the option cannot simply be appended.
SCENARIO("A test DSN gains a server option whatever form it is written in")
{
    constexpr std::string_view extra = "-c default_transaction_isolation=serializable";

    GIVEN("a URI-form DSN with credentials, a port and a query parameter")
    {
        // The password is made at run time, so no credential is written in the
        // source; any value shows that the password survives the rebuild.
        const auto secret = "pw" + unique_suffix();
        const std::string dsn = "postgresql://tw_user:" + secret + "@db.example:6543/tw_db?sslmode=disable";

        WHEN("the server option is added")
        {
            const auto settings = conninfo_settings(dsn_with_server_options(dsn, std::string(extra)));

            THEN("the result parses, keeps every setting and carries the option")
            {
                REQUIRE_FALSE(settings.empty());
                CHECK(settings.at("user") == "tw_user");
                CHECK(settings.at("password") == secret);
                CHECK(settings.at("host") == "db.example");
                CHECK(settings.at("port") == "6543");
                CHECK(settings.at("dbname") == "tw_db");
                CHECK(settings.at("sslmode") == "disable");
                CHECK(settings.at("options") == extra);
            }
        }
    }

    GIVEN("a keyword DSN that already sets server options and has a password with a quote and a backslash")
    {
        const std::string dsn =
            R"(host=localhost dbname=tw_db password='it\'s\\x' options='-c statement_timeout=5000')";

        WHEN("the server option is added")
        {
            const auto settings = conninfo_settings(dsn_with_server_options(dsn, std::string(extra)));

            THEN("the existing options stay in front of the new one and the password is unchanged")
            {
                REQUIRE_FALSE(settings.empty());
                CHECK(settings.at("options") == "-c statement_timeout=5000 " + std::string(extra));
                CHECK(settings.at("password") == R"(it's\x)");
                CHECK(settings.at("host") == "localhost");
                CHECK(settings.at("dbname") == "tw_db");
            }
        }
    }

    GIVEN("a DSN that libpq cannot parse")
    {
        const std::string dsn = "host='unterminated";

        THEN("adding an option is refused instead of producing a broken DSN")
        {
            REQUIRE_THROWS_AS(dsn_with_server_options(dsn, std::string(extra)), std::invalid_argument);
        }
    }
}

SCENARIO("[postgres] Store statements run at READ COMMITTED whatever the connection's default")
{
    test::TestSchema schema;
    // The store's compare-and-swap updates and row locks rely on READ COMMITTED
    // re-checking a row after a lock wait. A DSN option, ALTER ROLE or ALTER
    // DATABASE can make a stricter level the default for every connection.
    GIVEN("a connection whose default isolation level was changed to REPEATABLE READ after it opened")
    {
        postgres::Connection conn(schema.dsn());
        REQUIRE(postgres::run_command(conn.get(), "SET default_transaction_isolation = 'repeatable read'"));

        WHEN("a store transaction is opened on it")
        {
            postgres::Transaction tx(conn);
            const auto level = isolation_level(conn);

            THEN("the transaction runs at READ COMMITTED")
            {
                REQUIRE(level == "read committed");
            }
        }
    }

    GIVEN("a store connection opened with a DSN that makes SERIALIZABLE the default")
    {
        postgres::Connection conn(
            dsn_with_server_options(schema.dsn(), "-c default_transaction_isolation=serializable"));

        WHEN("a statement runs outside any transaction block")
        {
            const auto level = isolation_level(conn);

            THEN("it runs at READ COMMITTED too")
            {
                REQUIRE(level == "read committed");
            }
        }
    }
}

SCENARIO("[postgres] Enabling revokes leftover sessions only on a real disabled-to-enabled change")
{
    test::TestSchema schema;
    GIVEN("a disabled user holding a leftover session")
    {
        PostgresStore store(schema.dsn());
        const auto suffix = unique_suffix();
        const auto user_id = store.create_user("en-" + suffix, "hash", "global_viewer");
        store.disable_user(user_id);
        store.create_session(make_pg_session(user_id, "en-old-" + suffix));

        WHEN("the user is enabled, a session is created and the enable is retried")
        {
            const auto first = store.enable_user_and_revoke_sessions(user_id);
            store.create_session(make_pg_session(user_id, "en-new-" + suffix));
            const auto retry = store.enable_user_and_revoke_sessions(user_id);

            THEN("the first revokes the leftover, the retry revokes nothing and the new session survives")
            {
                REQUIRE(first.has_value());
                CHECK(*first == 1);
                REQUIRE(retry.has_value());
                CHECK(*retry == 0);
                CHECK_FALSE(store.get_session("en-old-" + suffix, 5000).has_value());
                CHECK(store.get_session("en-new-" + suffix, 5000).has_value());
            }
        }

        WHEN("an unknown user is enabled")
        {
            THEN("the store reports no such user")
            {
                CHECK_FALSE(store.enable_user_and_revoke_sessions(-1).has_value());
            }
        }
        store.delete_user(user_id);
    }
}

SCENARIO("[postgres] query_alerts pages by a (created_at, alert_id) cursor")
{
    test::TestSchema schema;
    GIVEN("three alerts of one agent, two sharing a created_at")
    {
        PostgresStore store(schema.dsn());
        const std::string agent_id = "pg-test-agent-cursor";
        try
        {
            store.delete_agent(agent_id);
        }
        catch (...)
        {
        }
        store.upsert_agent(make_agent(agent_id));
        const auto add = [&](int64_t created_at) {
            AlertRecord alert;
            alert.agent_id = agent_id;
            alert.indicator = "cpu";
            alert.old_status = "green";
            alert.new_status = "red";
            alert.message = "m";
            alert.created_at = created_at;
            return store.insert_alert(alert);
        };
        const auto older = add(1790000000100);
        const auto tie_a = add(1790000000200);
        const auto tie_b = add(1790000000200);

        WHEN("the cursor is the later of the tied alerts")
        {
            AlertQuery query;
            query.before = AlertCursor{1790000000200, tie_b};
            query.limit = 10;
            std::vector<int64_t> mine;
            for (const auto& row : store.query_alerts(query))
            {
                if (row.agent_id == agent_id)
                    mine.push_back(row.alert_id);
            }

            THEN("the tied lower id and the older alert follow, newest first")
            {
                REQUIRE(mine == std::vector<int64_t>{tie_a, older});
            }
        }
        store.delete_agent(agent_id);
    }
}

SCENARIO("[postgres] create_group_if_absent reports whether it inserted")
{
    test::TestSchema schema;
    GIVEN("a PostgresStore")
    {
        PostgresStore store(schema.dsn());
        // The store has no group delete, so each run uses a name of its own.
        const std::string name =
            "pg-test-group-" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count());

        THEN("the first create returns the id and the second reports it exists")
        {
            const auto first = store.create_group_if_absent(name);
            REQUIRE(first.has_value());
            REQUIRE_FALSE(store.create_group_if_absent(name).has_value());
        }
    }
}

// ── User access and agent address (issues #64, #65) ──────────────────────────

SCENARIO("[postgres] A user's role and groups are edited in one step and the built-in admin is refused")
{
    test::TestSchema schema;
    GIVEN("a PostgresStore, a fresh group and a fresh group viewer")
    {
        PostgresStore store(schema.dsn());
        const auto group = store.create_group(unique_name("pg-access-group-"));
        const auto username = unique_name("pg-access-user-");
        const auto id = store.create_user(username, "hash", "group_viewer");

        WHEN("role and groups are updated together")
        {
            REQUIRE(store.update_user_access(id, std::string("group_operator"), std::vector<int64_t>{group}) == 1);

            THEN("both are stored")
            {
                CHECK(store.get_user_by_username(username)->role == "group_operator");
                CHECK(store.get_user_groups(id) == std::vector<int64_t>{group});
            }
        }

        WHEN("the groups include one that does not exist")
        {
            THEN("the update throws and the role is unchanged")
            {
                CHECK_THROWS(store.update_user_access(id, std::string("group_operator"), std::vector<int64_t>{-5}));
                CHECK(store.get_user_by_username(username)->role == "group_viewer");
            }
        }

        WHEN("the built-in admin's role is changed")
        {
            const auto built_in = store.get_user_by_username("thewatcher");
            REQUIRE(built_in);

            THEN("nothing changes")
            {
                CHECK(store.update_user_access(built_in->user_id, std::string("group_viewer"), std::nullopt) == 0);
                CHECK(store.get_user_by_username("thewatcher")->role == "global_admin");
            }
        }

        WHEN("an extra global admin is created and removed")
        {
            const auto extra = store.create_user(username + "-admin", "hash", "global_admin");

            THEN("it can be demoted or deleted because the built-in admin remains enabled")
            {
                CHECK(store.update_user_access(extra, std::string("group_viewer"), std::nullopt) == 1);
                CHECK(store.delete_user(extra) == 1);
            }
        }

        store.delete_user(id);
    }
}

SCENARIO("[postgres] The agent IP address is stored and not blanked by a later update")
{
    test::TestSchema schema;
    GIVEN("a PostgresStore and an agent with an address")
    {
        PostgresStore store(schema.dsn());
        const std::string id = "pg-test-agent-ip";
        try
        {
            store.delete_agent(id);
        }
        catch (...)
        {
        }
        auto rec = make_agent(id);
        rec.ip_address = "203.0.113.9";
        store.upsert_agent(rec);

        WHEN("an update carries no address")
        {
            rec.ip_address.clear();
            store.upsert_agent(rec);

            THEN("the last known address is kept")
            {
                CHECK(store.get_agent(id)->ip_address == "203.0.113.9");
            }
        }

        WHEN("the agent connects from a new address")
        {
            rec.ip_address = "198.51.100.2";
            store.upsert_agent(rec);

            THEN("the new address replaces the old one")
            {
                CHECK(store.get_agent(id)->ip_address == "198.51.100.2");
            }
        }

        store.delete_agent(id);
    }
}

// ── Approval, views and configuration saves (#62, #63, #112) ─────────────────

SCENARIO("[postgres] A pending agent is approved with its groups, rejected only while pending, and saved atomically")
{
    test::TestSchema schema;
    GIVEN("a pending agent and a group")
    {
        PostgresStore store(schema.dsn());
        const auto group = store.create_group("pg-approve-group");
        store.delete_agent("pg-approve-agent");
        store.upsert_agent(make_agent("pg-approve-agent"));

        WHEN("it is approved with a group that does not exist")
        {
            THEN("the call throws and the agent is still pending with no groups")
            {
                REQUIRE_THROWS(store.approve_pending_agent("pg-approve-agent", {group, 987654321}));
                REQUIRE_FALSE(store.get_agent("pg-approve-agent")->approved);
                REQUIRE(store.get_agent_groups("pg-approve-agent").empty());
            }
        }

        WHEN("it is approved into the group")
        {
            REQUIRE(store.approve_pending_agent("pg-approve-agent", {group}));

            THEN("it is approved, in that group, and can no longer be approved or rejected")
            {
                REQUIRE(store.get_agent("pg-approve-agent")->approved);
                REQUIRE(store.get_agent_groups("pg-approve-agent") == std::vector<int64_t>{group});
                REQUIRE_FALSE(store.approve_pending_agent("pg-approve-agent", {}));
                REQUIRE_FALSE(store.reject_agent("pg-approve-agent"));
            }

            AND_WHEN("its Configure fields and groups are saved together")
            {
                const auto current = *store.get_agent("pg-approve-agent");
                AgentConfigUpdate update;
                update.collection_interval = 77;
                update.heartbeat_interval = current.heartbeat_interval;
                update.process_limit = current.process_limit;
                update.collector_config = current.collector_config;
                update.runbook_markdown = "steps";
                update.group_ids = std::vector<int64_t>{};
                REQUIRE(store.save_agent_configuration("pg-approve-agent", update));

                THEN("both are stored")
                {
                    REQUIRE(store.get_agent("pg-approve-agent")->collection_interval == 77);
                    REQUIRE(store.get_agent("pg-approve-agent")->runbook_markdown == "steps");
                    REQUIRE(store.get_agent_groups("pg-approve-agent").empty());
                }
            }
        }

        WHEN("a pending agent is rejected")
        {
            store.delete_agent("pg-reject-agent");
            store.upsert_agent(make_agent("pg-reject-agent"));

            THEN("reject_agent reports true once, then false")
            {
                REQUIRE(store.reject_agent("pg-reject-agent"));
                REQUIRE_FALSE(store.reject_agent("pg-reject-agent"));
                REQUIRE_FALSE(store.reject_agent("pg-no-such-agent"));
            }
        }
    }
}

SCENARIO("[postgres] A legacy view whose group is only in its config is listed to that group's members")
{
    test::TestSchema schema;
    GIVEN("a view stored with group_id 0 and the group in its config")
    {
        int64_t member_id = 0;
        int64_t view_id = 0;
        {
            PostgresStore store(schema.dsn());
            const auto group = store.create_group("pg-legacy-view-group");
            member_id = store.create_user("pg-legacy-member-" + std::to_string(group), "hash", "group_viewer");
            store.set_user_groups(member_id, {group});
            ViewRecord view;
            view.name = "pg-legacy";
            view.owner_user_id = 1;
            view.group_id = group;
            view.created_at = 1;
            view_id = store.create_view(view);
        }
        {
            // Simulate a row written before group scoping: the column is 0.
            PGconn* conn = PQconnectdb(schema.dsn().c_str());
            REQUIRE(PQstatus(conn) == CONNECTION_OK);
            const auto sql = "UPDATE views SET group_id=0 WHERE view_id=" + std::to_string(view_id) + ";";
            PQclear(PQexec(conn, sql.c_str()));
            PQfinish(conn);
        }

        WHEN("the store is opened again")
        {
            PostgresStore store(schema.dsn());

            THEN("the group member's list includes the view")
            {
                const auto views = store.list_views(member_id);
                REQUIRE(std::any_of(views.begin(), views.end(), [view_id](const ViewRecord& v) {
                    return v.view_id == view_id;
                }));
            }
        }
    }
}

#endif // HAVE_LIBPQ
