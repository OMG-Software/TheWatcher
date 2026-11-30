#include "../server/sqlite_raii.hpp"
#include "../server/store_sqlite.hpp"
#include "server/setting_parse.hpp"
#include "server/store.hpp"
#include "test_support/background_call.hpp"
#include "test_support/enrollment_client.hpp"
#include "test_support/server_runner.hpp"
#include "test_support/temp_dir.hpp"
#include "test_support/timing.hpp"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <future>
#include <string>
#include <thread>

#include <sqlite3.h>
#include <zmq.h>

using namespace thewatcher::test;
using namespace std::chrono_literals;

namespace
{

// Server configuration that asks the OS for both ZeroMQ ports.
thewatcher::server::ServerConfig os_assigned_config()
{
    auto config = make_in_memory_server_config();
    config.bind_address = "tcp://127.0.0.1:*";
    config.enrollment_address = "tcp://127.0.0.1:*";
    config.api_port = 0;
    return config;
}

// The port at the end of "tcp://host:port"; 0 when it is not a number.
int port_of(const std::string& endpoint)
{
    const auto colon = endpoint.rfind(':');
    if (colon == std::string::npos)
        return 0;
    try
    {
        return std::stoi(endpoint.substr(colon + 1));
    }
    catch (const std::exception&)
    {
        return 0;
    }
}

} // namespace

SCENARIO("The server build provides ZeroMQ CURVE support")
{
    GIVEN("the linked ZeroMQ library")
    {
        WHEN("CURVE support is queried")
        {
            int has_curve = zmq_has("curve");

            THEN("CURVE is available for encrypted agent traffic")
            {
                REQUIRE(has_curve == 1);
            }
        }
    }
}

SCENARIO("Pending enrollment responses do not approve agents before operator approval")
{
    GIVEN("a running server with an empty store")
    {
        ServerRunner runner(make_in_memory_server_config());
        REQUIRE(runner.startup.wait().started);
        REQUIRE(runner.error == nullptr);

        WHEN("an unknown agent sends its first enrollment request")
        {
            auto response = enroll(
                runner.config.enrollment_address,
                make_enroll_request("pending-agent", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "pending-host"));

            THEN("the response keeps the agent pending")
            {
                REQUIRE(response.has_value());
                REQUIRE(response->approved == false);
                REQUIRE(response->message == "pending approval");
            }
        }
    }
}

SCENARIO("Server startup failures are reported before foreground mode is declared running")
{
    GIVEN("a server configured with an invalid ZMQ bind address")
    {
        auto config = make_in_memory_server_config();
        config.bind_address = "tcp://127.0.0.1:not-a-port";

        WHEN("the server is started on a worker thread")
        {
            ServerRunner runner(config);
            auto result = runner.startup.wait();
            runner.join();

            THEN("the startup signal reports failure instead of success")
            {
                REQUIRE_FALSE(result.started);
                REQUIRE(runner.error != nullptr);
            }

            AND_THEN("the failure message is available to the foreground runner")
            {
                REQUIRE_FALSE(result.message.empty());
            }
        }
    }
}

namespace
{
// Counts the rows of the sessions table through its own connection.
int stored_session_count(const std::string& path)
{
    thewatcher::server::sqlite::Connection conn(path);
    thewatcher::server::sqlite::Stmt st;
    REQUIRE(sqlite3_prepare_v2(conn, "SELECT COUNT(*) FROM sessions;", -1, &st.s, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(st.s) == SQLITE_ROW);
    return sqlite3_column_int(st.s, 0);
}
} // namespace

SCENARIO("An idle server purges expired sessions on its own")
{
    GIVEN("a database holding an expired session and a server that receives no requests")
    {
        ScopedTempDir dir{"idle-purge"};
        const auto db_path = (dir / "idle.db").string();
        {
            thewatcher::server::SqliteStore store(db_path);
            thewatcher::server::SessionRecord session;
            session.token = "long-expired";
            session.user_id = 1; // the bootstrapped admin
            session.created_at = 1;
            session.expires_at = 2; // long past
            store.create_session(session);
        }
        REQUIRE(stored_session_count(db_path) == 1);
        auto config = make_in_memory_server_config();
        config.db_path = db_path;

        WHEN("the server runs with no login or session request")
        {
            ServerRunner runner(config);
            REQUIRE(runner.startup.wait().started);

            THEN("the periodic maintenance removes the expired session")
            {
                REQUIRE(eventually(
                    [&] {
                        return stored_session_count(db_path) == 0;
                    },
                    10s, 100ms));
            }
        }
    }
}

SCENARIO("A stop requested before the server finishes starting is not lost (issue #84)")
{
    GIVEN("a server that is told to stop before run() is entered")
    {
        thewatcher::server::Server server(make_in_memory_server_config());
        server.stop();

        WHEN("run() is started afterwards")
        {
            thewatcher::server::StartupSignal startup;
            thewatcher::test::BackgroundCall finished([&] {
                server.run(&startup);
            });

            THEN("run() returns on its own instead of serving until killed")
            {
                REQUIRE(finished.wait_for(5s) == std::future_status::ready);
                REQUIRE_NOTHROW(finished.get());
            }
        }
    }
}

SCENARIO("A corrupt stored setting does not stop the monitoring loop (issue #47)")
{
    GIVEN("a database whose numeric settings hold non-numeric text and a running server")
    {
        ScopedTempDir dir("lifecycle-bad-settings");
        const auto db_path = (dir.path() / "bad-settings.db").string();
        {
            auto store = thewatcher::server::make_store("sqlite", db_path);
            store->set_setting("escalation_timeout_seconds", "not-a-number");
            store->set_setting("reports.enabled", "true");
            store->set_setting("reports.hour", "eight");
        }
        auto config = make_in_memory_server_config();
        config.db_path = db_path;
        ServerRunner runner(config);
        REQUIRE(runner.startup.wait().started);

        WHEN("the periodic checks have run more than once")
        {
            std::this_thread::sleep_for(2500ms);

            THEN("the server is still serving and no error escaped run()")
            {
                REQUIRE(runner.error == nullptr);
                auto response = enroll(runner.config.enrollment_address,
                                       make_enroll_request("survivor", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
                REQUIRE(response.has_value());
            }
        }
    }
}

SCENARIO("Integer settings fall back to their default when the stored text is invalid (issue #47)")
{
    GIVEN("stored values and a default")
    {
        using thewatcher::server::parse_int_setting;

        THEN("a valid number is used as is")
        {
            REQUIRE(parse_int_setting("3600", 5, "test") == 3600);
            REQUIRE(parse_int_setting("-1", 5, "test") == -1);
        }

        THEN("text, empty, trailing junk and overflow yield the default")
        {
            REQUIRE(parse_int_setting("abc", 5, "test") == 5);
            REQUIRE(parse_int_setting("", 5, "test") == 5);
            REQUIRE(parse_int_setting("12abc", 5, "test") == 5);
            REQUIRE(parse_int_setting("99999999999999999999", 5, "test") == 5);
        }
    }
}

SCENARIO("A server asked for OS-assigned ports reports the endpoints it bound")
{
    GIVEN("a server configured with tcp://127.0.0.1:* for both ZeroMQ addresses and API port 0")
    {
        const auto config = os_assigned_config();
        std::exception_ptr failure;
        thewatcher::server::StartupSignal startup;
        thewatcher::server::Server server(config);
        std::thread worker([&] {
            try
            {
                server.run(&startup);
            }
            catch (...)
            {
                failure = std::current_exception();
                startup.fail(failure);
            }
        });

        WHEN("startup succeeds")
        {
            const auto result = startup.wait();
            REQUIRE(result.started);

            THEN("both endpoints are concrete with a non-zero port, and the API has a port")
            {
                REQUIRE(port_of(server.router_endpoint()) > 0);
                REQUIRE(port_of(server.enrollment_endpoint()) > 0);
                REQUIRE(server.router_endpoint() != server.enrollment_endpoint());
                REQUIRE(server.api_port() > 0);
            }

            AND_THEN("a client gets an enrollment reply on the reported enrollment endpoint")
            {
                auto response = enroll(
                    server.enrollment_endpoint(),
                    make_enroll_request("os-port-agent", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "os-port-host"));
                REQUIRE(response.has_value());
                REQUIRE(response->approved == false);
            }
        }

        server.stop();
        worker.join();
    }
}

SCENARIO("Two servers started side by side with OS-assigned ports do not share a port")
{
    GIVEN("two servers configured with tcp://127.0.0.1:* and API port 0")
    {
        ServerRunner first(os_assigned_config());
        ServerRunner second(os_assigned_config());

        WHEN("both have started")
        {
            REQUIRE(first.startup.wait().started);
            REQUIRE(second.startup.wait().started);

            THEN("their ROUTER, enrollment and API ports are all different")
            {
                REQUIRE(first.server.router_endpoint() != second.server.router_endpoint());
                REQUIRE(first.server.enrollment_endpoint() != second.server.enrollment_endpoint());
                REQUIRE(first.server.api_port() != second.server.api_port());
            }

            AND_THEN("each answers enrollment on its own endpoint")
            {
                for (auto* runner : {&first, &second})
                {
                    auto response =
                        enroll(runner->server.enrollment_endpoint(),
                               make_enroll_request("side-by-side", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "host"));
                    REQUIRE(response.has_value());
                }
            }
        }
    }
}
