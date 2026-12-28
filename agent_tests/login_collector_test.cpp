#include "agent/collectors/login_collector.hpp"
#include "common/collector_config.hpp"

#include <catch2/catch_test_macros.hpp>

#include <filesystem>
#include <fstream>
#include <string>

using namespace thewatcher;
using namespace thewatcher::agent;

SCENARIO("Fixed-size login record fields are read up to their end")
{
    GIVEN("a field that is full and one that is not")
    {
        const char full[4] = {'r', 'o', 'o', 't'};
        const char part[8] = {'b', 'o', 'b', '\0', 'x', 'y', 'z', 'w'};

        THEN("the text stops at the first NUL or at the end of the field")
        {
            REQUIRE(bounded_text(full) == "root");
            REQUIRE(bounded_text(part) == "bob");
        }
    }
}

SCENARIO("A file of login records that ends inside one is noticed")
{
    GIVEN("a file of two ten-byte records")
    {
        const auto path = std::filesystem::temp_directory_path() / "thewatcher_login_records_test";
        const auto write = [&](size_t size) {
            std::ofstream(path, std::ios::binary) << std::string(size, 'x');
        };

        WHEN("it is whole, cut short, empty and missing")
        {
            write(20);
            const bool whole = ends_inside_record(path, 10);
            write(13);
            const bool cut = ends_inside_record(path, 10);
            write(0);
            const bool empty = ends_inside_record(path, 10);
            std::filesystem::remove(path);
            const bool missing = ends_inside_record(path, 10);

            THEN("only the one cut short ends inside a record")
            {
                REQUIRE_FALSE(whole);
                REQUIRE(cut);
                REQUIRE_FALSE(empty);
                REQUIRE_FALSE(missing);
            }
        }
    }
}

SCENARIO("The login collector names every session or says it does not know")
{
    GIVEN("a snapshot holding what an earlier pass found")
    {
        SystemMetrics metrics;
        metrics.logins.available = true;
        metrics.logins.sessions.push_back({"stale", "", "", 0});
        LoginCollector collector;

        WHEN("the collector runs on this machine, which may keep no login records")
        {
            collector.update(metrics);

            THEN("the old reading is gone, every session has a user, and unknown lists no one")
            {
                REQUIRE(collector.name() == "logins");
                for (const auto& session : metrics.logins.sessions)
                {
                    REQUIRE_FALSE(session.username.empty());
                    REQUIRE(session.username != "stale");
                }
                REQUIRE((metrics.logins.available || metrics.logins.sessions.empty()));
            }
        }
    }
}

SCENARIO("Logins survive the wire and default for older peers")
{
    GIVEN("a snapshot with a login and a login monitor with every field changed")
    {
        SystemMetrics metrics;
        metrics.logins.available = true;
        metrics.logins.sessions.push_back({"alice", "pts/0", "192.0.2.7", 1'790'000'000'000});
        CollectorConfig config;
        config.logins = {false, 1, 2, 3, 4};

        WHEN("both are packed and unpacked")
        {
            const auto decoded = proto::unpack<SystemMetrics>(proto::pack(metrics));
            const auto decoded_config = proto::unpack<CollectorConfig>(proto::pack(config));

            THEN("nothing is lost")
            {
                REQUIRE(decoded.logins.available);
                REQUIRE(decoded.logins.sessions.size() == 1);
                REQUIRE(decoded.logins.sessions[0].username == "alice");
                REQUIRE(decoded.logins.sessions[0].terminal == "pts/0");
                REQUIRE(decoded.logins.sessions[0].remote_host == "192.0.2.7");
                REQUIRE(decoded.logins.sessions[0].login_time_ms == 1'790'000'000'000);
                REQUIRE_FALSE(decoded_config.logins.enabled);
                REQUIRE(decoded_config.logins.warning_users == 1);
                REQUIRE(decoded_config.logins.degraded_users == 2);
                REQUIRE(decoded_config.logins.critical_users == 3);
                REQUIRE(decoded_config.logins.readings == 4);
            }
        }
    }
}
