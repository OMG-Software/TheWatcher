#include "agent/collectors/login_collector.hpp"
#include "common/collector_config.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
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

namespace
{

// Gives out some bytes, then fails as a disk would.
class FailingBuffer final : public std::stringbuf
{
public:
    using std::stringbuf::stringbuf;

protected:
    int_type underflow() override
    {
        throw std::runtime_error("read error");
    }
    std::streamsize xsgetn(char* out, std::streamsize count) override
    {
        if (in_avail() < count)
            return underflow();
        return std::stringbuf::xsgetn(out, count);
    }
};

} // namespace

SCENARIO("Login records are used only when all of them could be read")
{
    using Record = std::array<char, 10>;
    const auto records_in = [](size_t bytes) {
        std::istringstream in(std::string(bytes, 'x'));
        const auto records = read_records<Record>(in);
        return records ? std::optional(records->size()) : std::nullopt;
    };

    GIVEN("streams that are whole, empty and cut short")
    {
        THEN("only the one cut short gives nothing")
        {
            REQUIRE(records_in(20) == 2);
            REQUIRE(records_in(0) == 0);
            REQUIRE_FALSE(records_in(13).has_value());
            REQUIRE_FALSE(records_in(3).has_value());
        }
    }

    GIVEN("a file that cannot be opened")
    {
        std::ifstream missing("no-such-directory/utmp", std::ios::binary);

        THEN("that is not a file without records")
        {
            REQUIRE_FALSE(read_records<Record>(missing).has_value());
        }
    }

    GIVEN("a stream that fails after a whole record")
    {
        FailingBuffer buffer(std::string(10, 'x'));
        std::istream in(&buffer);

        WHEN("it is read")
        {
            const auto records = read_records<Record>(in);

            THEN("the record before the error is not taken for all there are")
            {
                REQUIRE_FALSE(records.has_value());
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
