// ApiServer startup and agent-approval tests.
//
// - start() must report a failed bind, so Server::run() can fail startup
//   instead of announcing a REST API that is not listening.
// - Approval must not bind a CURVE key that already belongs to another
//   approved agent: ZAP maps each key to one agent_id, so a duplicate would
//   rebind the key and cut the original agent off.
#include "../server/api.hpp"
#include "../server/store.hpp"
#include "../server/zap_handler.hpp"
#include "common/crypto.hpp"
#include "test_support/background_call.hpp"
#include "test_support/net_helpers.hpp"
#include "test_support/server_fixture.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <httplib.h>
#include <zmq.hpp>

using thewatcher::server::AgentRecord;
using thewatcher::server::ApiServer;
using thewatcher::test::login_as_default_admin;

namespace
{

// An ApiServer on an in-memory store, started on a free port.
struct ApiFixture
{
    ApiFixture()
        : store(thewatcher::server::make_store("sqlite", ":memory:"))
        , api(*store, zap, "127.0.0.1", 0)
        , client(start(api))
    {
        client.set_connection_timeout(5, 0);
        client.set_read_timeout(5, 0);
    }

    ~ApiFixture()
    {
        api.stop();
    }

    zmq::context_t ctx{1};
    std::unique_ptr<thewatcher::server::Store> store;
    thewatcher::server::ZapHandler zap{ctx};
    ApiServer api;
    httplib::Client client;

private:
    // Starts `api` on its OS-assigned port (held from the bind on, so no other
    // process can take it) and returns the base URL of that port, which the
    // client member is built from.
    static std::string start(ApiServer& api)
    {
        api.start();
        return "http://127.0.0.1:" + std::to_string(api.port());
    }
};

AgentRecord agent(const std::string& agent_id, const std::string& key, bool approved)
{
    AgentRecord rec;
    rec.agent_id = agent_id;
    rec.hostname = agent_id + "-host";
    rec.platform = "linux";
    rec.curve_public_key_z85 = key;
    rec.approved = approved;
    return rec;
}

} // namespace

SCENARIO("An ApiServer asked for port 0 binds an OS-assigned port and reports it")
{
    GIVEN("an API server configured with port 0")
    {
        zmq::context_t ctx{1};
        auto store = thewatcher::server::make_store("sqlite", ":memory:");
        thewatcher::server::ZapHandler zap{ctx};
        ApiServer api(*store, zap, "127.0.0.1", 0);

        WHEN("it is started")
        {
            api.start();

            THEN("it reports a non-zero port and answers HTTP on it")
            {
                REQUIRE(api.port() > 0);
                httplib::Client client("http://127.0.0.1:" + std::to_string(api.port()));
                client.set_connection_timeout(5, 0);
                client.set_read_timeout(5, 0);
                REQUIRE(login_as_default_admin(client));
            }

            api.stop();
        }
    }
}

SCENARIO("ApiServer::start reports an address that cannot be bound")
{
    GIVEN("an API server configured for an address this host does not own")
    {
        // 192.0.2.1 is TEST-NET-1 (RFC 5737): never a local address, so bind()
        // fails with EADDRNOTAVAIL. (A busy port is not a reliable failure:
        // cpp-httplib sets SO_REUSEPORT on Linux.)
        zmq::context_t ctx{1};
        auto store = thewatcher::server::make_store("sqlite", ":memory:");
        thewatcher::server::ZapHandler zap{ctx};
        ApiServer api(*store, zap, "192.0.2.1", 0);

        WHEN("it is started")
        {
            THEN("start() throws instead of returning as if it were listening")
            {
                REQUIRE_THROWS_AS(api.start(), std::runtime_error);
            }
        }
    }
}

SCENARIO("Approval refuses a CURVE key that another approved agent holds")
{
    GIVEN("an approved agent and a pending agent stored with the same key")
    {
        thewatcher::crypto::init();
        const auto shared = thewatcher::crypto::generate_curve_keypair().public_key_z85;
        const auto unique = thewatcher::crypto::generate_curve_keypair().public_key_z85;

        ApiFixture fx;
        fx.store->upsert_agent(agent("original-agent", shared, true));
        fx.zap.add_key(shared, "original-agent");
        fx.store->upsert_agent(agent("duplicate-agent", shared, false));
        fx.store->upsert_agent(agent("unique-agent", unique, false));
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("an admin approves the agent with the duplicated key")
        {
            auto res = fx.client.Post("/api/agents/duplicate-agent/approve", R"({"group_ids":[]})", "application/json");

            THEN("the request is refused with 409 and nothing is rebound")
            {
                REQUIRE(res);
                REQUIRE(res->status == 409);
                auto dup = fx.store->get_agent("duplicate-agent");
                REQUIRE(dup);
                REQUIRE_FALSE(dup->approved);
                REQUIRE(fx.zap.user_id_for_key(shared) == std::optional<std::string>("original-agent"));
            }
        }

        WHEN("an admin approves an agent whose key is not in use")
        {
            auto res = fx.client.Post("/api/agents/unique-agent/approve", R"({"group_ids":[]})", "application/json");

            THEN("the approval succeeds and the key is bound to that agent")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                REQUIRE(fx.zap.user_id_for_key(unique) == std::optional<std::string>("unique-agent"));
            }
        }
    }
}

SCENARIO("Alert notes are cut on a UTF-8 boundary and lists survive invalid stored text (issue #147)")
{
    GIVEN("an approved agent with one open alert")
    {
        ApiFixture fx;
        fx.store->upsert_agent(agent("utf8-agent", "", true));
        thewatcher::server::AlertRecord alert;
        alert.agent_id = "utf8-agent";
        alert.indicator = "cpu";
        alert.old_status = "green";
        alert.new_status = "red";
        alert.message = "cpu high";
        alert.created_at = 1;
        const auto alert_id = fx.store->insert_alert(alert);
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("the alert is acknowledged with a 4,097-byte note whose last character is two bytes")
        {
            const std::string note = std::string(4095, 'a') + "\xC3\xA9"; // ... + "é"
            const auto body = nlohmann::json{
                {"note", note}
            }.dump();
            auto ack = fx.client.Post("/api/alerts/" + std::to_string(alert_id) + "/ack", body, "application/json");
            REQUIRE(ack);
            REQUIRE(ack->status == 200);

            THEN("the stored note drops the whole character and GET /api/alerts still works")
            {
                const auto alerts = fx.store->list_alerts(false);
                REQUIRE(alerts.size() == 1);
                REQUIRE(alerts[0].note == std::string(4095, 'a'));
                auto list = fx.client.Get("/api/alerts");
                REQUIRE(list);
                REQUIRE(list->status == 200);
            }
        }

        WHEN("a note with invalid UTF-8 is already in the database")
        {
            fx.store->acknowledge_alert(alert_id, "thewatcher", 2, std::string("bad \xC3", 5));
            auto list = fx.client.Get("/api/alerts");

            THEN("GET /api/alerts returns 200 with the bad byte replaced")
            {
                REQUIRE(list);
                REQUIRE(list->status == 200);
                const auto alerts = nlohmann::json::parse(list->body);
                REQUIRE(alerts.size() == 1);
                REQUIRE(alerts[0]["note"].get<std::string>() == "bad \xEF\xBF\xBD");
            }
        }
    }
}

SCENARIO("GET /api/agents survives an agent hostname with invalid UTF-8 (issue #147)")
{
    GIVEN("an approved agent whose stored hostname ends in a lone UTF-8 lead byte")
    {
        ApiFixture fx;
        auto rec = agent("bad-host-agent", "", true);
        rec.hostname = std::string("host\xC3", 5);
        fx.store->upsert_agent(rec);
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("the agent list is requested")
        {
            auto res = fx.client.Get("/api/agents");

            THEN("it returns 200 with the bad byte replaced")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                const auto agents = nlohmann::json::parse(res->body);
                REQUIRE(agents.size() == 1);
                REQUIRE(agents[0]["hostname"].get<std::string>() == "host\xEF\xBF\xBD");
            }
        }
    }
}

SCENARIO("GET /api/agents carries the status engine's latest status per indicator (issue #114)")
{
    GIVEN("an agent whose cpu went green to red and whose disk went green to amber")
    {
        ApiFixture fx;
        fx.store->upsert_agent(agent("a1", "", true));
        fx.store->upsert_agent(agent("quiet", "", true));
        using thewatcher::server::StatusHistoryRow;
        fx.store->insert_status_history(StatusHistoryRow{0, "a1", "cpu", "grey", "green", "cpu ok", 1000});
        fx.store->insert_status_history(StatusHistoryRow{0, "a1", "cpu", "green", "red", "cpu high", 2000});
        fx.store->insert_status_history(StatusHistoryRow{0, "a1", "disk:/", "grey", "amber", "disk full", 1500});
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("the agent list is requested")
        {
            auto res = fx.client.Get("/api/agents");

            THEN("each agent lists the newest status of every indicator it has history for")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                const auto agents = nlohmann::json::parse(res->body);
                REQUIRE(agents.size() == 2);
                for (const auto& item : agents)
                {
                    if (item["agent_id"] == "a1")
                    {
                        REQUIRE(item["indicator_status"]["cpu"] == "red");
                        REQUIRE(item["indicator_status"]["disk:/"] == "amber");
                        REQUIRE(item["indicator_status"].size() == 2);
                    }
                    else
                    {
                        // No evaluation yet: an empty object, not a missing field.
                        REQUIRE(item["indicator_status"].is_object());
                        REQUIRE(item["indicator_status"].empty());
                    }
                }
            }
        }
    }
}

SCENARIO("indicator_status keeps a stable indicator whose only row is old (issue #114)")
{
    GIVEN("an agent with one old disk:/ transition to green and 250 newer cpu transitions")
    {
        ApiFixture fx;
        fx.store->upsert_agent(agent("a1", "", true));
        using thewatcher::server::StatusHistoryRow;
        fx.store->insert_status_history(StatusHistoryRow{0, "a1", "disk:/", "grey", "green", "disk ok", 1});
        for (int i = 0; i < 250; ++i)
        {
            const bool high = i % 2 == 0;
            fx.store->insert_status_history(StatusHistoryRow{0, "a1", "cpu", high ? "green" : "yellow",
                                                             high ? "yellow" : "green", "cpu flaps", 1000 + i});
        }
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("the agent list is requested")
        {
            auto res = fx.client.Get("/api/agents");

            THEN("disk:/ is still green and cpu has its newest status")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                const auto agents = nlohmann::json::parse(res->body);
                REQUIRE(agents.size() == 1);
                REQUIRE(agents[0]["indicator_status"]["disk:/"] == "green");
                REQUIRE(agents[0]["indicator_status"]["cpu"] == "green"); // i=249 is odd: yellow -> green
            }
        }
    }
}

SCENARIO("Oversize settings values are rejected, not truncated (issue #147)")
{
    GIVEN("a logged-in global admin")
    {
        ApiFixture fx;
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("reports_webhook_url is longer than 2048 bytes")
        {
            const auto url = "http://hooks.example.com/" + std::string(2048, 'a');
            const auto body = nlohmann::json{
                {"reports_webhook_url",
                 url}
            }.dump();
            auto res = fx.client.Put("/api/settings", body, "application/json");

            THEN("the request fails with 400 and nothing is stored")
            {
                REQUIRE(res);
                REQUIRE(res->status == 400);
                REQUIRE(fx.store->get_setting("reports.webhook_url", "").empty());
            }
        }

        WHEN("the same request also enables reports")
        {
            const auto url = "http://hooks.example.com/" + std::string(2048, 'a');
            const auto body = nlohmann::json{
                {"reports_enabled",     true},
                {"reports_webhook_url",
                 url                        }
            }.dump();
            auto res = fx.client.Put("/api/settings", body, "application/json");

            THEN("reports stay disabled")
            {
                REQUIRE(res);
                REQUIRE(res->status == 400);
                REQUIRE(fx.store->get_setting("reports.enabled", "false") == "false");
            }
        }
    }
}

SCENARIO("Only real loopback addresses get the loopback origin exception (issue #164)")
{
    GIVEN("a logged-in admin talking to the API on 127.0.0.1")
    {
        ApiFixture fx;
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("an unsafe request carries an Origin whose DNS name starts with \"127.\"")
        {
            httplib::Headers headers{
                {"Origin", "http://127.attacker.example"}
            };
            auto res = fx.client.Post("/api/groups", headers, R"({"name":"Spoofed"})", "application/json");

            THEN("the request is refused")
            {
                REQUIRE(res);
                REQUIRE(res->status == 403);
            }
        }

        WHEN("the same request comes from a loopback dashboard on another port")
        {
            httplib::Headers headers{
                {"Origin", "http://127.0.0.1:5173"}
            };
            auto res = fx.client.Post("/api/groups", headers, R"({"name":"Dev Dashboard"})", "application/json");

            THEN("it is allowed")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
            }
        }
    }
}

SCENARIO("ApiServer::stop returns promptly when called right after start (issue #50)")
{
    GIVEN("an API server that has just been started")
    {
        zmq::context_t ctx{1};
        auto store = thewatcher::server::make_store("sqlite", ":memory:");
        thewatcher::server::ZapHandler zap{ctx};
        ApiServer api(*store, zap, "127.0.0.1", 0); // 0: the OS picks a free port
        api.start();

        WHEN("stop() is called before the accept loop has had time to run")
        {
            thewatcher::test::BackgroundCall stopped([&] {
                api.stop();
            });

            THEN("stop() returns instead of waiting on a listener that never ends")
            {
                REQUIRE(stopped.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
            }
        }
    }
}

SCENARIO("Commands for agents that are not connected are refused (issue #54)")
{
    GIVEN("an approved agent that is offline and one that is connected")
    {
        ApiFixture fx;
        auto offline = agent("agent-offline", "", true);
        offline.connected = false;
        fx.store->upsert_agent(offline);
        auto online = agent("agent-online", "", true);
        online.connected = true;
        fx.store->upsert_agent(online);
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("an operator sends a command to the offline agent")
        {
            auto res = fx.client.Post("/api/agents/agent-offline/restart_collectors", "", "application/json");

            THEN("the API answers 409 and queues nothing")
            {
                REQUIRE(res);
                REQUIRE(res->status == 409);
                std::vector<thewatcher::server::PendingCommand> queued;
                fx.api.drain_commands(queued);
                REQUIRE(queued.empty());
            }
        }

        WHEN("an operator pauses the offline agent")
        {
            auto res = fx.client.Post("/api/agents/agent-offline/pause", "", "application/json");

            THEN("it is refused and the agent is not put into maintenance")
            {
                REQUIRE(res);
                REQUIRE(res->status == 409);
                REQUIRE_FALSE(fx.store->get_agent("agent-offline")->maintenance);
            }
        }

        WHEN("an operator sends a command to the connected agent")
        {
            auto res = fx.client.Post("/api/agents/agent-online/restart_collectors", "", "application/json");

            THEN("the command is queued for it")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                std::vector<thewatcher::server::PendingCommand> queued;
                fx.api.drain_commands(queued);
                REQUIRE(queued.size() == 1);
                REQUIRE(queued[0].agent_id == "agent-online");
            }
        }
    }
}

SCENARIO("ApiServer::stop without start is harmless (issue #50)")
{
    GIVEN("an API server that was never started")
    {
        zmq::context_t ctx{1};
        auto store = thewatcher::server::make_store("sqlite", ":memory:");
        thewatcher::server::ZapHandler zap{ctx};
        ApiServer api(*store, zap, "127.0.0.1", 0); // 0: the OS picks a free port

        WHEN("stop() is called")
        {
            THEN("it returns without error")
            {
                REQUIRE_NOTHROW(api.stop());
            }
        }
    }
}

SCENARIO("Every command route refuses an agent that is not reachable (issue #54)")
{
    GIVEN("an agent stored as connected but with no live route")
    {
        ApiFixture fx;
        auto stale = agent("agent-stale", "", true);
        stale.connected = true;
        stale.collection_interval = 30;
        stale.process_limit = 25;
        fx.store->upsert_agent(stale);
        fx.api.set_connectivity_check([](const std::string&) {
            return false; // the server has no learned route for anyone
        });
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("an operator uses the command, set_interval, set_process_limit and pause routes")
        {
            const auto command =
                fx.client.Post("/api/agents/agent-stale/command", R"({"command_type":6})", "application/json");
            const auto interval = fx.client.Post("/api/agents/agent-stale/set_interval", R"({"interval_seconds":10})",
                                                 "application/json");
            const auto limit =
                fx.client.Post("/api/agents/agent-stale/set_process_limit", R"({"limit":5})", "application/json");
            const auto pause = fx.client.Post("/api/agents/agent-stale/pause", "", "application/json");

            THEN("all are refused with 409, nothing is queued and the store is unchanged")
            {
                REQUIRE(command);
                REQUIRE(command->status == 409);
                REQUIRE(interval);
                REQUIRE(interval->status == 409);
                REQUIRE(limit);
                REQUIRE(limit->status == 409);
                REQUIRE(pause);
                REQUIRE(pause->status == 409);
                std::vector<thewatcher::server::PendingCommand> queued;
                fx.api.drain_commands(queued);
                REQUIRE(queued.empty());
                const auto after = fx.store->get_agent("agent-stale");
                REQUIRE(after->collection_interval == 30);
                REQUIRE(after->process_limit == 25);
                REQUIRE_FALSE(after->maintenance);
            }
        }
    }

    GIVEN("an agent the server can reach")
    {
        ApiFixture fx;
        auto live = agent("agent-live", "", true);
        live.connected = true;
        fx.store->upsert_agent(live);
        fx.api.set_connectivity_check([](const std::string& id) {
            return id == "agent-live";
        });
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("an operator sets its interval")
        {
            const auto res =
                fx.client.Post("/api/agents/agent-live/set_interval", R"({"interval_seconds":10})", "application/json");

            THEN("the change is stored and the command is queued")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                REQUIRE(fx.store->get_agent("agent-live")->collection_interval == 10);
                std::vector<thewatcher::server::PendingCommand> queued;
                fx.api.drain_commands(queued);
                REQUIRE(queued.size() == 1);
            }
        }
    }
}

SCENARIO("GET /api/settings survives malformed report settings (issue #49)")
{
    GIVEN("stored reports.hour and reports.day_of_week values that are not valid")
    {
        ApiFixture fx;
        fx.store->set_setting("reports.hour", "banana");
        fx.store->set_setting("reports.day_of_week", "99");
        REQUIRE(login_as_default_admin(fx.client));

        WHEN("an admin reads the settings")
        {
            const auto res = fx.client.Get("/api/settings");

            THEN("the effective defaults are returned")
            {
                REQUIRE(res);
                REQUIRE(res->status == 200);
                const auto body = nlohmann::json::parse(res->body);
                REQUIRE(body["reports_hour"] == 8);
                REQUIRE(body["reports_day_of_week"] == 1);
            }
        }
    }
}
