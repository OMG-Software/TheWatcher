#include "server.hpp"

#include "agent_id.hpp"
#include "command_ack.hpp"
#include "common/SingleLog.hpp"
#include "common/commands.hpp"
#include "common/crypto.hpp"
#include "common/metrics.hpp"
#include "common/text_safety.hpp"
#include "common/zmq_limits.hpp"
#include "common/zmq_liveness.hpp"
#include "common/zmq_retry.hpp"
#include "ingest_sanitize.hpp"
#include "offline_alerts.hpp"
#include "peer_address.hpp"
#include "report_generator.hpp"
#include "retention.hpp"
#include "router_send.hpp"
#include "setting_parse.hpp"
#include "status_engine.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <stdexcept>
#include <thread>

namespace thewatcher::server
{

using namespace thewatcher::proto;

namespace
{

    int64_t now_ms()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    // The "Peer-Address" property libzmq attaches to a received message, or an
    // empty string when the transport sets none.
    std::string peer_address_of(zmq::message_t& msg)
    {
        try
        {
            return msg.gets("Peer-Address");
        }
        catch (const zmq::error_t&)
        {
            return {};
        }
    }

    // SEC-05, #157: every string that came from a peer goes through this one
    // sanitiser before it is logged (see common/text_safety.hpp).
    using text::sanitize_log_text;

    // Logs take a C string; keeps the call sites short.
    std::string safe(const std::string& peer_text)
    {
        return sanitize_log_text(peer_text);
    }

    const char* frame_type_name(uint8_t type)
    {
        switch (static_cast<FrameType>(type))
        {
        case FrameType::HEARTBEAT:
            return "HEARTBEAT";
        case FrameType::METRICS:
            return "METRICS";
        case FrameType::COMMAND:
            return "COMMAND";
        case FrameType::COMMAND_ACK:
            return "COMMAND_ACK";
        case FrameType::CONFIG_UPDATE:
            return "CONFIG_UPDATE";
        case FrameType::ENROLL_REQUEST:
            return "ENROLL_REQUEST";
        case FrameType::ENROLL_RESPONSE:
            return "ENROLL_RESPONSE";
        case FrameType::CONFIG_REQUEST:
            return "CONFIG_REQUEST";
        case FrameType::LOG_MATCH:
            return "LOG_MATCH";
        }
        return "UNKNOWN";
    }

    void log_received_metrics_summary(const std::string& agent_id, const SystemMetrics& metrics, int64_t timestamp_ms,
                                      std::size_t payload_size)
    {
        LOGF_DEBUG(
            "Received metrics agent_id=%s host=%s platform=%s timestamp_ms=%lld payload_size=%zu uptime_seconds=%.0f "
            "cpu_usage=%.2f memory_usage=%.2f disks=%zu networks=%zu processes=%zu",
            safe(agent_id).c_str(), safe(metrics.hostname).c_str(), safe(metrics.platform).c_str(),
            static_cast<long long>(timestamp_ms), payload_size, metrics.uptime_seconds, metrics.cpu.usage_percent,
            metrics.memory.usage_percent, metrics.disks.size(), metrics.networks.size(), metrics.top_processes.size());
        if (!metrics.disks.empty())
        {
            const auto& disk = metrics.disks.front();
            LOGF_TRACE("Received first disk agent_id=%s mount=%s fs=%s usage=%.2f total_bytes=%llu used_bytes=%llu",
                       safe(agent_id).c_str(), safe(disk.mount_point).c_str(), safe(disk.filesystem).c_str(),
                       disk.usage_percent, static_cast<unsigned long long>(disk.total_bytes),
                       static_cast<unsigned long long>(disk.used_bytes));
        }
        if (!metrics.networks.empty())
        {
            const auto& network = metrics.networks.front();
            LOGF_TRACE("Received first network agent_id=%s interface=%s up=%d recv_per_sec=%llu sent_per_sec=%llu",
                       safe(agent_id).c_str(), safe(network.interface_name).c_str(), network.is_up ? 1 : 0,
                       static_cast<unsigned long long>(network.bytes_recv_per_sec),
                       static_cast<unsigned long long>(network.bytes_sent_per_sec));
        }
        if (!metrics.top_processes.empty())
        {
            const auto& process = metrics.top_processes.front();
            LOGF_TRACE("Received top process agent_id=%s pid=%u name=%s cpu=%.2f rss_bytes=%llu",
                       safe(agent_id).c_str(), process.pid, safe(process.name).c_str(), process.cpu_percent,
                       static_cast<unsigned long long>(process.memory_rss_bytes));
        }
    }

} // namespace

// ── Construction ──────────────────────────────────────────────────────────────

// Opens the store named by config.db_type, creates the ZAP handler and API
// server, and preloads the keys of approved agents into ZAP, bound to their
// agent ids. Store errors propagate.
Server::Server(ServerConfig config)
    : config_(std::move(config))
{
    LOG_FUNCTION_TRACE
    LOGF_DEBUG("Creating server bind=%s enrollment=%s api=%s:%d db_type=%s db_path=%s offline_after_seconds=%d",
               config_.bind_address.c_str(), config_.enrollment_address.c_str(), config_.api_host.c_str(),
               config_.api_port, config_.db_type.c_str(), config_.db_path.c_str(), config_.offline_after_seconds);
    const auto& db_target = (config_.db_type == "postgres") ? config_.postgres_dsn : config_.db_path;
    store_ = make_store(config_.db_type, db_target);
    zap_ = std::make_unique<ZapHandler>(ctx_);
    api_ = std::make_unique<ApiServer>(*store_, *zap_, config_.api_host, config_.api_port);
    // SEC-12: login throttling honours X-Forwarded-For / X-Real-IP only from these peers.
    api_->set_trusted_proxies(config_.trusted_proxies);
    // #54: the API refuses commands for an agent with no live route, not just
    // one stored as disconnected (the stored flag survives a restart).
    api_->set_connectivity_check([this](const std::string& agent_id) {
        return has_route(agent_id);
    });
    alerts_ = std::make_unique<AlertPipeline>(*store_, notifier_);
    offline_alerts_ = std::make_unique<OfflineAlerts>(*store_, *alerts_, config_.offline_after_seconds);
    // #43: built once the pipeline exists; the engine routes its alerts through it.
    status_engine_ = std::make_unique<StatusEngine>(*store_, *alerts_);

    // Pre-load all already-approved agents into the ZAP key set so they can
    // reconnect after a server restart without needing re-approval. SEC-04:
    // each key is bound to its agent_id so ZAP can report the authenticated
    // identity for every CURVE peer.
    for (auto& agent : store_->list_agents())
    {
        if (agent.approved)
        {
            zap_->add_key(agent.curve_public_key_z85, agent.agent_id);
            LOGF_DEBUG("Loaded approved agent key into ZAP id=%s", agent.agent_id.c_str());
        }
    }
}

Server::~Server()
{
    stop();
}

// ── Main loop ─────────────────────────────────────────────────────────────────

// Blocks until stop() is called. Binds the ROUTER (CURVE when a server key is
// set) and enrollment REP sockets, starts the API, then polls both. A handler
// exception is logged and does not end the loop. Runs the offline, escalation,
// maintenance and report checks once a second. A socket bind failure throws.
void Server::run(StartupSignal* startup)
{
    LOG_FUNCTION_TRACE
    // ROUTER: encrypted data plane for metric/heartbeat/ack traffic
    zmq::socket_t router(ctx_, ZMQ_ROUTER);
    router.set(zmq::sockopt::linger, 0);
    // Sending to an identity with no live connection fails with EHOSTUNREACH
    // instead of silently dropping the frame, so dispatch_commands can tell
    // that a command was not delivered (#54).
    router.set(zmq::sockopt::router_mandatory, 1);
    // SEC-02: reject oversize messages at the socket layer and bound the
    // connection handshake so hostile peers cannot exhaust server memory.
    router.set(zmq::sockopt::maxmsgsize, kDataPlaneMaxMessageBytes);
    router.set(zmq::sockopt::handshake_ivl, kHandshakeIvlMs);
    // #143: heartbeats and TCP keepalive drop peers that vanished without
    // closing, and handover lets a reconnecting agent replace a connection that
    // still holds its routing id. Handover is safe because the routing id is
    // only an address: identity comes from ZAP (#141, SEC-04), commands go to
    // the route learned from authenticated frames, and every frame is checked
    // against the session key (#144).
    apply_connection_liveness(router);
    router.set(zmq::sockopt::router_handover, true);

    if (!config_.server_public_key.empty())
    {
        LOG_DEBUG("Configuring ROUTER socket as CURVE server");
        router.set(zmq::sockopt::curve_server, true);
        router.set(zmq::sockopt::curve_secretkey, std::string_view(config_.server_secret_key));
    }
    else
    {
        LOG_WARNING("Server public key is empty; ROUTER socket CURVE encryption is disabled");
    }
    router.bind(config_.bind_address);
    router_endpoint_ = router.get(zmq::sockopt::last_endpoint);
    LOGF_INFO("ROUTER bound to %s", router_endpoint_.c_str());

    // REP: plain-text enrollment handshake (no CURVE)
    zmq::socket_t enroll(ctx_, ZMQ_REP);
    enroll.set(zmq::sockopt::linger, 0);
    // SEC-02: enrollment frames are tiny; 64 KiB is a generous ceiling. The
    // handshake and send timeouts keep unauthenticated peers from stalling
    // the single data-plane thread.
    enroll.set(zmq::sockopt::maxmsgsize, kEnrollMaxMessageBytes);
    enroll.set(zmq::sockopt::handshake_ivl, kHandshakeIvlMs);
    enroll.set(zmq::sockopt::sndtimeo, kEnrollSendTimeoutMs);
    enroll.bind(config_.enrollment_address);
    enrollment_endpoint_ = enroll.get(zmq::sockopt::last_endpoint);
    LOGF_INFO("Enrollment REP bound to %s", enrollment_endpoint_.c_str());

    api_->start();
    LOGF_INFO("REST API on %s:%d", config_.api_host.c_str(), api_->port());

    // A stop() that arrived while the sockets were binding stays in effect:
    // stop_requested_ is only ever set by stop(), never cleared here.
    if (startup)
        startup->succeed();
    auto next_offline_scan = std::chrono::steady_clock::now();

    zmq::pollitem_t items[] = {
        {static_cast<void*>(router), 0, ZMQ_POLLIN, 0},
        {static_cast<void*>(enroll), 0, ZMQ_POLLIN, 0},
    };

    // Issue #47: nothing thrown by one iteration (a SQLite/Postgres error, a
    // socket error) may end the loop. The failure is logged and retried after
    // a growing pause. Only a run of kFatalFailureStreak failures in a row is
    // treated as fatal and rethrown so the process exits non-zero and the
    // supervisor restarts it.
    constexpr int kFatalFailureStreak = 50;
    int failure_streak = 0;
    while (!stop_requested_.load())
    {
        try
        {
            // EINTR from a signal is a retry, not an error (issue #84).
            thewatcher::zmqutil::retry_on_eintr([&] {
                return zmq::poll(items, 2, std::chrono::milliseconds{100});
            });

            if (items[0].revents & ZMQ_POLLIN)
            {
                // SEC-01: no handler exception may escape run() — the ROUTER has
                // no reply state, so logging and continuing is always safe.
                try
                {
                    handle_router_frame(router);
                }
                catch (const std::exception& e)
                {
                    LOGF_ERROR("ROUTER handler error: %s", e.what());
                }
            }

            if (items[1].revents & ZMQ_POLLIN)
            {
                // handle_enrollment guarantees a reply on every path; this is a
                // last-resort backstop for failures before its internal try block.
                try
                {
                    handle_enrollment(enroll);
                }
                catch (const std::exception& e)
                {
                    LOGF_ERROR("Enrollment handler error: %s", e.what());
                }
            }

            dispatch_commands(router);
            if (std::chrono::steady_clock::now() >= next_offline_scan)
            {
                // Advance first so a failing check is retried once a second
                // instead of on every poll.
                next_offline_scan = std::chrono::steady_clock::now() + std::chrono::seconds{1};
                const auto now = now_ms();
                if (offline_alerts_->detection_enabled())
                {
                    // #46: the cutoff is per agent (dashboard setting, heartbeat
                    // interval). Raising marks silent agents offline first.
                    offline_alerts_->raise_for_offline_agents(now);
                    expire_routes();
                }

                // Escalate unacknowledged alerts older than the configurable timeout.
                const auto escalation_seconds = parse_int_setting(
                    store_->get_setting("escalation_timeout_seconds", "3600"), 3600, "escalation_timeout_seconds");
                if (escalation_seconds > 0)
                {
                    const auto esc_cutoff = now - (static_cast<int64_t>(escalation_seconds) * 1000LL);
                    store_->escalate_old_alerts(esc_cutoff, now);
                }

                run_periodic_maintenance(now);

                // Evict dispatched commands that never received an ACK (M-8).
                constexpr int64_t command_ttl_ms = 5LL * 60LL * 1000LL;
                for (auto it = dispatched_commands_.begin(); it != dispatched_commands_.end();)
                {
                    if (now - it->second.dispatched_at_ms > command_ttl_ms)
                    {
                        LOGF_DEBUG("Evicting stale dispatched command id=%s", it->first.c_str());
                        it = dispatched_commands_.erase(it);
                    }
                    else
                    {
                        ++it;
                    }
                }

                // A bad report setting or a failing webhook must not stop the loop.
                try
                {
                    maybe_send_report(now);
                }
                catch (const std::exception& e)
                {
                    LOGF_ERROR("Scheduled report failed: %s", e.what());
                }
            }
            failure_streak = 0;
        }
        catch (const std::exception& e)
        {
            ++failure_streak;
            LOGF_ERROR("Server loop error (%d in a row): %s", failure_streak, e.what());
            if (failure_streak >= kFatalFailureStreak)
                throw;
            // Back off up to 5 s, in short slices so stop() stays responsive.
            const auto pause = std::chrono::milliseconds{std::min(failure_streak * 100, 5000)};
            for (auto waited = std::chrono::milliseconds{0}; waited < pause && !stop_requested_.load();
                 waited += std::chrono::milliseconds{50})
                std::this_thread::sleep_for(std::chrono::milliseconds{50});
        }
    }

    api_->stop();
    LOG_INFO("Stopped.");
}

// Runs the traffic-independent periodic jobs (see server.hpp). Exceptions are
// logged so a failing job cannot stop the server loop.
void Server::run_periodic_maintenance(int64_t now_ms)
{
    try
    {
        // Timed manual maintenance and scheduled windows share one state machine.
        status_engine_->reconcile_maintenance(now_ms);
    }
    catch (const std::exception& e)
    {
        LOGF_ERROR("Maintenance reconcile failed: %s", e.what());
    }

    // Expired sessions are also purged from requests; doing it here too means an
    // idle server (no logins, no dashboard) does not keep them. The API object
    // spaces the purges five minutes apart and retries after a failure.
    if (api_)
        api_->purge_expired_sessions_if_due(now_ms);

    constexpr int64_t retention_interval_ms = 3'600'000; // once an hour
    if (now_ms - last_retention_run_ms_ >= retention_interval_ms)
    {
        // Set first: a failing prune is retried next hour, not every second.
        last_retention_run_ms_ = now_ms;
        try
        {
            run_retention(*store_, now_ms);
        }
        catch (const std::exception& e)
        {
            LOGF_ERROR("Retention run failed: %s", e.what());
        }
    }
}

void Server::stop()
{
    LOG_FUNCTION_TRACE
    stop_requested_.store(true);
}

// ── ROUTER handler ────────────────────────────────────────────────────────────

// Reads one multipart message from the ROUTER and processes it. Drops frames
// that are malformed, fail the CURVE identity check, or come from agents that
// are not approved. Handles METRICS, HEARTBEAT, CONFIG_REQUEST, COMMAND_ACK
// and LOG_MATCH frames; other types are ignored.
void Server::handle_router_frame(zmq::socket_t& router)
{
    // ROUTER prepends the sender's routing-id. Since issue #141 the agent no
    // longer sets it (libzmq generates one); 0.8.0 agents set it to their
    // agent_id. Either way it is only an address: identity comes from ZAP.
    // The agent DEALER explicitly sends [empty delimiter][payload], so the
    // server receives exactly: [identity][empty][payload].
    // Check RCVMORE before each further receive: a peer that sends fewer
    // parts would otherwise make the next blocking recv() wait for a later
    // message and stall this thread (enrollment, commands, offline scans).
    zmq::message_t identity_msg, delim_msg, payload_msg;
    if (!thewatcher::zmqutil::retry_on_eintr([&] {
            return router.recv(identity_msg, zmq::recv_flags::none);
        }))
        return;
    if (!router.get(zmq::sockopt::rcvmore))
    {
        LOG_DEBUG("Dropping ROUTER message with no delimiter or payload frame");
        return;
    }
    if (!thewatcher::zmqutil::retry_on_eintr([&] {
            return router.recv(delim_msg, zmq::recv_flags::none);
        }))
        return;
    if (!router.get(zmq::sockopt::rcvmore))
    {
        LOG_DEBUG("Dropping ROUTER message with no payload frame");
        return;
    }
    if (!thewatcher::zmqutil::retry_on_eintr([&] {
            return router.recv(payload_msg, zmq::recv_flags::none);
        }))
        return;

    // Drain unexpected extra frames so the socket state stays clean.
    while (router.get(zmq::sockopt::rcvmore))
    {
        zmq::message_t extra;
        if (!thewatcher::zmqutil::retry_on_eintr([&] {
                return router.recv(extra, zmq::recv_flags::none);
            }))
            break;
    }

    if (payload_msg.size() == 0)
        return;

    Frame frame;
    try
    {
        frame = decode_frame(payload_msg.data(), payload_msg.size());
    }
    catch (const std::exception& e)
    {
        LOGF_WARNING("Frame decode error: %s", e.what());
        return;
    }

    const std::string& agent_id = frame.agent_id;
    // The id is a database key and a routing identity: with CURVE the ZAP
    // identity must equal it, without CURVE nothing else vouches for it, so
    // it must have the enrollment format before it reaches storage (#183).
    if (!is_valid_agent_id(agent_id))
    {
        LOGF_WARNING("Dropping frame with invalid agent_id format identity_size=%zu length=%zu type=%s",
                     identity_msg.size(), agent_id.size(), frame_type_name(frame.type));
        return;
    }
    // Peer-supplied: every log line below uses this sanitised copy (#157).
    const std::string log_id = sanitize_log_text(agent_id);
    LOGF_TRACE("Received frame identity_size=%zu agent_id=%s type=%s raw_type=%u payload_size=%zu frame_timestamp=%lld",
               identity_msg.size(), log_id.c_str(), frame_type_name(frame.type), static_cast<unsigned>(frame.type),
               frame.payload.size(), static_cast<long long>(frame.timestamp_ms));

    // SEC-04: when CURVE is enabled, the ZAP-authenticated identity is
    // authoritative. frame.agent_id is attacker-controlled payload; a peer
    // whose key belongs to a different agent must not be able to poison
    // another agent's metrics, alerts or config.
    std::string session_key;              // the CURVE key this session authenticated with (#144)
    std::uint64_t session_generation = 0; // the approval generation of that key (#183)
    if (!config_.server_public_key.empty())
    {
        std::string authenticated_id;
        try
        {
            // libzmq stamps the ZAP user_id onto the peer's messages as
            // the "User-Id" metadata property.
            authenticated_id = identity_msg.gets("User-Id");
        }
        catch (const zmq::error_t&)
        {
            // Property absent (e.g. peer connected without a ZAP identity).
        }
        const auto session = parse_session_identity(authenticated_id);
        if (!session || session->agent_id != agent_id)
        {
            LOGF_WARNING("Dropping frame from authenticated agent_id=%s claiming agent_id=%s type=%s",
                         session ? sanitize_log_text(session->agent_id).c_str() : "<none>", log_id.c_str(),
                         frame_type_name(frame.type));
            return;
        }
        session_key = session->key_z85;
        session_generation = session->generation;
    }

    // SEC-09: approval is enforced per frame, not only at handshake time.
    // ZAP removal only affects new handshakes, so a rejected or deleted
    // agent would otherwise keep feeding data on its live session.
    auto rec = store_->get_agent(agent_id);
    if (!rec || !rec->approved || rec->rejected)
    {
        LOGF_WARNING("Dropping frame from non-approved agent_id=%s type=%s", log_id.c_str(),
                     frame_type_name(frame.type));
        forget_route(agent_id);
        return;
    }

    // Issue #144: libzmq fixes the identity at the handshake, so a session
    // opened with a key that was since deleted or replaced still carries the
    // agent_id. Accept it only while its key is the record's current key. The
    // route is left alone: it belongs to the agent's current session.
    // Issue #183: a deleted agent approved again with the same key has the same
    // (agent_id, key), so the generation must match too: ZAP gives every fresh
    // approval a new one.
    if (!config_.server_public_key.empty() &&
        (session_key != rec->curve_public_key_z85 || zap_->generation_for_key(session_key) != session_generation))
    {
        LOGF_WARNING("Dropping frame from a session whose key approval is no longer current agent_id=%s type=%s",
                     log_id.c_str(), frame_type_name(frame.type));
        return;
    }

    // Issue #141: learn where this agent is reachable. With CURVE the frame
    // passed the ZAP identity check, so this connection belongs to agent_id.
    learn_route(agent_id, std::string(static_cast<const char*>(identity_msg.data()), identity_msg.size()));

    // Update last_seen timestamp for every inbound frame.
    const bool was_offline = !rec->connected;
    // Narrow update: only last_seen, connected and the peer address change, so a
    // concurrent operator save of any other column is never reverted (#51).
    // Issue #65: remember where the agent connects from. Only a valid IP is kept;
    // an unreadable address leaves the last known one in place.
    store_->touch_agent(agent_id, now_ms(), true, parse_peer_ip(peer_address_of(identity_msg)));
    if (was_offline)
    {
        offline_alerts_->agent_seen(agent_id); // #156: an operator disconnect ends here
        store_->archive_heartbeat_alerts_for_agent(agent_id, now_ms());
        LOGF_INFO("Agent reconnected, archived heartbeat alerts for agent_id=%s", log_id.c_str());
    }
    LOGF_TRACE("Updated last_seen for agent_id=%s", log_id.c_str());

    auto ftype = static_cast<FrameType>(frame.type);

    if (ftype == FrameType::METRICS)
    {
        try
        {
            auto metrics = unpack<SystemMetrics>(frame.payload);
            // #56: invalid UTF-8 in agent strings must not reach the status
            // engine, the store or any JSON. Re-encode the payload only when
            // something changed, so unchanged frames are still stored verbatim.
            const bool text_changed = sanitize_agent_text(metrics);
            log_received_metrics_summary(agent_id, metrics, frame.timestamp_ms, frame.payload.size());
            // SEC-07: the agent-supplied timestamp is untrusted. Storage,
            // status evaluation and — critically — the retention prune gate
            // all run on the server receive time; a future-dated frame can
            // no longer delete every agent's metric history.
            const int64_t server_now = now_ms();
            MetricsRow row;
            row.agent_id = agent_id;
            row.timestamp_ms = server_now;
            row.metrics_cbor = text_changed ? pack(metrics) : frame.payload; // CBOR SystemMetrics, verbatim if clean
            store_->insert_metrics(row);
            status_engine_->evaluate_metrics(agent_id, metrics, server_now);
            LOGF_DEBUG("Stored metrics agent_id=%s timestamp_ms=%lld payload_size=%zu", log_id.c_str(),
                       static_cast<long long>(server_now), row.metrics_cbor.size());
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("Metrics error for %s: %s", log_id.c_str(), e.what());
        }
    }
    else if (ftype == FrameType::HEARTBEAT)
    {
        // last_seen already updated; no further action needed.
        LOGF_DEBUG("Heartbeat processed agent_id=%s timestamp_ms=%lld payload_size=%zu", log_id.c_str(),
                   static_cast<long long>(frame.timestamp_ms), frame.payload.size());
    }
    else if (ftype == FrameType::CONFIG_REQUEST)
    {
        auto agent = store_->get_agent(agent_id);
        if (agent)
        {
            ConfigUpdate cfg{agent->collection_interval, agent->process_limit, agent->collector_config,
                             agent->heartbeat_interval};
            LOGF_DEBUG("Sending config update agent_id=%s interval_seconds=%d heartbeat_interval_seconds=%d "
                       "process_limit=%d disk_configs=%zu "
                       "network_configs=%zu process_watches=%zu",
                       log_id.c_str(), cfg.interval_seconds, cfg.heartbeat_interval_seconds, cfg.process_limit,
                       cfg.collector_config.disks.size(), cfg.collector_config.networks.size(),
                       cfg.collector_config.processes.size());
            Frame response;
            response.type = static_cast<uint8_t>(FrameType::CONFIG_UPDATE);
            response.agent_id = agent_id;
            response.timestamp_ms = now_ms();
            response.payload = pack(cfg);

            auto encoded = encode_frame(response);
            // SEC-04: reply to the peer's real routing identity, not to the
            // agent_id claimed in the request payload.
            router.send(zmq::message_t(identity_msg.data(), identity_msg.size()), zmq::send_flags::sndmore);
            router.send(zmq::message_t{}, zmq::send_flags::sndmore);
            router.send(zmq::message_t(encoded.data(), encoded.size()), zmq::send_flags::none);
        }
        else
        {
            LOGF_DEBUG("Ignoring config request from unknown agent_id=%s", log_id.c_str());
        }
    }
    else if (ftype == FrameType::COMMAND_ACK)
    {
        try
        {
            auto ack = unpack<AckMessage>(frame.payload);
            auto command = dispatched_commands_.find(ack.command_id);
            if (command != dispatched_commands_.end())
            {
                // SEC-04: the ACK must come from the agent the command was
                // dispatched to. A different agent guessing the command_id
                // must neither clear the pending command nor have its state
                // changed by it.
                if (command->second.target_agent_id != agent_id)
                {
                    LOGF_WARNING("Ignoring ACK from agent_id=%s for command_id=%s targeted at agent_id=%s",
                                 log_id.c_str(), safe(ack.command_id).c_str(), command->second.target_agent_id.c_str());
                }
                else
                {
                    // Only DISCONNECT, PAUSE and RESUME change the stored agent;
                    // see apply_command_ack for why other ACKs leave it alone.
                    // The server's one StatusEngine is passed so its
                    // maintenance bookkeeping stays in step (#43, #44).
                    if (ack.success)
                        apply_command_ack(*store_, *offline_alerts_, *status_engine_, agent_id, command->second.type,
                                          now_ms());
                    dispatched_commands_.erase(command);
                }
            }
            LOGF_INFO("ACK from %s cmd=%s ok=%d msg=%s", log_id.c_str(), sanitize_log_text(ack.command_id).c_str(),
                      ack.success ? 1 : 0, sanitize_log_text(ack.message).c_str());
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("Failed to unpack command ACK from %s: %s", log_id.c_str(), e.what());
        }
    }
    else if (ftype == FrameType::LOG_MATCH)
    {
        try
        {
            auto match = unpack<LogMatch>(frame.payload);
            sanitize_agent_text(match); // #56
            // SEC-07: record and alert times come from the server clock; the
            // agent-supplied frame timestamp is untrusted.
            const int64_t server_now = now_ms();
            LogMatchRecord log_match_record;
            log_match_record.agent_id = agent_id;
            log_match_record.indicator_name = match.indicator_name;
            log_match_record.path = match.path;
            log_match_record.matched_line = match.matched_line;
            log_match_record.severity = match.severity;
            log_match_record.created_at = server_now;
            store_->insert_log_match(log_match_record);
            LOGF_INFO("Log match agent_id=%s indicator=%s severity=%s path=%s", log_id.c_str(),
                      safe(match.indicator_name).c_str(), safe(match.severity).c_str(), safe(match.path).c_str());

            // Raise an alert on the named indicator so it shows up on the
            // dashboard. The pipeline applies maintenance, silences, severity
            // validation, de-duplication and the webhook (#52). The text was
            // cleaned on ingest (#56) and is cut on a character boundary.
            alerts_->raise(log_match_request(agent_id, match.indicator_name, match.severity, match.path,
                                             match.matched_line, server_now));
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("LOG_MATCH error for %s: %s", log_id.c_str(), e.what());
        }
    }
    else
    {
        LOGF_DEBUG("Ignoring unsupported frame type=%u from agent_id=%s", static_cast<unsigned>(frame.type),
                   log_id.c_str());
    }
}

// ── Enrollment handler ────────────────────────────────────────────────────────

// Reads one enrollment request from the REP socket and always sends a reply.
// Rejects multipart, malformed, oversized, badly tokened, rate-limited and
// duplicate-key requests with an error reply. Otherwise records a pending agent
// or answers an existing record; only approved agents receive the server key.
void Server::handle_enrollment(zmq::socket_t& enroll)
{
    LOG_FUNCTION_TRACE

    // Helper: send an error response and return.
    auto send_error = [&](const std::string& reason) {
        LOGF_DEBUG("Sending enrollment error response reason=%s", reason.c_str());
        EnrollResponse resp;
        resp.approved = false;
        resp.message = reason;
        Frame f;
        f.type = static_cast<uint8_t>(FrameType::ENROLL_RESPONSE);
        f.agent_id = "";
        f.timestamp_ms = now_ms();
        f.payload = pack(resp);
        auto encoded = encode_frame(f);
        enroll.send(zmq::message_t(encoded.data(), encoded.size()), zmq::send_flags::none);
    };

    zmq::message_t msg;
    // Poll-driven receive: use a non-blocking read. zmq_poll reported POLLIN,
    // but REP can still swallow a malformed envelope (no leading delimiter) at
    // the socket layer and leave nothing to deliver — a blocking recv would
    // then wedge the single data-plane thread forever waiting for a message
    // that already arrived and was discarded (SEC-01 stall variant).
    if (!enroll.recv(msg, zmq::recv_flags::dontwait))
        return;

    // SEC-01: a REP socket may only send a reply after the LAST request
    // frame has been read; replying mid-message fails with EFSM and used to
    // crash the whole server via an unhandled cppzmq exception. Drain any
    // trailing parts so the reply below can never hit that state, and
    // reject multipart requests outright.
    bool multipart = false;
    while (enroll.get(zmq::sockopt::rcvmore))
    {
        zmq::message_t extra;
        // Non-blocking: the next part is already buffered when rcvmore is
        // set. If the read fails anyway the request is truncated — reply
        // with an error rather than staying in the receive state.
        if (!enroll.recv(extra, zmq::recv_flags::dontwait))
        {
            multipart = true;
            break;
        }
        multipart = true;
    }
    if (multipart)
    {
        LOGF_WARNING("Rejected multipart enrollment message size=%zu", msg.size());
        send_error("multipart enrollment not supported");
        return;
    }

    LOGF_TRACE("Enrollment message received size=%zu", msg.size());

    // SEC-01: every failure path below must still answer — an unanswered REP
    // request wedges the socket state machine and stalls all future
    // enrollments, so the catch-all makes a best-effort error reply.
    try
    {

        Frame frame;
        try
        {
            frame = decode_frame(msg.data(), msg.size());
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("Enrollment decode error: %s", e.what());
            send_error("bad frame");
            return;
        }

        EnrollRequest req;
        try
        {
            req = unpack<EnrollRequest>(frame.payload);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("EnrollRequest unpack error: %s", e.what());
            send_error("bad payload");
            return;
        }
        // SEC-05: every field below is attacker-controlled. Validate format
        // and bounds before touching storage, the rate-limit maps or the
        // log. agent_id doubles as a routing identity and DB key, so its
        // charset is deliberately strict.
        static constexpr std::size_t max_hostname_len = 255;
        static constexpr std::size_t max_platform_len = 64;
        static constexpr std::size_t max_enroll_token_len = 256;
        if (!is_valid_agent_id(req.agent_id))
        {
            LOGF_WARNING("Enrollment rejected: invalid agent_id format length=%zu", req.agent_id.size());
            send_error("invalid agent_id");
            return;
        }
        if (req.hostname.empty() || req.hostname.size() > max_hostname_len)
        {
            LOGF_WARNING("Enrollment rejected: invalid hostname length=%zu agent_id=%s", req.hostname.size(),
                         req.agent_id.c_str());
            send_error("invalid hostname");
            return;
        }
        if (req.platform.empty() || req.platform.size() > max_platform_len)
        {
            LOGF_WARNING("Enrollment rejected: invalid platform length=%zu agent_id=%s", req.platform.size(),
                         req.agent_id.c_str());
            send_error("invalid platform");
            return;
        }
        if (req.enrollment_token.size() > max_enroll_token_len)
        {
            LOGF_WARNING("Enrollment rejected: oversized enrollment token agent_id=%s", req.agent_id.c_str());
            send_error("invalid enrollment token");
            return;
        }

        // #56: hostname and platform end up in the store and in JSON.
        text::sanitize_utf8_in_place(req.hostname);
        text::sanitize_utf8_in_place(req.platform);

        // M-9: Validate z85 public key — must be exactly 40 chars, z85 alphabet only.
        static constexpr std::string_view z85_alphabet =
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
        if (req.curve_public_key_z85.size() != 40 ||
            req.curve_public_key_z85.find_first_not_of(z85_alphabet) != std::string::npos)
        {
            LOGF_WARNING("Enrollment rejected: invalid public key format agent_id=%s", req.agent_id.c_str());
            send_error("invalid public key");
            return;
        }

        // SEC-05: when a pre-shared enrollment token is configured, require
        // it on every request so arbitrary hosts cannot create pending
        // records at will.
        if (!config_.enrollment_token.empty())
        {
            const bool token_matches = req.enrollment_token.size() == config_.enrollment_token.size() &&
                                       ::sodium_memcmp(req.enrollment_token.data(), config_.enrollment_token.data(),
                                                       req.enrollment_token.size()) == 0;
            if (!token_matches)
            {
                LOGF_WARNING("Enrollment rejected: bad enrollment token agent_id=%s", req.agent_id.c_str());
                send_error("invalid enrollment token");
                return;
            }
        }

        LOGF_INFO("Enrollment request agent_id=%s hostname=%s platform=%s", req.agent_id.c_str(),
                  sanitize_log_text(req.hostname).c_str(), sanitize_log_text(req.platform).c_str());

        // H-1 + SEC-05: per-agent and per-source rate limiting. Both maps are
        // pruned on every request so attacker-chosen ids cannot grow them
        // without bound. The per-source limit is milder than the per-agent
        // one so fleets sharing a NAT can still roll out together.
        constexpr int64_t enroll_rate_limit_ms = 10'000;
        constexpr int64_t enroll_peer_rate_limit_ms = 1'000;
        constexpr int64_t rate_entry_ttl_ms = 60'000;
        const auto enroll_now = now_ms();

        const auto raw_peer_address = peer_address_of(msg);
        const std::string peer_address = raw_peer_address.empty() ? "unknown" : raw_peer_address;
        // Untrusted text until parsed: only a valid IP literal is stored.
        const auto peer_ip = parse_peer_ip(raw_peer_address);

        for (auto it = enrollment_last_request_ms_.begin(); it != enrollment_last_request_ms_.end();)
            it = (enroll_now - it->second > rate_entry_ttl_ms) ? enrollment_last_request_ms_.erase(it) : std::next(it);
        for (auto it = enrollment_peer_last_request_ms_.begin(); it != enrollment_peer_last_request_ms_.end();)
            it = (enroll_now - it->second > rate_entry_ttl_ms) ? enrollment_peer_last_request_ms_.erase(it)
                                                               : std::next(it);

        auto& last_enroll = enrollment_last_request_ms_[req.agent_id];
        auto& peer_last_enroll = enrollment_peer_last_request_ms_[peer_address];
        if ((last_enroll != 0 && enroll_now - last_enroll < enroll_rate_limit_ms) ||
            (peer_last_enroll != 0 && enroll_now - peer_last_enroll < enroll_peer_rate_limit_ms))
        {
            LOGF_DEBUG("Enrollment rate-limited agent_id=%s", req.agent_id.c_str());
            send_error("rate limited");
            return;
        }
        last_enroll = enroll_now;
        peer_last_enroll = enroll_now;

        auto existing = store_->get_agent(req.agent_id);
        bool approved = false;

        if (existing)
        {
            if (existing->rejected)
            {
                LOGF_NOTICE("Rejected enrollment retry agent_id=%s", req.agent_id.c_str());
                send_error("rejected");
                return;
            }

            approved = existing->approved;
            if (approved)
            {
                // Issue #155: the approved key is the only one ZAP accepts for
                // this agent. Answering "approved" to a different key would
                // send the agent off to connect with a key that is refused for
                // ever, so refuse it here. Replacing a key is an administrator
                // action: delete the agent, then approve the new enrollment.
                if (existing->curve_public_key_z85 != req.curve_public_key_z85)
                {
                    LOGF_WARNING("Enrollment refused: approved agent_id=%s presented a different public key",
                                 req.agent_id.c_str());
                    send_error("public key mismatch: this agent is approved with another key; an administrator "
                               "must delete the agent before a new key can enroll");
                    return;
                }
                // SEC-06: an approved agent re-enrolling is answered but
                // nothing is updated. The record is authoritative; an
                // unauthenticated request must not refresh last_seen (which
                // would suppress dead-agent detection) or rewrite display
                // fields.
                LOGF_DEBUG("Re-enrollment of already-approved agent_id=%s", req.agent_id.c_str());
            }
            else
            {
                // SEC-06: a pending record's public key is immutable from
                // first sight — overwriting it would let an attacker hijack
                // the pending slot before an admin approves it.
                if (!existing->curve_public_key_z85.empty() &&
                    existing->curve_public_key_z85 != req.curve_public_key_z85)
                {
                    LOGF_WARNING("Enrollment public key mismatch for pending agent_id=%s", req.agent_id.c_str());
                    send_error("public key mismatch: delete the pending record to enroll a new key");
                    return;
                }
                existing->hostname = req.hostname;
                existing->platform = req.platform;
                if (!peer_ip.empty())
                    existing->ip_address = peer_ip;
                store_->upsert_agent(*existing);
            }
        }
        else
        {
            // SEC-05: bound the pending queue so enrollment floods cannot
            // create unbounded rows or bury real agents in the dashboard.
            constexpr std::size_t max_pending_agents = 1'000;
            if (store_->list_pending_agents().size() >= max_pending_agents)
            {
                LOGF_WARNING("Enrollment rejected: pending agent queue is full max=%zu", max_pending_agents);
                send_error("pending queue full");
                return;
            }

            // A CURVE key identifies exactly one agent: ZAP binds each key to
            // a single agent_id. A second record with the same key could be
            // approved and rebind that key away from its owner, and revoking
            // the duplicate would cut the owner off.
            if (!req.curve_public_key_z85.empty())
            {
                for (const auto& other : store_->list_agents())
                {
                    if (other.agent_id != req.agent_id && other.curve_public_key_z85 == req.curve_public_key_z85)
                    {
                        LOGF_WARNING("Enrollment rejected: public key already enrolled by agent_id=%s",
                                     other.agent_id.c_str());
                        send_error("public key already enrolled by another agent");
                        return;
                    }
                }
            }

            AgentRecord rec;
            rec.agent_id = req.agent_id;
            rec.hostname = req.hostname;
            rec.platform = req.platform;
            rec.curve_public_key_z85 = req.curve_public_key_z85;
            rec.approved = false;
            rec.rejected = false;
            rec.ip_address = peer_ip;
            rec.first_seen = now_ms();
            rec.last_seen = rec.first_seen;
            store_->upsert_agent(rec);
            LOGF_NOTICE("New agent: %s (%s/%s) - pending approval", req.agent_id.c_str(),
                        sanitize_log_text(req.hostname).c_str(), sanitize_log_text(req.platform).c_str());
        }

        EnrollResponse resp;
        resp.approved = approved;
        resp.message = approved ? "approved" : "pending approval";
        if (approved && !config_.server_public_key.empty())
        {
            resp.server_public_key_z85 = config_.server_public_key;
            resp.server_public_key_fingerprint =
                thewatcher::crypto::server_public_key_fingerprint(config_.server_public_key);
        }

        Frame resp_frame;
        resp_frame.type = static_cast<uint8_t>(FrameType::ENROLL_RESPONSE);
        resp_frame.agent_id = req.agent_id;
        resp_frame.timestamp_ms = now_ms();
        resp_frame.payload = pack(resp);

        auto encoded = encode_frame(resp_frame);
        enroll.send(zmq::message_t(encoded.data(), encoded.size()), zmq::send_flags::none);
        LOGF_DEBUG("Enrollment response agent_id=%s approved=%d message=%s", req.agent_id.c_str(),
                   resp.approved ? 1 : 0, resp.message.c_str());
    }
    catch (const std::exception& e)
    {
        LOGF_ERROR("Enrollment handler error: %s", e.what());
        try
        {
            send_error("internal error");
        }
        catch (const std::exception& reply_error)
        {
            LOGF_ERROR("Enrollment error reply failed: %s", reply_error.what());
        }
    }
}

// ── Command dispatch ──────────────────────────────────────────────────────────

// Takes pending commands from the API queue and sends each to its agent through
// the ROUTER. Records each sent command to match its ACK. A send failure is
// logged, not recorded as dispatched, and that command is dropped (#54).
void Server::dispatch_commands(zmq::socket_t& router)
{
    std::vector<PendingCommand> cmds;
    api_->drain_commands(cmds);
    if (!cmds.empty())
        LOGF_DEBUG("Dispatching %zu pending command(s)", cmds.size());

    for (auto& pc : cmds)
    {
        Frame f;
        f.type = static_cast<uint8_t>(FrameType::COMMAND);
        f.agent_id = pc.agent_id;
        f.timestamp_ms = now_ms();
        f.payload = pack(pc.cmd);

        auto encoded = encode_frame(f);

        // Issue #141: send only to the route learned from this agent's own
        // authenticated frames. Until the agent has sent one, it is not
        // reachable and the command is dropped (as for any offline agent).
        const auto route = agent_routes_.find(pc.agent_id);
        if (route == agent_routes_.end() || route->second.routing_id.empty())
        {
            LOGF_WARNING("Dropping command for agent_id=%s with no known connection command_id=%s",
                         sanitize_log_text(pc.agent_id).c_str(), pc.cmd.command_id.c_str());
            continue;
        }

        // ROUTER send: [identity][empty delimiter][payload]
        // The agent DEALER receives [empty][payload] (identity is stripped).
        try
        {
            const auto& routing_id = route->second.routing_id;
            // ROUTER_MANDATORY makes this throw EHOSTUNREACH when the peer is
            // gone; every part uses dontwait so a full queue cannot block.
            if (!send_to_peer(router, routing_id, encoded.data(), encoded.size()))
            {
                LOGF_WARNING("Command not delivered (send queue full) agent_id=%s command_id=%s",
                             sanitize_log_text(pc.agent_id).c_str(), pc.cmd.command_id.c_str());
                continue;
            }
            dispatched_commands_[pc.cmd.command_id] = {static_cast<CommandType>(pc.cmd.command_type), now_ms(),
                                                       pc.agent_id};
            LOGF_DEBUG("Dispatched command agent_id=%s command_id=%s type=%u", safe(pc.agent_id).c_str(),
                       pc.cmd.command_id.c_str(), static_cast<unsigned>(pc.cmd.command_type));
        }
        catch (const zmq::error_t& e)
        {
            // #54: not delivered, so it is not recorded as dispatched and no
            // ACK is awaited. The API refuses commands for agents it knows to
            // be offline; this covers the window before the offline scan.
            if (e.num() == EHOSTUNREACH)
                forget_route(pc.agent_id);
            LOGF_WARNING("Command not delivered agent_id=%s command_id=%s: %s", sanitize_log_text(pc.agent_id).c_str(),
                         pc.cmd.command_id.c_str(), e.what());
        }
        catch (const std::exception& e)
        {
            LOGF_ERROR("Failed to dispatch command to %s: %s", safe(pc.agent_id).c_str(), e.what());
        }
    }
}

// Records routing_id as agent_id's route (issue #141). Moving a routing id to
// this agent drops any other agent's claim on it and this agent's old route.
void Server::learn_route(const std::string& agent_id, const std::string& routing_id)
{
    const auto now = std::chrono::steady_clock::now();
    if (const auto known = agent_routes_.find(agent_id);
        known != agent_routes_.end() && known->second.routing_id == routing_id)
    {
        known->second.last_frame = now; // usual case: same connection as before
        return;
    }

    // The routing id moves to this agent: drop another agent's claim on it and
    // this agent's claim on its previous routing id.
    if (const auto owner = route_owners_.find(routing_id); owner != route_owners_.end())
        agent_routes_.erase(owner->second);
    forget_route(agent_id);
    agent_routes_[agent_id] = AgentRoute{routing_id, now};
    route_owners_[routing_id] = agent_id;
    publish_reachable_agents();
}

// Removes agent_id's route and its reverse-index entry, if present.
void Server::forget_route(const std::string& agent_id)
{
    const auto route = agent_routes_.find(agent_id);
    if (route == agent_routes_.end())
        return;
    route_owners_.erase(route->second.routing_id);
    agent_routes_.erase(route);
    publish_reachable_agents();
}

// Copies the set of agents with a learned route where the API threads can read
// it. Called after every route change, which is rare (the per-frame fast path
// in learn_route changes nothing).
void Server::publish_reachable_agents()
{
    std::unordered_set<std::string> reachable;
    for (const auto& [agent_id, route] : agent_routes_)
        reachable.insert(agent_id);
    std::lock_guard lock(reachable_mutex_);
    reachable_agents_ = std::move(reachable);
}

bool Server::has_route(const std::string& agent_id) const
{
    std::lock_guard lock(reachable_mutex_);
    return reachable_agents_.count(agent_id) > 0;
}

// Drops routes whose agent has sent no frame for its effective offline timeout
// (the same per-agent timeout the offline scan uses), so a closed connection's
// routing id cannot receive that agent's commands. Does nothing when offline
// detection is disabled.
void Server::expire_routes()
{
    if (!offline_alerts_->detection_enabled())
        return;
    const auto now = std::chrono::steady_clock::now();
    bool changed = false;
    for (auto it = agent_routes_.begin(); it != agent_routes_.end();)
    {
        const auto agent = store_->get_agent(it->first);
        const int heartbeat = agent ? agent->heartbeat_interval : 0;
        const auto timeout_s = offline_alerts_->timeout_seconds_for(heartbeat);
        if (it->second.last_frame < now - std::chrono::seconds{timeout_s})
        {
            changed = true;
            LOGF_DEBUG("Forgetting route of agent_id=%s with no frame since the offline threshold",
                       sanitize_log_text(it->first).c_str());
            route_owners_.erase(it->second.routing_id);
            it = agent_routes_.erase(it);
        }
        else
        {
            ++it;
        }
    }
    if (changed)
        publish_reachable_agents();
}

// Sends the scheduled digest when one is due (#48, #49). Building the payload
// is quick and happens here; the HTTP POST runs on the notification worker.
// The last-sent time lives in the reports.last_sent_ms setting, so a restart
// inside the scheduled hour does not send it again. A failed delivery (no
// response or a non-2xx status) is retried with backoff while the scheduled
// hour lasts.
void Server::maybe_send_report(int64_t now_ms)
{
    // Record the outcome of digests the worker finished since the last tick.
    for (const auto& result : notifier_.drain_results())
    {
        if (result.kind != NotificationKind::ReportDigest)
            continue;
        report_in_flight_ = false;
        if (result.success)
        {
            report_failures_ = 0;
            store_->set_setting("reports.last_sent_ms", std::to_string(now_ms));
            LOGF_INFO("Reports: digest delivered status=%d", result.http_status);
        }
        else
        {
            ++report_failures_;
            next_report_attempt_ms_ = now_ms + report_retry_delay_ms(report_failures_);
            LOGF_WARNING("Reports: digest delivery failed status=%d, retry in %lld s", result.http_status,
                         static_cast<long long>(report_retry_delay_ms(report_failures_) / 1000));
        }
    }

    if (report_in_flight_ || now_ms < next_report_attempt_ms_)
        return;
    if (store_->get_setting("reports.enabled", "false") != "true")
        return;

    const auto schedule = load_report_schedule(*store_);
    const auto last_sent_ms = load_report_last_sent_ms(*store_);
    if (!report_due(schedule, last_sent_ms, now_ms))
    {
        report_failures_ = 0; // outside the slot: start the next one fresh
        return;
    }

    auto notification = build_report_notification(*store_, now_ms);
    if (!notification)
    {
        // No usable URL: check again in a minute rather than every second.
        next_report_attempt_ms_ = now_ms + report_retry_delay_ms(1);
        return;
    }
    LOG_INFO("Sending scheduled fleet digest report");
    if (notifier_.submit(std::move(*notification)))
        report_in_flight_ = true;
    else
        next_report_attempt_ms_ = now_ms + report_retry_delay_ms(1);
}

} // namespace thewatcher::server
