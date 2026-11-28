#include "api.hpp"

#include "api_json.hpp"
#include "api_validation.hpp"
#include "common/SingleLog.hpp"
#include "common/log_pattern.hpp"
#include "common/protocol.hpp"
#include "report_generator.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cmath>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>

#include <httplib.h>
#include <sodium.h>

#ifdef _WIN32
#include <WS2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace thewatcher::server
{

using json = nlohmann::json;

// ── Construction ──────────────────────────────────────────────────────────────

ApiServer::ApiServer(Store& store, ZapHandler& zap, const std::string& host, int port, int64_t login_lockout_ms,
                     int64_t login_ip_window_ms)
    : store_(store)
    , zap_(zap)
    , host_(host)
    , port_(port)
    , http_(std::make_unique<httplib::Server>())
    , login_lockout_ms_(login_lockout_ms)
    , login_ip_window_ms_(login_ip_window_ms)
{
    LOG_FUNCTION_TRACE
    LOGF_DEBUG("Constructing API server host=%s port=%d", host_.c_str(), port_);
    setup_routes();
}

ApiServer::~ApiServer()
{
    stop();
}

// Binds the port synchronously, then runs the accept loop on a worker thread.
// Throws std::runtime_error if the bind fails. Logs an error if listening stops.
void ApiServer::start()
{
    LOG_FUNCTION_TRACE
    // Bind (and listen() on the socket) synchronously so the port accepts
    // connections by the time start() returns; only the accept loop runs on
    // the worker thread. Previously the bind raced with callers that treat
    // start() as "ready" (connection refused on the first request).
    if (!http_->bind_to_port(host_.c_str(), port_))
    {
        LOGF_ERROR("Failed to listen on %s:%d", host_.c_str(), port_);
        // Throw like the ZMQ socket binds in Server::run() do, so a busy or
        // invalid API address fails startup instead of being reported as up.
        throw std::runtime_error("Failed to bind REST API on " + host_ + ":" + std::to_string(port_));
    }
    thread_ = std::thread([this] {
        LOGF_INFO("Listening on %s:%d", host_.c_str(), port_);
        if (!http_->listen_after_bind())
            LOGF_ERROR("Failed to listen on %s:%d", host_.c_str(), port_);
    });
}

void ApiServer::stop()
{
    LOG_FUNCTION_TRACE
    http_->stop();
    if (thread_.joinable())
    {
        thread_.join();
        LOG_DEBUG("API server thread joined");
    }
}

void ApiServer::set_trusted_proxies(std::vector<std::string> proxies)
{
    std::lock_guard<std::mutex> lk(login_mutex_);
    trusted_proxies_ = std::move(proxies);
}

namespace
{

    // Strips leading and trailing spaces and tabs. The view aliases the input.
    std::string_view trim_ws(std::string_view v)
    {
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
            v.remove_prefix(1);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t'))
            v.remove_suffix(1);
        return v;
    }

    // Plausible IPv4/IPv6 literal: bounded length, digits / hex / '.' / ':' only.
    bool plausible_ip_literal(std::string_view v)
    {
        if (v.empty() || v.size() > 45)
            return false;
        return std::all_of(v.begin(), v.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.' || c == ':';
        });
    }

} // namespace

// Returns the address used for login throttling. The TCP peer is used unless it
// is a trusted proxy; then the first untrusted X-Forwarded-For entry (or X-Real-IP
// when the former is absent) is used. Falls back to the peer if it is not a plausible IP.
std::string ApiServer::client_ip(const httplib::Request& req)
{
    const std::string remote = req.remote_addr;
    std::vector<std::string> proxies;
    {
        std::lock_guard<std::mutex> lk(login_mutex_);
        proxies = trusted_proxies_;
    }
    const auto is_trusted = [&proxies](std::string_view addr) {
        return std::find(proxies.begin(), proxies.end(), addr) != proxies.end();
    };
    if (!is_trusted(remote))
        return remote;

    std::string candidate;
    const std::string xff = req.get_header_value("X-Forwarded-For");
    // Walk right to left: the rightmost entries were appended by our own
    // proxies; the first untrusted one is the real client. Anything further
    // left is client-supplied and spoofable.
    std::string_view rest = xff;
    while (!rest.empty())
    {
        const auto comma = rest.rfind(',');
        const auto entry = trim_ws(comma == std::string_view::npos ? rest : rest.substr(comma + 1));
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(0, comma);
        if (entry.empty() || is_trusted(entry))
            continue;
        candidate = std::string(entry);
        break;
    }
    if (candidate.empty() && trim_ws(xff).empty())
        candidate = std::string(trim_ws(req.get_header_value("X-Real-IP")));

    return plausible_ip_literal(candidate) ? candidate : remote;
}

void ApiServer::drain_commands(std::vector<PendingCommand>& out)
{
    std::lock_guard<std::mutex> lk(cmd_mutex_);
    const auto before = out.size();
    while (!cmd_queue_.empty())
    {
        out.push_back(std::move(cmd_queue_.front()));
        cmd_queue_.pop();
    }
    if (out.size() > before)
        LOGF_TRACE("Drained %zu pending API command(s)", out.size() - before);
}

// ── Route helpers ─────────────────────────────────────────────────────────────

namespace
{

    // Longest alert note stored, in bytes.
    constexpr std::size_t max_note_bytes = validation::limits::note_bytes;

    // Shortens value to at most max_bytes without splitting a UTF-8
    // character (issue #147). A byte cut could leave a lead byte without its
    // continuation bytes, and json::dump() then throws for every reader.
    void truncate_utf8(std::string& value, std::size_t max_bytes)
    {
        if (value.size() <= max_bytes)
            return;
        std::size_t end = max_bytes;
        // Step back over continuation bytes (10xxxxxx) to a character start.
        while (end > 0 && (static_cast<unsigned char>(value[end]) & 0xC0) == 0x80)
            --end;
        value.resize(end);
    }

    int64_t now_ms()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

    json agent_to_json(const AgentRecord& a)
    {
        return {
            {"agent_id",             a.agent_id                          },
            {"hostname",             a.hostname                          },
            {"platform",             a.platform                          },
            {"curve_public_key_z85", a.curve_public_key_z85              },
            {"approved",             a.approved                          },
            {"rejected",             a.rejected                          },
            {"connected",            a.connected                         },
            {"maintenance",          a.maintenance                       },
            {"maintenance_reason",   a.maintenance_reason                },
            {"maintenance_until",    a.maintenance_until                 },
            {"collection_interval",  a.collection_interval               },
            {"heartbeat_interval",   a.heartbeat_interval                },
            {"process_limit",        a.process_limit                     },
            {"first_seen",           a.first_seen                        },
            {"last_seen",            a.last_seen                         },
            {"description",          a.description                       },
            {"runbook_markdown",     a.runbook_markdown                  },
            {"collector_config",     a.collector_config                  },
            {"thresholds",
             {{"cpu",
               {{"warning_pct_of_avg", a.cpu_warning_pct_of_avg},
                {"degraded_pct_of_avg", a.cpu_degraded_pct_of_avg},
                {"critical_pct_of_avg", a.cpu_critical_pct_of_avg}}},
              {"memory",
               {{"warning_pct_of_avg", a.memory_warning_pct_of_avg},
                {"degraded_pct_of_avg", a.memory_degraded_pct_of_avg},
                {"critical_pct_of_avg", a.memory_critical_pct_of_avg}}},
              {"disk",
               {{"warning_pct_of_avg", a.disk_warning_pct_of_avg},
                {"degraded_pct_of_avg", a.disk_degraded_pct_of_avg},
                {"critical_pct_of_avg", a.disk_critical_pct_of_avg}}},
              {"network",
               {{"warning_pct_of_avg", a.network_warning_pct_of_avg},
                {"degraded_pct_of_avg", a.network_degraded_pct_of_avg},
                {"critical_pct_of_avg", a.network_critical_pct_of_avg}}}}}
        };
    }

    void require_valid(const std::optional<std::string>& error); // defined below

    void validate_thresholds(double warning, double degraded, double critical, const std::string& indicator)
    {
        if (!std::isfinite(warning) || !std::isfinite(degraded) || !std::isfinite(critical))
            throw validation::ValidationError(indicator + " thresholds must be finite numbers");
        if (warning <= 0.0 || degraded <= 0.0 || critical <= 0.0)
            throw validation::ValidationError(indicator + " thresholds must be greater than zero");
        if (!(warning < degraded && degraded < critical))
            throw validation::ValidationError(indicator + " thresholds must be ordered warning < degraded < critical");
    }

    void validate_percent_thresholds(const PercentThresholds& thresholds, const std::string& label)
    {
        validate_thresholds(thresholds.warning_percent, thresholds.degraded_percent, thresholds.critical_percent,
                            label);
        if (thresholds.critical_percent > 100.0)
            throw validation::ValidationError(label + " critical threshold must be less than or equal to 100");
    }

    void validate_network_thresholds(const NetworkThresholds& thresholds, const std::string& label)
    {
        validate_thresholds(thresholds.warning_mbps, thresholds.degraded_mbps, thresholds.critical_mbps, label);
    }

    // Rejects an invalid collector config by throwing std::runtime_error.
    // Checks thresholds, reading counts and required names. SEC-10: log monitors
    // need a path (<= 4096 chars), a pattern (<= 256), an indicator name (<= 64)
    // and a severity of yellow, amber or red.
    void validate_collector_config(const CollectorConfig& config)
    {
        validate_percent_thresholds(config.cpu, "cpu");
        validate_percent_thresholds(config.memory, "memory");
        for (const int readings : {config.cpu_readings, config.memory_readings, config.disk_readings,
                                   config.network_readings, config.process_readings})
        {
            if (readings <= 0 || readings > validation::limits::max_readings)
                throw validation::ValidationError("collector readings must be between 1 and " +
                                                  std::to_string(validation::limits::max_readings));
        }
        require_valid(validation::check_count("disks", config.disks.size(), validation::limits::max_collector_entries));
        require_valid(
            validation::check_count("networks", config.networks.size(), validation::limits::max_collector_entries));
        require_valid(
            validation::check_count("processes", config.processes.size(), validation::limits::max_collector_entries));
        require_valid(validation::check_count("logs", config.logs.size(), validation::limits::max_collector_entries));

        for (const auto& disk : config.disks)
        {
            if (disk.mount_point.empty())
                throw validation::ValidationError("disk mount_point is required");
            validate_percent_thresholds(disk.thresholds, "disk " + disk.mount_point);
        }
        for (const auto& network : config.networks)
        {
            if (network.interface_name.empty())
                throw validation::ValidationError("network interface_name is required");
            validate_network_thresholds(network.thresholds, "network " + network.interface_name);
        }
        for (const auto& process : config.processes)
        {
            if (process.name.empty())
                throw validation::ValidationError("process name is required");
            if (process.expected_count <= 0 || process.expected_count > validation::limits::max_expected_processes)
                throw validation::ValidationError("process expected_count must be between 1 and " +
                                                  std::to_string(validation::limits::max_expected_processes));
        }
        // SEC-10: log-monitor entries name files the agent will read whose
        // contents then surface on the dashboard — validate them strictly.
        for (const auto& log : config.logs)
        {
            if (log.path.empty())
                throw validation::ValidationError("log path is required");
            if (log.path.size() > 4096)
                throw validation::ValidationError("log path is too long");
            if (log.pattern.empty() || log.pattern.size() > 256)
                throw validation::ValidationError("log pattern must be 1-256 characters");
            if (const auto reason = log_pattern_error(log.pattern); !reason.empty())
                throw validation::ValidationError("log pattern rejected: " + reason);
            if (log.indicator_name.empty() || log.indicator_name.size() > 64)
                throw validation::ValidationError("log indicator_name must be 1-64 characters");
            if (log.severity != "yellow" && log.severity != "amber" && log.severity != "red")
                throw validation::ValidationError("log severity must be yellow, amber, or red");
        }
    }

    void read_indicator_thresholds(const json& thresholds, const std::string& indicator, double& warning,
                                   double& degraded, double& critical)
    {
        const auto& value = thresholds.at(indicator);
        warning = value.at("warning_pct_of_avg").get<double>();
        degraded = value.at("degraded_pct_of_avg").get<double>();
        critical = value.at("critical_pct_of_avg").get<double>();
        validate_thresholds(warning, degraded, critical, indicator);
    }

    AgentRecord apply_threshold_payload(AgentRecord rec, const json& body)
    {
        const auto& thresholds = body.at("thresholds");
        read_indicator_thresholds(thresholds, "cpu", rec.cpu_warning_pct_of_avg, rec.cpu_degraded_pct_of_avg,
                                  rec.cpu_critical_pct_of_avg);
        read_indicator_thresholds(thresholds, "memory", rec.memory_warning_pct_of_avg, rec.memory_degraded_pct_of_avg,
                                  rec.memory_critical_pct_of_avg);
        read_indicator_thresholds(thresholds, "disk", rec.disk_warning_pct_of_avg, rec.disk_degraded_pct_of_avg,
                                  rec.disk_critical_pct_of_avg);
        read_indicator_thresholds(thresholds, "network", rec.network_warning_pct_of_avg,
                                  rec.network_degraded_pct_of_avg, rec.network_critical_pct_of_avg);
        return rec;
    }

    json group_to_json(const GroupRecord& group)
    {
        return {
            {"group_id", group.group_id},
            {"name",     group.name    },
            {"built_in", group.built_in}
        };
    }

    json user_to_json(const UserRecord& user, const std::vector<int64_t>& group_ids)
    {
        return {
            {"user_id",   user.user_id },
            {"username",  user.username},
            {"role",      user.role    },
            {"built_in",  user.built_in},
            {"disabled",  user.disabled},
            {"group_ids", group_ids    }
        };
    }

    json alert_to_json(const AlertRecord& alert)
    {
        return {
            {"alert_id",         alert.alert_id        },
            {"agent_id",         alert.agent_id        },
            {"indicator",        alert.indicator       },
            {"old_status",       alert.old_status      },
            {"new_status",       alert.new_status      },
            {"message",          alert.message         },
            {"created_at",       alert.created_at      },
            {"acknowledged_by",  alert.acknowledged_by },
            {"acknowledged_at",  alert.acknowledged_at },
            {"deleted_at",       alert.deleted_at      },
            {"note",             alert.note            },
            {"escalated_at",     alert.escalated_at    },
            {"runbook_url",      alert.runbook_url     },
            {"runbook_markdown", alert.runbook_markdown}
        };
    }

    json runbook_to_json(const RunbookRecord& r)
    {
        return {
            {"runbook_id", r.runbook_id},
            {"agent_id",   r.agent_id  },
            {"indicator",  r.indicator },
            {"status",     r.status    },
            {"url",        r.url       },
            {"markdown",   r.markdown  },
            {"notes",      r.notes     },
            {"created_by", r.created_by},
            {"created_at", r.created_at}
        };
    }

    json maintenance_window_to_json(const MaintenanceWindowRecord& w)
    {
        return {
            {"window_id",  w.window_id },
            {"agent_id",   w.agent_id  },
            {"start_ms",   w.start_ms  },
            {"end_ms",     w.end_ms    },
            {"reason",     w.reason    },
            {"created_by", w.created_by},
            {"created_at", w.created_at}
        };
    }

    json silence_to_json(const SilenceRecord& s)
    {
        return {
            {"silence_id", s.silence_id},
            {"agent_id",   s.agent_id  },
            {"indicator",  s.indicator },
            {"reason",     s.reason    },
            {"until_ms",   s.until_ms  },
            {"created_by", s.created_by},
            {"created_at", s.created_at}
        };
    }

    json status_history_to_json(const StatusHistoryRow& h)
    {
        return {
            {"id",         h.id        },
            {"agent_id",   h.agent_id  },
            {"indicator",  h.indicator },
            {"old_status", h.old_status},
            {"new_status", h.new_status},
            {"message",    h.message   },
            {"created_at", h.created_at}
        };
    }

    std::string cookie_value(const httplib::Request& req, const std::string& name)
    {
        auto cookie = req.get_header_value("Cookie");
        const auto needle = name + "=";
        auto pos = cookie.find(needle);
        if (pos == std::string::npos)
            return {};
        pos += needle.size();
        auto end = cookie.find(';', pos);
        return cookie.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    }

    std::string random_token()
    {
        std::array<unsigned char, 32> bytes{};
        randombytes_buf(bytes.data(), bytes.size());
        std::array<char, 65> token{};
        sodium_bin2hex(token.data(), token.size(), bytes.data(), bytes.size());
        return token.data();
    }

    // Cryptographically random 16-hex-char command ID (H-3).
    std::string random_command_id()
    {
        std::array<unsigned char, 8> bytes{};
        randombytes_buf(bytes.data(), bytes.size());
        std::array<char, 17> token{};
        sodium_bin2hex(token.data(), token.size(), bytes.data(), bytes.size());
        return token.data();
    }

    // Reject bodies where Content-Type is present but is not application/json (L-3).
    // Only the media type counts (the part before the first ';', trimmed and
    // compared case-insensitively per RFC 9110), so parameters such as
    // "; charset=utf-8" are fine but "application/jsonp" is not.
    bool is_json_content_type(const httplib::Request& req)
    {
        const auto ct = req.get_header_value("Content-Type");
        if (ct.empty())
            return true; // tolerate missing header for backward compatibility
        const auto end = ct.find(';');
        std::string media_type = ct.substr(0, end);
        const auto first = media_type.find_first_not_of(" 	");
        if (first == std::string::npos)
            return false;
        media_type = media_type.substr(first, media_type.find_last_not_of(" 	") - first + 1);
        std::transform(media_type.begin(), media_type.end(), media_type.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        return media_type == "application/json";
    }

    bool is_unsafe_method(const std::string& method)
    {
        return method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE";
    }

    std::string lowercase_ascii(std::string value)
    {
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        return value;
    }

    bool contains_forbidden_authority_char(const std::string& authority)
    {
        return std::any_of(authority.begin(), authority.end(), [](unsigned char ch) {
            return std::isspace(ch) || ch == '/' || ch == '\\' || ch == '@';
        });
    }

    std::string trim_ascii(std::string_view value)
    {
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
            value.remove_prefix(1);
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
            value.remove_suffix(1);
        return std::string(value);
    }

    bool parse_port(std::string_view text, int& port)
    {
        if (text.empty() || !std::all_of(text.begin(), text.end(), [](unsigned char ch) {
                return std::isdigit(ch);
            }))
        {
            return false;
        }

        int parsed = 0;
        const auto* first = text.data();
        const auto* last = text.data() + text.size();
        const auto [ptr, ec] = std::from_chars(first, last, parsed);
        if (ec != std::errc{} || ptr != last || parsed < 1 || parsed > 65535)
            return false;

        port = parsed;
        return true;
    }

    int default_port_for_scheme(const std::string& scheme)
    {
        if (scheme == "http")
            return 80;
        if (scheme == "https")
            return 443;
        return 0;
    }

    struct AuthorityParts
    {
        std::string host;
        int port = 0;
        bool has_port = false;
    };

    struct OriginParts
    {
        std::string scheme;
        std::string host;
        int port = 0;
    };

    std::optional<AuthorityParts> parse_authority(const std::string& authority)
    {
        if (authority.empty() || contains_forbidden_authority_char(authority))
            return std::nullopt;

        AuthorityParts parsed;
        if (authority.front() == '[')
        {
            const auto close = authority.find(']');
            if (close == std::string::npos)
                return std::nullopt;
            parsed.host = lowercase_ascii(authority.substr(1, close - 1));
            if (parsed.host.empty())
                return std::nullopt;
            if (close + 1 < authority.size())
            {
                if (authority[close + 1] != ':' ||
                    !parse_port(std::string_view(authority).substr(close + 2), parsed.port))
                {
                    return std::nullopt;
                }
                parsed.has_port = true;
            }
            return parsed;
        }

        const auto first_colon = authority.find(':');
        const auto last_colon = authority.rfind(':');
        if (first_colon != last_colon)
            return std::nullopt;
        const auto host = first_colon == std::string::npos ? authority : authority.substr(0, first_colon);
        if (host.empty())
            return std::nullopt;
        parsed.host = lowercase_ascii(host);
        if (first_colon != std::string::npos)
        {
            if (!parse_port(std::string_view(authority).substr(first_colon + 1), parsed.port))
                return std::nullopt;
            parsed.has_port = true;
        }
        return parsed;
    }

    std::optional<OriginParts> parse_origin(const std::string& origin)
    {
        const auto scheme_end = origin.find("://");
        if (scheme_end == std::string::npos)
            return std::nullopt;

        OriginParts parsed;
        parsed.scheme = lowercase_ascii(origin.substr(0, scheme_end));
        const auto default_port = default_port_for_scheme(parsed.scheme);
        if (default_port == 0)
            return std::nullopt;

        const auto authority_start = scheme_end + 3;
        const auto authority_end = origin.find_first_of("/?#", authority_start);
        const auto authority = origin.substr(
            authority_start, authority_end == std::string::npos ? std::string::npos : authority_end - authority_start);
        const auto parsed_authority = parse_authority(authority);
        if (!parsed_authority)
            return std::nullopt;

        parsed.host = parsed_authority->host;
        parsed.port = parsed_authority->has_port ? parsed_authority->port : default_port;
        return parsed;
    }

    std::optional<std::string> request_scheme(const httplib::Request& req)
    {
        auto forwarded = req.get_header_value("X-Forwarded-Proto");
        if (forwarded.empty())
            return std::string("http");

        const auto comma = forwarded.find(',');
        forwarded = lowercase_ascii(
            trim_ascii(std::string_view(forwarded).substr(0, comma == std::string::npos ? forwarded.size() : comma)));
        if (forwarded == "http" || forwarded == "https")
            return forwarded;
        return std::nullopt;
    }

    std::optional<OriginParts> request_origin(const httplib::Request& req)
    {
        const auto scheme = request_scheme(req);
        if (!scheme)
            return std::nullopt;

        const auto parsed_authority = parse_authority(req.get_header_value("Host"));
        if (!parsed_authority)
            return std::nullopt;

        const auto default_port = default_port_for_scheme(*scheme);
        if (default_port == 0)
            return std::nullopt;

        return OriginParts{
            *scheme,
            parsed_authority->host,
            parsed_authority->has_port ? parsed_authority->port : default_port,
        };
    }

    // Issue #164: 127.0.0.0/8 is matched as a parsed IPv4 address. A string
    // prefix test also matched DNS names such as "127.attacker.example".
    bool is_loopback_host(const std::string& host)
    {
        if (host == "localhost" || host == "localhost." || host == "::1")
            return true;
        unsigned char addr[4]{};
#ifdef _WIN32
        if (InetPtonA(AF_INET, host.c_str(), addr) != 1)
            return false;
#else
        if (inet_pton(AF_INET, host.c_str(), addr) != 1)
            return false;
#endif
        return addr[0] == 127;
    }

    bool allows_browser_origin(const httplib::Request& req, const std::string& origin)
    {
        const auto request_parts = parse_origin(origin);
        const auto api_parts = request_origin(req);
        if (!request_parts || !api_parts)
            return false;

        const auto same_origin = request_parts->scheme == api_parts->scheme && request_parts->host == api_parts->host &&
                                 request_parts->port == api_parts->port;
        const auto loopback_dashboard = request_parts->scheme == api_parts->scheme &&
                                        is_loopback_host(request_parts->host) && is_loopback_host(api_parts->host);
        return same_origin || loopback_dashboard;
    }

    void apply_browser_origin_headers(const httplib::Request& req, httplib::Response& res)
    {
        const auto origin = req.get_header_value("Origin");
        if (origin.empty() || !allows_browser_origin(req, origin))
            return;

        res.set_header("Access-Control-Allow-Origin", origin);
        res.set_header("Access-Control-Allow-Credentials", "true");
        res.set_header("Access-Control-Allow-Headers", "Content-Type");
        res.set_header("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS");
        res.set_header("Vary", "Origin");
    }

    bool rejects_unsafe_browser_origin(const httplib::Request& req)
    {
        if (!is_unsafe_method(req.method))
            return false;

        auto origin = req.get_header_value("Origin");
        if (origin.empty())
            origin = req.get_header_value("Referer");
        if (origin.empty())
            return false;

        return !allows_browser_origin(req, origin);
    }

    std::string hash_password(const std::string& password)
    {
        char hash[crypto_pwhash_STRBYTES] = {};
        if (crypto_pwhash_str(hash, password.c_str(), password.size(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                              crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
            throw std::runtime_error("password hashing failed");
        return hash;
    }

    std::string normalize_role(const std::string& role)
    {
        if (role == "admin")
            return "global_admin";
        if (role == "operator")
            return "global_operator";
        if (role == "viewer")
            return "global_viewer";
        return role;
    }

    bool is_valid_role(const std::string& role)
    {
        const auto normalized = normalize_role(role);
        return normalized == "global_admin" || normalized == "global_operator" || normalized == "global_viewer" ||
               normalized == "group_admin" || normalized == "group_operator" || normalized == "group_viewer";
    }

    bool is_global_role(const std::string& role)
    {
        const auto normalized = normalize_role(role);
        return normalized == "global_admin" || normalized == "global_operator" || normalized == "global_viewer";
    }

    bool can_operate(const std::string& role)
    {
        const auto normalized = normalize_role(role);
        return normalized == "global_admin" || normalized == "global_operator" || normalized == "group_admin" ||
               normalized == "group_operator";
    }

    bool can_administer_users(const std::string& role)
    {
        const auto normalized = normalize_role(role);
        return normalized == "global_admin" || normalized == "group_admin";
    }

    bool can_manage_groups(const std::string& role)
    {
        return normalize_role(role) == "global_admin";
    }

    std::unordered_set<int64_t> user_group_set(Store& store, int64_t user_id)
    {
        std::unordered_set<int64_t> groups;
        for (const auto group_id : store.get_user_groups(user_id))
            groups.insert(group_id);
        return groups;
    }

    bool group_visible_to_session(Store& store, const SessionRecord& session, int64_t group_id)
    {
        if (is_global_role(session.role))
            return true;
        if (group_id <= 0)
            return false;
        return user_group_set(store, session.user_id).contains(group_id);
    }

    // Serialises body as the response. Issue #147: invalid UTF-8 already in
    // the database (for example a note cut by an older version) is replaced
    // with U+FFFD instead of throwing and failing the whole list for everyone.
    void set_json(httplib::Response& res, const json& body)
    {
        res.set_content(body.dump(-1, ' ', false, json::error_handler_t::replace), "application/json");
    }

    // The one error shape of the API: {"error": "<message>"} with an HTTP status.
    //   400 malformed or out-of-range input   401 not signed in
    //   403 signed in but not allowed         404 unknown id
    //   409 conflict with existing data       415 body is not JSON
    //   500 server fault (generic message; the cause is logged)
    void send_error(httplib::Response& res, int status, const std::string& message)
    {
        res.status = status;
        set_json(res, json{
                          {"error", message}
        });
    }

    // 500 without internals: handlers log the exception text, clients never see it.
    void send_internal_error(httplib::Response& res)
    {
        send_error(res, 500, "internal error");
    }

    // Maps an exception thrown inside a handler to its response. A malformed
    // body (JSON error) or a failed validation is the client's fault: 400 with
    // the message. A uniqueness violation from the store is a conflict: 409.
    // Anything else is a storage or runtime fault: logged, generic 500.
    // A JSON body arrived with another Content-Type (answered 415).
    class UnsupportedMediaType : public validation::ValidationError
    {
    public:
        using validation::ValidationError::ValidationError;
    };

    void respond_to_exception(const httplib::Request& req, httplib::Response& res, const std::exception& e)
    {
        if (dynamic_cast<const UnsupportedMediaType*>(&e) != nullptr)
        {
            send_error(res, 415, e.what());
        }
        else if (dynamic_cast<const validation::ValidationError*>(&e) != nullptr ||
                 dynamic_cast<const json::exception*>(&e) != nullptr)
        {
            send_error(res, 400, e.what());
        }
        else if (dynamic_cast<const UniqueViolation*>(&e) != nullptr)
        {
            send_error(res, 409, "an entry with this name already exists");
        }
        else
        {
            LOGF_WARNING("%s %s failed: %s", req.method.c_str(), req.path.c_str(), e.what());
            send_internal_error(res);
        }
    }

    // Throws validation::ValidationError (answered 400) when a
    // validation::check_* helper returned a message.
    void require_valid(const std::optional<std::string>& error)
    {
        if (error)
            throw validation::ValidationError(*error);
    }

    // Parses a JSON request body. Content-Type, when present, must be JSON (415);
    // malformed JSON throws json::exception (400).
    json parse_json_body(const httplib::Request& req)
    {
        if (!is_json_content_type(req))
            throw UnsupportedMediaType("Content-Type must be application/json");
        return json::parse(req.body);
    }

    // As parse_json_body, for routes whose body is optional: an empty body is {}.
    json parse_optional_json_body(const httplib::Request& req)
    {
        if (req.body.empty())
            return json::object();
        return parse_json_body(req);
    }

    // Reads a JSON value as an integer. A float (30.5), string, bool or null is a
    // 400, never truncated or converted, so 0.5 cannot become a 0 sentinel.
    int64_t json_integer(const json& value, const std::string& field)
    {
        if (value.is_number_unsigned())
        {
            const auto number = value.get<uint64_t>();
            if (number > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
                throw validation::ValidationError(field + " is out of range");
            return static_cast<int64_t>(number);
        }
        if (!value.is_number_integer())
            throw validation::ValidationError(field + " must be an integer");
        return value.get<int64_t>();
    }

    // json_integer plus an inclusive range check, narrowed to int only after it.
    int json_int_in_range(const json& value, const std::string& field, int64_t min, int64_t max)
    {
        const auto number = json_integer(value, field);
        require_valid(validation::check_range(field, number, min, max));
        return static_cast<int>(number);
    }

    // Parses the numeric :id path parameter. Answers 400 itself and returns
    // nullopt when it is not a positive integer.
    std::optional<int64_t> path_id(const httplib::Request& req, httplib::Response& res)
    {
        const auto id = validation::parse_id(req.path_params.at("id"));
        if (!id)
            send_error(res, 400, "id must be a positive integer");
        return id;
    }

    // Reads the ?name= query value as a positive integer, clamped to max. A
    // missing parameter yields fallback. Answers 400 and returns false when the
    // value is not a positive integer.
    bool query_limit(const httplib::Request& req, httplib::Response& res, const char* name, int fallback, int max,
                     int& out)
    {
        out = fallback;
        if (!req.has_param(name))
            return true;
        const auto parsed = validation::parse_positive_saturating(req.get_param_value(name), max);
        if (!parsed)
        {
            send_error(res, 400, std::string(name) + " must be a positive integer");
            return false;
        }
        out = *parsed;
        return true;
    }

    // Reads a stored integer setting; a missing or corrupt value yields fallback.
    int setting_int(Store& store, const std::string& key, int fallback)
    {
        const auto text = store.get_setting(key, "");
        const auto parsed =
            validation::parse_int(text, std::numeric_limits<int>::min(), std::numeric_limits<int>::max());
        return parsed ? *parsed : fallback;
    }

    // Row -> JSON for the metrics endpoints. An undecodable CBOR payload yields
    // nullopt (logged) so one corrupt row cannot fail the whole response.
    std::optional<json> metrics_row_to_json(const MetricsRow& r)
    {
        try
        {
            return json{
                {"agent_id",     r.agent_id                                                    },
                {"timestamp_ms", r.timestamp_ms                                                },
                {"metrics",      json(thewatcher::proto::unpack<SystemMetrics>(r.metrics_cbor))}
            };
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("Skipping undecodable metrics row agent_id=%s timestamp_ms=%lld: %s", r.agent_id.c_str(),
                         static_cast<long long>(r.timestamp_ms), e.what());
            return std::nullopt;
        }
    }

    // Maintenance and silence timestamps: 0 < value <= year 2100.
    std::optional<std::string> check_timestamp(const char* field, int64_t value)
    {
        return validation::check_range(field, value, 1, validation::limits::max_timestamp_ms);
    }

} // namespace

std::optional<SessionRecord> ApiServer::current_session(const httplib::Request& req)
{
    auto token = cookie_value(req, "tw_session");
    if (token.empty())
        return std::nullopt;
    return store_.get_session(token, now_ms());
}

std::optional<SessionRecord> ApiServer::require_role(const httplib::Request& req, httplib::Response& res,
                                                     const std::string& role)
{
    if (rejects_unsafe_browser_origin(req))
    {
        res.status = 403;
        set_json(res, json{
                          {"error", "cross-origin request rejected"}
        });
        return std::nullopt;
    }

    auto session = current_session(req);
    if (!session)
    {
        res.status = 401;
        set_json(res, json{
                          {"error", "authentication required"}
        });
        return std::nullopt;
    }
    session->role = normalize_role(session->role);

    const auto needed = normalize_role(role);
    const bool allowed =
        needed == "viewer" || needed == "global_viewer" || needed == "group_viewer" ? is_valid_role(session->role)
        : needed == "operator" || needed == "global_operator" || needed == "group_operator" ? can_operate(session->role)
        : needed == "admin" || needed == "global_admin" || needed == "group_admin" ? can_administer_users(session->role)
                                                                                   : false;
    if (!allowed)
    {
        res.status = 403;
        set_json(res, json{
                          {"error", "permission denied"}
        });
        return std::nullopt;
    }
    return session;
}

bool ApiServer::can_access_agent(const SessionRecord& session, const std::string& agent_id)
{
    if (is_global_role(session.role))
        return true;

    std::unordered_set<int64_t> user_groups;
    for (auto group_id : store_.get_user_groups(session.user_id))
        user_groups.insert(group_id);
    if (user_groups.empty())
        return false;

    for (auto group_id : store_.get_agent_groups(agent_id))
    {
        if (user_groups.contains(group_id))
            return true;
    }
    return false;
}

std::optional<SessionRecord> ApiServer::require_agent_access(const httplib::Request& req, httplib::Response& res,
                                                             const std::string& role, const std::string& agent_id)
{
    auto session = require_role(req, res, role);
    if (!session)
        return std::nullopt;
    // 403 comes first: a group user has no access to an agent that does not
    // exist either, so they cannot tell a missing agent from a forbidden one.
    if (!can_access_agent(*session, agent_id))
    {
        res.status = 403;
        set_json(res, json{
                          {"error", "agent is outside the user's groups"}
        });
        return std::nullopt;
    }
    if (!store_.get_agent(agent_id))
    {
        send_error(res, 404, "agent not found");
        return std::nullopt;
    }
    return session;
}

void ApiServer::set_connectivity_check(ConnectivityCheck check)
{
    connectivity_check_ = std::move(check);
}

bool ApiServer::agent_reachable(const std::string& agent_id)
{
    if (connectivity_check_)
        return connectivity_check_(agent_id);
    const auto agent = store_.get_agent(agent_id);
    return agent && agent->connected;
}

bool ApiServer::admit_command(const std::string& agent_id, httplib::Response& res)
{
    if (agent_reachable(agent_id))
        return true;
    res.status = 409;
    set_json(res, json{
                      {"error", "agent is offline; command not queued"}
    });
    return false;
}

std::string ApiServer::enqueue_simple_command(const std::string& id, CommandType ct)
{
    CommandMessage cmd;
    cmd.command_id = random_command_id();
    cmd.command_type = static_cast<uint8_t>(ct);
    std::lock_guard<std::mutex> lk(cmd_mutex_);
    cmd_queue_.push({id, cmd});
    return cmd.command_id;
}

// ── Routes ────────────────────────────────────────────────────────────────────

// Registers the default security headers, CORS handling and every REST route on
// http_. Each handler checks the session role and returns a JSON error on
// failure (400 for bad input, 403 for permission denied, 404 for unknown ids).
void ApiServer::setup_routes()
{
    LOG_FUNCTION_TRACE
    http_->set_default_headers({
        {"Cache-Control",           "no-store"                                  },
        {"Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"},
        {"Referrer-Policy",         "no-referrer"                               },
        {"X-Content-Type-Options",  "nosniff"                                   },
        {"X-Frame-Options",         "DENY"                                      }
    });
    LOG_DEBUG("Default HTTP security headers configured");

    // Anything a handler does not catch becomes a generic JSON 500; the cause is logged.
    http_->set_exception_handler([](const httplib::Request& req, httplib::Response& res, std::exception_ptr ep) {
        try
        {
            if (ep)
                std::rethrow_exception(ep);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("Unhandled exception in %s %s: %s", req.method.c_str(), req.path.c_str(), e.what());
        }
        catch (...)
        {
            LOGF_WARNING("Unhandled non-standard exception in %s %s", req.method.c_str(), req.path.c_str());
        }
        send_internal_error(res);
    });

    http_->Options(R"(.*)", [](const httplib::Request& req, httplib::Response& res) {
        res.status = 204;
        apply_browser_origin_headers(req, res);
    });
    http_->set_post_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        apply_browser_origin_headers(req, res);
    });

    http_->Post("/api/login", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            auto body = parse_json_body(req);
            const auto username = body.at("username").get<std::string>();
            const auto password = body.at("password").get<std::string>();

            // M-2: Reject absurdly long credentials before hashing.
            if (username.size() > 64 || password.size() > 256)
            {
                res.status = 400;
                set_json(res, json{
                                  {"error", "username or password too long"}
                });
                return;
            }

            // M-1 + SEC-12: login rate limiting. Fixed windows that RESET on
            // expiry (previously the lockout could never re-arm, allowing
            // unlimited guessing after the first 15 minutes):
            //  - per (client IP, username): 5 failures, so one client cannot
            //    lock an account out for everybody else;
            //  - per client IP across all usernames: 10 failures (spraying);
            //  - per username across all IPs: 50 failures, a high ceiling
            //    against distributed guessing.
            // The client IP honours X-Forwarded-For / X-Real-IP only from
            // trusted proxies (see client_ip). Expired entries are pruned so
            // all maps stay bounded.
            constexpr int max_failures = 5;
            constexpr int max_ip_failures = 10;
            constexpr int max_account_failures = 50;
            const auto now = now_ms();
            const std::string remote = client_ip(req);
            const std::string pair_key = remote + "|" + username;
            {
                std::lock_guard<std::mutex> lk(login_mutex_);

                // Prune expired windows: an entry whose window has elapsed
                // is removed, which also implements the fixed-window reset.
                const auto prune = [now](auto& map, int64_t window_ms) {
                    for (auto it = map.begin(); it != map.end();)
                    {
                        if (now - it->second.second >= window_ms)
                            it = map.erase(it);
                        else
                            ++it;
                    }
                };
                prune(login_failures_, login_lockout_ms_);
                prune(login_account_failures_, login_lockout_ms_);
                prune(login_ip_failures_, login_ip_window_ms_);

                const auto pair_it = login_failures_.find(pair_key);
                if (pair_it != login_failures_.end() && pair_it->second.first >= max_failures)
                {
                    LOGF_WARNING("Login locked out for repeated failures from %s", remote.c_str());
                    res.status = 429;
                    res.set_header("Retry-After", "900");
                    set_json(res, json{
                                      {"error", "too many failed login attempts; try again later"}
                    });
                    return;
                }

                // SEC-12: throttle by source IP across all usernames so a
                // single host cannot spray many accounts (or lock them out).
                const auto ip_it = login_ip_failures_.find(remote);
                if (ip_it != login_ip_failures_.end() && ip_it->second.first >= max_ip_failures)
                {
                    LOGF_WARNING("Login throttled for source address %s", remote.c_str());
                    res.status = 429;
                    res.set_header("Retry-After", "60");
                    set_json(res, json{
                                      {"error", "too many login attempts from this address; try again later"}
                    });
                    return;
                }

                const auto acct_it = login_account_failures_.find(username);
                if (acct_it != login_account_failures_.end() && acct_it->second.first >= max_account_failures)
                {
                    LOGF_WARNING("Account-wide login limit reached (last source %s)", remote.c_str());
                    res.status = 429;
                    res.set_header("Retry-After", "900");
                    set_json(res, json{
                                      {"error", "too many failed login attempts; try again later"}
                    });
                    return;
                }
            }

            auto user = store_.get_user_by_username(username);
            if (!user || user->disabled ||
                crypto_pwhash_str_verify(user->password_hash.c_str(), password.c_str(), password.size()) != 0)
            {
                {
                    std::lock_guard<std::mutex> lk(login_mutex_);
                    const auto record_failure = [now](auto& map, const std::string& key) {
                        auto& [count, window_start] = map[key];
                        if (count == 0)
                            window_start = now;
                        ++count;
                    };
                    record_failure(login_failures_, pair_key);
                    record_failure(login_account_failures_, username);
                    record_failure(login_ip_failures_, remote);
                }
                res.status = 401;
                set_json(res, json{
                                  {"error", "invalid credentials"}
                });
                return;
            }

            {
                std::lock_guard<std::mutex> lk(login_mutex_);
                login_failures_.erase(pair_key);
            }

            SessionRecord session;
            session.token = random_token();
            session.user_id = user->user_id;
            session.username = user->username;
            session.role = user->role;
            session.created_at = now;
            session.expires_at = now + (8LL * 60LL * 60LL * 1000LL);
            store_.create_session(session);
            res.set_header("Set-Cookie", "tw_session=" + session.token +
                                             "; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=28800");
            set_json(res, json{
                              {"username", user->username            },
                              {"role",     normalize_role(user->role)}
            });
        }
        catch (const std::exception& e)
        {
            // Malformed JSON is 400; a store fault such as create_session failing is a
            // logged generic 500, not a 400 carrying the database error.
            respond_to_exception(req, res, e);
        }
    });

    http_->Post("/api/logout", [this](const httplib::Request& req, httplib::Response& res) {
        if (rejects_unsafe_browser_origin(req))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "cross-origin request rejected"}
            });
            return;
        }

        auto token = cookie_value(req, "tw_session");
        if (!token.empty())
            store_.delete_session(token);
        res.set_header("Set-Cookie", "tw_session=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0");
        set_json(res, json{
                          {"ok", true}
        });
    });

    http_->Get("/api/session", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = current_session(req);
        if (!session)
        {
            res.status = 401;
            set_json(res, json{
                              {"error", "authentication required"}
            });
            return;
        }
        set_json(res, json{
                          {"username", session->username            },
                          {"role",     normalize_role(session->role)}
        });
    });

    // ── Shared helpers ────────────────────────────────────────────────────────

    // First group id in ids that does not exist, or nullopt when all do.
    auto first_missing_group = [this](const std::vector<int64_t>& ids) -> std::optional<int64_t> {
        if (ids.empty())
            return std::nullopt;
        std::unordered_set<int64_t> known;
        for (const auto& group : store_.list_groups())
            known.insert(group.group_id);
        for (const auto id : ids)
        {
            if (!known.contains(id))
                return id;
        }
        return std::nullopt;
    };

    // Validates an agent id carried in a request body: length, then existence
    // (404). "*" (every agent) is accepted only when allow_wildcard is set.
    // Answers on res and returns false when the id is not usable.
    auto check_body_agent = [this](httplib::Response& res, const std::string& agent_id, bool allow_wildcard) {
        if (const auto error = validation::check_text("agent_id", agent_id, validation::limits::agent_id_bytes))
        {
            send_error(res, 400, *error);
            return false;
        }
        if (agent_id == "*" && allow_wildcard)
            return true;
        if (agent_id.empty() || agent_id == "*" || !store_.get_agent(agent_id))
        {
            send_error(res, 404, "agent not found");
            return false;
        }
        return true;
    };

    // ── Agents ────────────────────────────────────────────────────────────────

    http_->Get("/api/groups", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        auto groups = store_.list_groups();
        json arr = json::array();
        for (const auto& group : groups)
        {
            if (group_visible_to_session(store_, *session, group.group_id))
                arr.push_back(group_to_json(group));
        }
        set_json(res, arr);
    });

    http_->Post("/api/groups", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        if (!can_manage_groups(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            auto body = parse_json_body(req);
            const auto name = body.at("name").get<std::string>();
            if (name.empty() || name.size() > validation::limits::name_bytes)
                throw validation::ValidationError("group name must be between 1 and 64 characters");
            // One atomic insert decides: two requests for a new name cannot both succeed.
            const auto group_id = store_.create_group_if_absent(name);
            if (!group_id)
            {
                send_error(res, 409, "a group with this name already exists");
                return;
            }
            set_json(res, json{
                              {"group_id", *group_id}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    http_->Get("/api/users", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        auto users = store_.list_users();
        const auto session_groups = store_.get_user_groups(session->user_id);
        json arr = json::array();
        for (const auto& user : users)
        {
            const auto user_groups = store_.get_user_groups(user.user_id);
            bool visible = is_global_role(session->role);
            for (const auto group_id : user_groups)
            {
                visible = visible ||
                          std::find(session_groups.begin(), session_groups.end(), group_id) != session_groups.end();
            }
            if (visible || user.user_id == session->user_id)
                arr.push_back(user_to_json(user, user_groups));
        }
        set_json(res, arr);
    });

    http_->Post("/api/users", [this, first_missing_group](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        if (!can_administer_users(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            auto body = parse_json_body(req);
            const auto username = body.at("username").get<std::string>();
            const auto password = body.at("password").get<std::string>();
            const auto role = body.value("role", "group_viewer");
            if (username.empty() || password.empty())
                throw validation::ValidationError("username and password are required");
            require_valid(validation::check_text("username", username, validation::limits::username_bytes));
            require_valid(validation::check_text("password", password, validation::limits::password_bytes));
            if (!is_valid_role(role))
                throw validation::ValidationError("invalid role");

            std::vector<int64_t> group_ids;
            if (body.contains("group_ids"))
                group_ids = body.at("group_ids").get<std::vector<int64_t>>();
            require_valid(validation::check_count("group_ids", group_ids.size(), validation::limits::max_group_ids));
            if (store_.get_user_by_username(username))
            {
                send_error(res, 409, "a user with this name already exists");
                return;
            }
            if (const auto missing = first_missing_group(group_ids))
            {
                send_error(res, 404, "group " + std::to_string(*missing) + " not found");
                return;
            }
            if (!is_global_role(session->role))
            {
                const auto allowed_groups = store_.get_user_groups(session->user_id);
                for (const auto group_id : group_ids)
                {
                    if (std::find(allowed_groups.begin(), allowed_groups.end(), group_id) == allowed_groups.end())
                        throw validation::ValidationError("group admins can only assign users to their own groups");
                }
                const auto normalized = normalize_role(role);
                if (normalized == "global_admin" || normalized == "global_operator" || normalized == "global_viewer")
                    throw validation::ValidationError("group admins can only create group-scoped users");
            }

            const auto user_id = store_.create_user(username, hash_password(password), normalize_role(role));
            store_.set_user_groups(user_id, group_ids);
            LOGF_INFO("Created user username=%s role=%s group_count=%zu", username.c_str(), role.c_str(),
                      group_ids.size());
            set_json(res, json{
                              {"user_id", user_id}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // GET /api/alerts and /api/alerts/unacknowledged. Filtering, group
    // visibility and paging happen in one store query (?limit=, then either
    // ?offset= or the keyset cursor ?before_created_at=&before_alert_id=).
    auto list_alerts_handler = [this](bool unacknowledged_only) {
        return [this, unacknowledged_only](const httplib::Request& req, httplib::Response& res) {
            auto session = require_role(req, res, "viewer");
            if (!session)
                return;
            AlertQuery query;
            query.unacknowledged_only = unacknowledged_only;
            query.include_deleted = !unacknowledged_only && req.get_param_value("include_archived") == "1";
            query.visible_to_user_id = is_global_role(session->role) ? 0 : session->user_id;
            if (!query_limit(req, res, "limit", validation::limits::default_page_size,
                             validation::limits::max_page_size, query.limit))
                return;
            const bool has_before_time = req.has_param("before_created_at");
            const bool has_before_id = req.has_param("before_alert_id");
            if (has_before_time != has_before_id)
            {
                send_error(res, 400, "before_created_at and before_alert_id must be given together");
                return;
            }
            if (has_before_time)
            {
                if (req.has_param("offset"))
                {
                    send_error(res, 400, "offset cannot be combined with before_created_at and before_alert_id");
                    return;
                }
                const auto created_at = validation::parse_non_negative_int64(req.get_param_value("before_created_at"));
                const auto alert_id = validation::parse_id(req.get_param_value("before_alert_id"));
                if (!created_at)
                {
                    send_error(res, 400, "before_created_at must be a non-negative integer");
                    return;
                }
                if (!alert_id)
                {
                    send_error(res, 400, "before_alert_id must be a positive integer");
                    return;
                }
                query.before = AlertCursor{*created_at, *alert_id};
            }
            if (req.has_param("offset"))
            {
                const auto offset =
                    validation::parse_int(req.get_param_value("offset"), 0, std::numeric_limits<int>::max());
                if (!offset)
                {
                    send_error(res, 400, "offset must be a non-negative integer");
                    return;
                }
                query.offset = *offset;
            }
            json arr = json::array();
            for (const auto& alert : store_.query_alerts(query))
                arr.push_back(alert_to_json(alert));
            set_json(res, arr);
        };
    };
    http_->Get("/api/alerts", list_alerts_handler(false));
    http_->Get("/api/alerts/unacknowledged", list_alerts_handler(true));

    // Loads the alert a single-alert route targets. Answers 404 when it does
    // not exist or is archived, 403 when its agent is outside the user's groups.
    auto find_accessible_alert = [this](const SessionRecord& session, int64_t alert_id, httplib::Response& res) {
        const auto alert = store_.get_alert(alert_id);
        if (!alert || alert->deleted_at != 0)
        {
            send_error(res, 404, "alert not found");
            return false;
        }
        if (!can_access_agent(session, alert->agent_id))
        {
            send_error(res, 403, "alert is outside the user's groups");
            return false;
        }
        return true;
    };

    // Parses the {"alert_ids": [...]} body of the bulk routes and returns the
    // ids that exist, are not archived and are visible to the session, using
    // one store query. Malformed bodies answer 400 and return nullopt.
    auto bulk_alert_ids = [this](const httplib::Request& req, httplib::Response& res, const SessionRecord& session,
                                 json& body) -> std::optional<std::vector<int64_t>> {
        if (req.body.empty())
        {
            send_error(res, 400, "body required");
            return std::nullopt;
        }
        if (!is_json_content_type(req))
        {
            send_error(res, 415, "Content-Type must be application/json");
            return std::nullopt;
        }
        body = json::parse(req.body, nullptr, false);
        if (!body.is_object())
        {
            send_error(res, 400, "invalid JSON");
            return std::nullopt;
        }
        if (!body.contains("alert_ids") || !body["alert_ids"].is_array())
        {
            send_error(res, 400, "alert_ids array required");
            return std::nullopt;
        }
        if (const auto error =
                validation::check_count("alert_ids", body["alert_ids"].size(), validation::limits::max_ids_per_request))
        {
            send_error(res, 400, *error);
            return std::nullopt;
        }
        AlertQuery query;
        query.visible_to_user_id = is_global_role(session.role) ? 0 : session.user_id;
        for (const auto& id_val : body["alert_ids"])
        {
            if (!id_val.is_number_integer() || id_val.get<int64_t>() <= 0)
            {
                send_error(res, 400, "alert_ids must be positive integers");
                return std::nullopt;
            }
            query.alert_ids.push_back(id_val.get<int64_t>());
        }
        std::vector<int64_t> allowed;
        if (query.alert_ids.empty())
            return allowed;
        for (const auto& alert : store_.query_alerts(query))
            allowed.push_back(alert.alert_id);
        return allowed;
    };

    http_->Post("/api/alerts/:id/ack",
                [this, find_accessible_alert](const httplib::Request& req, httplib::Response& res) {
                    auto session = require_role(req, res, "operator");
                    if (!session)
                        return;
                    const auto alert_id = path_id(req, res);
                    if (!alert_id)
                        return;
                    if (!find_accessible_alert(*session, *alert_id, res))
                        return;
                    std::string note;
                    if (!req.body.empty())
                    {
                        if (!is_json_content_type(req))
                        {
                            send_error(res, 415, "Content-Type must be application/json");
                            return;
                        }
                        const auto body = json::parse(req.body, nullptr, false);
                        if (!body.is_object())
                        {
                            send_error(res, 400, "invalid JSON");
                            return;
                        }
                        if (body.contains("note"))
                        {
                            if (!body["note"].is_string())
                            {
                                send_error(res, 400, "note must be a string");
                                return;
                            }
                            note = body["note"].get<std::string>();
                            truncate_utf8(note, max_note_bytes);
                        }
                    }
                    store_.acknowledge_alert(*alert_id, session->username, now_ms(), note);
                    set_json(res, json{
                                      {"ok", true}
                    });
                });

    http_->Post("/api/alerts/bulk-ack", [this, bulk_alert_ids](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        json body;
        const auto allowed_ids = bulk_alert_ids(req, res, *session, body);
        if (!allowed_ids)
            return;
        std::string note;
        if (body.contains("note"))
        {
            if (!body["note"].is_string())
            {
                send_error(res, 400, "note must be a string");
                return;
            }
            note = body["note"].get<std::string>();
        }
        truncate_utf8(note, max_note_bytes);
        store_.bulk_acknowledge_alerts(*allowed_ids, session->username, now_ms(), note);
        set_json(res, json{
                          {"ok",    true               },
                          {"count", allowed_ids->size()}
        });
    });

    http_->Post("/api/alerts/bulk-archive",
                [this, bulk_alert_ids](const httplib::Request& req, httplib::Response& res) {
                    auto session = require_role(req, res, "operator");
                    if (!session)
                        return;
                    json body;
                    const auto allowed_ids = bulk_alert_ids(req, res, *session, body);
                    if (!allowed_ids)
                        return;
                    store_.bulk_soft_delete_alerts(*allowed_ids, now_ms());
                    set_json(res, json{
                                      {"ok",    true               },
                                      {"count", allowed_ids->size()}
                    });
                });

    http_->Delete("/api/alerts/:id",
                  [this, find_accessible_alert](const httplib::Request& req, httplib::Response& res) {
                      auto session = require_role(req, res, "operator");
                      if (!session)
                          return;
                      const auto alert_id = path_id(req, res);
                      if (!alert_id)
                          return;
                      if (!find_accessible_alert(*session, *alert_id, res))
                          return;
                      store_.soft_delete_alert(*alert_id, now_ms());
                      set_json(res, json{
                                        {"ok", true}
                      });
                  });

    http_->Get("/api/pending-enrollments", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        if (!is_global_role(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        auto agents = store_.list_pending_agents();
        json arr = json::array();
        for (auto& a : agents)
            arr.push_back(agent_to_json(a));
        set_json(res, arr);
    });

    // GET /api/agents — list approved agents
    http_->Get("/api/agents", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        try
        {
            auto agents = store_.list_approved_agents();
            LOGF_TRACE("GET /api/agents returned %zu agent(s)", agents.size());
            json arr = json::array();
            for (auto& a : agents)
            {
                if (!can_access_agent(*session, a.agent_id))
                    continue;
                auto item = agent_to_json(a);
                item["group_ids"] = store_.get_agent_groups(a.agent_id);
                arr.push_back(item);
            }
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("GET /api/agents failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // POST /api/agents/:id/approve — approve an agent
    http_->Post(
        "/api/agents/:id/approve", [this, first_missing_group](const httplib::Request& req, httplib::Response& res) {
            auto session = require_role(req, res, "operator");
            if (!session)
                return;
            if (!is_global_role(session->role))
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "permission denied"}
                });
                return;
            }
            try
            {
                auto id = req.path_params.at("id");
                const auto pending = store_.get_agent(id);
                if (!pending)
                {
                    send_error(res, 404, "agent not found");
                    return;
                }
                // Validate the whole request before approving anything, so a bad
                // body cannot leave the agent approved with no group assignment.
                std::vector<int64_t> group_ids;
                if (!req.body.empty())
                {
                    try
                    {
                        auto body = parse_json_body(req);
                        if (!body.is_object())
                            throw validation::ValidationError("body must be a JSON object");
                        if (body.contains("group_ids"))
                            group_ids = body["group_ids"].get<std::vector<int64_t>>();
                    }
                    catch (const validation::ValidationError& e)
                    {
                        send_error(res, 400, e.what());
                        return;
                    }
                    catch (const json::exception& e)
                    {
                        send_error(res, 400, std::string("invalid request body: ") + e.what());
                        return;
                    }
                    if (const auto error =
                            validation::check_count("group_ids", group_ids.size(), validation::limits::max_group_ids))
                    {
                        send_error(res, 400, *error);
                        return;
                    }
                    if (const auto missing = first_missing_group(group_ids))
                    {
                        send_error(res, 404, "group " + std::to_string(*missing) + " not found");
                        return;
                    }
                }
                // A CURVE key may be bound to one approved agent only: approving a
                // second record with the same key would rebind it in ZAP and cut
                // the original agent off. Enrollment already refuses duplicates;
                // this also covers records stored before that check existed.
                if (!pending->curve_public_key_z85.empty())
                {
                    for (const auto& other : store_.list_approved_agents())
                    {
                        if (other.agent_id != id && other.curve_public_key_z85 == pending->curve_public_key_z85)
                        {
                            LOGF_WARNING("Refusing to approve agent id=%s: key already bound to agent_id=%s",
                                         id.c_str(), other.agent_id.c_str());
                            res.status = 409;
                            set_json(res, json{
                                              {"error", "public key already belongs to another approved agent"}
                            });
                            return;
                        }
                    }
                }
                LOGF_INFO("Approving agent id=%s", id.c_str());
                store_.approve_agent(id);
                if (group_ids.empty())
                {
                    auto groups = store_.list_groups();
                    for (const auto& group : groups)
                    {
                        if (group.name == "Admins")
                        {
                            group_ids.push_back(group.group_id);
                            break;
                        }
                    }
                }
                store_.set_agent_groups(id, group_ids);
                auto rec = store_.get_agent(id);
                if (rec)
                {
                    // SEC-04: bind the key to the agent it belongs to so ZAP can
                    // report the authenticated identity for the data plane.
                    zap_.add_key(rec->curve_public_key_z85, rec->agent_id);
                    LOGF_DEBUG("Approved agent key added to ZAP id=%s", id.c_str());
                }
                set_json(res, json{
                                  {"ok", true}
                });
            }
            catch (const std::exception& e)
            {
                LOGF_WARNING("POST /api/agents/:id/approve failed: %s", e.what());
                send_internal_error(res);
            }
        });

    // POST /api/agents/:id/reject — reject an agent enrollment
    http_->Post("/api/agents/:id/reject", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        if (!is_global_role(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            auto id = req.path_params.at("id");
            auto rec = store_.get_agent(id);
            if (!rec)
            {
                send_error(res, 404, "agent not found");
                return;
            }
            LOGF_INFO("Rejecting agent id=%s", id.c_str());
            zap_.remove_key(rec->curve_public_key_z85);
            LOGF_DEBUG("Rejected agent key removed from ZAP id=%s", id.c_str());
            store_.reject_agent(id);
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("POST /api/agents/:id/reject failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // POST /api/agents/:id/groups — replace the agent's group membership
    http_->Post("/api/agents/:id/groups", [this, first_missing_group](const httplib::Request& req,
                                                                      httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        if (!is_global_role(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            auto id = req.path_params.at("id");
            if (!store_.get_agent(id))
            {
                send_error(res, 404, "agent not found");
                return;
            }
            auto body = parse_json_body(req);
            auto group_ids = body.at("group_ids").get<std::vector<int64_t>>();
            require_valid(validation::check_count("group_ids", group_ids.size(), validation::limits::max_group_ids));
            if (const auto missing = first_missing_group(group_ids))
            {
                send_error(res, 404, "group " + std::to_string(*missing) + " not found");
                return;
            }
            store_.set_agent_groups(id, group_ids);
            LOGF_INFO("Updated agent groups id=%s group_count=%zu", id.c_str(), group_ids.size());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // DELETE /api/agents/:id — remove an agent with its silences, maintenance
    // windows, runbooks and view references (one transaction in the store).
    http_->Delete("/api/agents/:id", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            auto session = require_agent_access(req, res, "operator", id);
            if (!session)
                return;
            LOGF_INFO("Deleting agent id=%s", id.c_str());
            const auto rec = store_.get_agent(id);
            // The store removes the agent in one transaction; only once that has
            // committed is its key taken out of ZAP. A failed delete (rolled back)
            // leaves the agent and its key as they were.
            store_.delete_agent(id);
            if (rec)
            {
                zap_.remove_key(rec->curve_public_key_z85);
                LOGF_DEBUG("Deleted agent key removed from ZAP id=%s", id.c_str());
            }
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("DELETE /api/agents/:id failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // ── Metrics ───────────────────────────────────────────────────────────────

    // GET /api/metrics — latest snapshot for every agent. A row that cannot be
    // decoded is logged and skipped so it cannot blank the dashboard.
    http_->Get("/api/metrics", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        try
        {
            auto rows = store_.latest_metrics();
            LOGF_TRACE("GET /api/metrics returned %zu latest row(s)", rows.size());
            json arr = json::array();
            for (auto& r : rows)
            {
                if (!can_access_agent(*session, r.agent_id))
                    continue;
                if (auto item = metrics_row_to_json(r))
                    arr.push_back(std::move(*item));
            }
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("GET /api/metrics failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // GET /api/metrics/:id?limit=N — history for one agent
    http_->Get("/api/metrics/:id", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "viewer", id))
                return;
            int limit = 0;
            if (!query_limit(req, res, "limit", validation::limits::default_history_limit,
                             validation::limits::max_metrics_limit, limit))
                return;
            auto rows = store_.get_metrics(id, limit);
            LOGF_TRACE("GET /api/metrics/%s returned %zu row(s) with limit=%d", id.c_str(), rows.size(), limit);
            json arr = json::array();
            for (auto& r : rows)
            {
                if (auto item = metrics_row_to_json(r))
                    arr.push_back(std::move(*item));
            }
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("GET /api/metrics/:id failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // ── Commands ──────────────────────────────────────────────────────────────

    // POST /api/agents/:id/command
    // Body: { "command_type": <int>, "args": <base64 or omit> }
    http_->Post("/api/agents/:id/command", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;
            auto body = parse_json_body(req);

            CommandMessage cmd;
            cmd.command_id = random_command_id();
            // Read as an integer first: get<uint8_t>() would wrap 262 to 6 or accept 6.5.
            const auto& command_type = body.at("command_type");
            if (!command_type.is_number_unsigned() || command_type.get<uint64_t>() > 255)
                throw validation::ValidationError("command_type must be an integer from 0 to 255");
            cmd.command_type = static_cast<uint8_t>(command_type.get<uint64_t>());
            // M-7: Validate against known CommandType values.
            static constexpr uint8_t valid_command_types[] = {
                static_cast<uint8_t>(CommandType::SET_INTERVAL),
                static_cast<uint8_t>(CommandType::SET_PROCESS_LIMIT),
                static_cast<uint8_t>(CommandType::RESTART_COLLECTORS),
                static_cast<uint8_t>(CommandType::PAUSE),
                static_cast<uint8_t>(CommandType::RESUME),
                static_cast<uint8_t>(CommandType::GET_STATUS),
                static_cast<uint8_t>(CommandType::DISCONNECT),
            };
            bool valid_type = false;
            for (auto t : valid_command_types)
                valid_type = valid_type || (t == cmd.command_type);
            if (!valid_type)
                throw validation::ValidationError("unknown command_type");
            // args is optional raw bytes packed by caller; default empty
            if (body.contains("args"))
            {
                // Checked before converting to bytes: 1.5 would become 1, 257 would wrap.
                const auto& args = body["args"];
                if (!args.is_array())
                    throw validation::ValidationError("args must be an array of bytes");
                if (args.size() > 4096)
                    throw validation::ValidationError("args payload too large (max 4096 bytes)");
                for (const auto& element : args)
                    cmd.args.push_back(static_cast<uint8_t>(json_int_in_range(element, "args entry", 0, 255)));
            }

            // Body first: a malformed or out-of-range request is a 400 whether or
            // not the agent is online. Nothing is changed or queued before this.
            if (!admit_command(id, res))
                return;

            {
                std::lock_guard<std::mutex> lk(cmd_mutex_);
                cmd_queue_.push({id, cmd});
            }
            LOGF_DEBUG("Queued command id=%s agent=%s type=%u args_size=%zu", cmd.command_id.c_str(), id.c_str(),
                       static_cast<unsigned>(cmd.command_type), cmd.args.size());
            res.set_content(
                json{
                    {"ok",         true          },
                    {"command_id", cmd.command_id}
            }
                    .dump(),
                "application/json");
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // POST /api/agents/:id/set_interval
    http_->Post("/api/agents/:id/set_interval", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;
            auto body = parse_json_body(req);
            const int secs =
                json_int_in_range(body.at("interval_seconds"), "interval_seconds",
                                  validation::limits::min_interval_seconds, validation::limits::max_interval_seconds);
            // Body first: a malformed or out-of-range request is a 400 whether or
            // not the agent is online. Nothing is changed or queued before this.
            if (!admit_command(id, res))
                return;

            LOGF_INFO("Setting collection interval id=%s interval_seconds=%d", id.c_str(), secs);

            auto rec = store_.get_agent(id);
            if (rec)
            {
                rec->collection_interval = secs;
                store_.upsert_agent(*rec);
            }

            SetIntervalArgs args{secs};
            CommandMessage cmd;
            cmd.command_id = random_command_id();
            cmd.command_type = static_cast<uint8_t>(CommandType::SET_INTERVAL);
            cmd.args = proto::pack(args);

            {
                std::lock_guard<std::mutex> lk(cmd_mutex_);
                cmd_queue_.push({id, cmd});
            }
            LOGF_DEBUG("Queued SET_INTERVAL command id=%s agent=%s interval_seconds=%d", cmd.command_id.c_str(),
                       id.c_str(), secs);
            res.set_content(
                json{
                    {"ok", true}
            }
                    .dump(),
                "application/json");
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // POST /api/agents/:id/set_process_limit
    http_->Post("/api/agents/:id/set_process_limit", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;
            auto body = parse_json_body(req);
            const int limit = json_int_in_range(body.at("limit"), "limit", validation::limits::min_process_limit,
                                                validation::limits::max_process_limit);
            // Body first: a malformed or out-of-range request is a 400 whether or
            // not the agent is online. Nothing is changed or queued before this.
            if (!admit_command(id, res))
                return;

            LOGF_INFO("Setting process limit id=%s limit=%d", id.c_str(), limit);

            auto rec = store_.get_agent(id);
            if (rec)
            {
                rec->process_limit = limit;
                store_.upsert_agent(*rec);
            }

            SetProcessLimitArgs args{limit};
            CommandMessage cmd;
            cmd.command_id = random_command_id();
            cmd.command_type = static_cast<uint8_t>(CommandType::SET_PROCESS_LIMIT);
            cmd.args = proto::pack(args);

            {
                std::lock_guard<std::mutex> lk(cmd_mutex_);
                cmd_queue_.push({id, cmd});
            }
            LOGF_DEBUG("Queued SET_PROCESS_LIMIT command id=%s agent=%s limit=%d", cmd.command_id.c_str(), id.c_str(),
                       limit);
            res.set_content(
                json{
                    {"ok", true}
            }
                    .dump(),
                "application/json");
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    http_->Post("/api/agents/:id/thresholds", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;

            auto rec = store_.get_agent(id);
            if (!rec)
            {
                res.status = 404;
                set_json(res, json{
                                  {"error", "agent not found"}
                });
                return;
            }

            auto body = parse_json_body(req);
            auto updated = apply_threshold_payload(*rec, body);
            store_.set_agent_thresholds(updated);
            LOGF_INFO("Updated per-agent thresholds id=%s", id.c_str());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    http_->Post("/api/agents/:id/collector_config", [this, first_missing_group](const httplib::Request& req,
                                                                                httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            auto session = require_agent_access(req, res, "operator", id);
            if (!session)
                return;

            auto rec = store_.get_agent(id);
            if (!rec)
            {
                res.status = 404;
                set_json(res, json{
                                  {"error", "agent not found"}
                });
                return;
            }

            auto body = parse_json_body(req);
            const int interval =
                json_int_in_range(body.at("collection_interval"), "collection_interval",
                                  validation::limits::min_interval_seconds, validation::limits::max_interval_seconds);
            const int heartbeat_interval = body.contains("heartbeat_interval")
                                               ? json_int_in_range(body.at("heartbeat_interval"), "heartbeat_interval",
                                                                   validation::limits::min_heartbeat_seconds,
                                                                   validation::limits::max_heartbeat_seconds)
                                               : rec->heartbeat_interval;
            require_valid(validation::check_range("heartbeat_interval", heartbeat_interval,
                                                  validation::limits::min_heartbeat_seconds,
                                                  validation::limits::max_heartbeat_seconds));
            const int process_limit =
                json_int_in_range(body.at("process_limit"), "process_limit", validation::limits::min_process_limit,
                                  validation::limits::max_process_limit);

            auto config = body.at("collector_config").get<CollectorConfig>();
            validate_collector_config(config);

            // SEC-10: a log path makes the agent read a local file and put
            // its contents on the dashboard — only global admins may set
            // them. Operators keep full access to every other collector
            // setting, and may resubmit the stored log monitors unchanged
            // (the endpoint replaces the whole config); any difference
            // (added, edited, or removed monitors) needs a global admin.
            if (session->role != "global_admin" && json(config.logs) != json(rec->collector_config.logs))
            {
                LOGF_WARNING("Non-admin attempted to configure log monitor paths user=%s role=%s",
                             session->username.c_str(), session->role.c_str());
                res.status = 403;
                set_json(res, json{
                                  {"error", "log monitor paths can only be configured by a global admin"}
                });
                return;
            }

            std::vector<int64_t> group_ids;
            if (body.contains("group_ids"))
            {
                group_ids = body.at("group_ids").get<std::vector<int64_t>>();
                require_valid(
                    validation::check_count("group_ids", group_ids.size(), validation::limits::max_group_ids));
                // The write below applies group_ids only for global roles, so only they are checked.
                if (const auto missing =
                        is_global_role(session->role) ? first_missing_group(group_ids) : std::optional<int64_t>{})
                {
                    send_error(res, 404, "group " + std::to_string(*missing) + " not found");
                    return;
                }
            }

            rec->collection_interval = interval;
            rec->heartbeat_interval = heartbeat_interval;
            rec->process_limit = process_limit;
            rec->collector_config = config;
            if (body.contains("runbook_markdown"))
            {
                // Issue #147: reject, as POST /api/agents/:id/runbook does; a
                // byte cut could split a UTF-8 character and break every list
                // that embeds the runbook.
                auto markdown = body.at("runbook_markdown").get<std::string>();
                require_valid(validation::check_text("runbook_markdown", markdown, validation::limits::markdown_bytes));
                rec->runbook_markdown = std::move(markdown);
            }
            store_.upsert_agent(*rec);
            store_.set_agent_collector_config(id, config);
            if (body.contains("group_ids") && is_global_role(session->role))
                store_.set_agent_groups(id, group_ids);
            LOGF_INFO("Updated collector config id=%s interval=%d heartbeat_interval=%d process_limit=%d "
                      "disk_configs=%zu network_configs=%zu "
                      "process_watches=%zu",
                      id.c_str(), interval, heartbeat_interval, process_limit, config.disks.size(),
                      config.networks.size(), config.processes.size());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    http_->Post("/api/agents/:id/maintenance", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;
            auto body = parse_optional_json_body(req);
            const auto reason = body.value("reason", std::string());
            const int64_t until = body.contains("until_ms") ? json_integer(body.at("until_ms"), "until_ms") : 0;
            require_valid(validation::check_text("reason", reason, validation::limits::reason_bytes));
            // 0 means "until resumed"; anything else must be a plausible timestamp.
            if (until != 0)
                require_valid(check_timestamp("until_ms", until));
            store_.set_agent_maintenance(id, true, reason, until);
            store_.clear_active_alerts_for_agent(id, now_ms());
            // Maintenance is a server-side state and applies at once. The
            // PAUSE command is only sent to an agent that can receive it (#54).
            if (agent_reachable(id))
                enqueue_simple_command(id, CommandType::PAUSE);
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // Simple action commands (pause, resume, restart_collectors, disconnect, get_status)
    auto simple_cmd = [this](CommandType ct) {
        return [this, ct](const httplib::Request& req, httplib::Response& res) {
            try
            {
                auto id = req.path_params.at("id");
                if (!require_agent_access(req, res, "operator", id))
                    return;
                // #54: a command for an agent that is not connected would be
                // dropped by the server, so refuse it instead of reporting
                // success. Nothing is changed or queued.
                if (!admit_command(id, res))
                    return;
                if (ct == CommandType::PAUSE)
                {
                    store_.set_agent_maintenance(id, true, "command", 0);
                    store_.clear_active_alerts_for_agent(id, now_ms());
                }
                else if (ct == CommandType::RESUME)
                {
                    store_.set_agent_maintenance(id, false, "", 0);
                }
                auto command_id = enqueue_simple_command(id, ct);
                LOGF_DEBUG("Queued simple command id=%s agent=%s type=%u", command_id.c_str(), id.c_str(),
                           static_cast<unsigned>(ct));
                res.set_content(
                    json{
                        {"ok", true}
                }
                        .dump(),
                    "application/json");
            }
            catch (const std::exception& e)
            {
                LOGF_WARNING("POST simple agent command failed: %s", e.what());
                send_internal_error(res);
            }
        };
    };

    http_->Post("/api/agents/:id/pause", simple_cmd(CommandType::PAUSE));
    http_->Post("/api/agents/:id/resume", simple_cmd(CommandType::RESUME));
    http_->Post("/api/agents/:id/restart_collectors", simple_cmd(CommandType::RESTART_COLLECTORS));
    http_->Post("/api/agents/:id/disconnect", simple_cmd(CommandType::DISCONNECT));
    http_->Post("/api/agents/:id/get_status", simple_cmd(CommandType::GET_STATUS));

    // GET /api/agents/:id/log-matches?limit=N
    http_->Get("/api/agents/:id/log-matches", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "viewer", id))
                return;
            int limit = 0;
            if (!query_limit(req, res, "limit", 200, validation::limits::max_log_match_limit, limit))
                return;
            auto rows = store_.list_log_matches(id, limit);
            json arr = json::array();
            for (const auto& r : rows)
            {
                arr.push_back({
                    {"match_id",       r.match_id      },
                    {"agent_id",       r.agent_id      },
                    {"indicator_name", r.indicator_name},
                    {"path",           r.path          },
                    {"matched_line",   r.matched_line  },
                    {"severity",       r.severity      },
                    {"created_at",     r.created_at    },
                });
            }
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("GET /api/agents/:id/log-matches failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // GET /api/uptime/:id?days=N — uptime percentage for one agent
    http_->Get("/api/uptime/:id", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "viewer", id))
                return;
            auto agent = store_.get_agent(id);
            if (!agent)
            {
                res.status = 404;
                set_json(res, json{
                                  {"error", "agent not found"}
                });
                return;
            }
            int days = 0;
            if (!query_limit(req, res, "days", 7, validation::limits::max_uptime_days, days))
                return;
            const int64_t now = now_ms();
            const int64_t since = now - (static_cast<int64_t>(days) * 86400LL * 1000LL);
            const int64_t actual = store_.count_metrics_in_window(id, since, now);
            const int64_t window_ms = now - std::max(since, agent->first_seen);
            // A stored interval of 0 would divide by zero; fall back to the 30 s default.
            const int64_t interval_ms = (agent->collection_interval > 0 ? agent->collection_interval : 30) * 1000LL;
            const int64_t expected = window_ms > 0 ? window_ms / interval_ms : 0;
            const double pct =
                expected > 0 ? std::min(100.0, (static_cast<double>(actual) / static_cast<double>(expected)) * 100.0)
                             : 0.0;
            json resp_body = json::object();
            resp_body["agent_id"] = id;
            resp_body["days"] = days;
            resp_body["uptime_percent"] = pct;
            resp_body["actual_samples"] = actual;
            resp_body["expected_samples"] = expected;
            set_json(res, resp_body);
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // GET /api/maintenance-windows — list all maintenance windows
    http_->Get("/api/maintenance-windows", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        auto windows = store_.list_maintenance_windows();
        json arr = json::array();
        for (const auto& w : windows)
        {
            if (is_global_role(session->role) || (w.agent_id != "*" && can_access_agent(*session, w.agent_id)))
                arr.push_back(maintenance_window_to_json(w));
        }
        set_json(res, arr);
    });

    // POST /api/maintenance-windows — create a maintenance window
    http_->Post("/api/maintenance-windows",
                [this, check_body_agent](const httplib::Request& req, httplib::Response& res) {
                    auto session = require_role(req, res, "operator");
                    if (!session)
                        return;
                    try
                    {
                        if (!is_json_content_type(req))
                        {
                            res.status = 415;
                            set_json(res, json{
                                              {"error", "Content-Type must be application/json"}
                            });
                            return;
                        }
                        auto body = parse_json_body(req);
                        MaintenanceWindowRecord rec;
                        rec.agent_id = body.value("agent_id", std::string("*"));
                        rec.start_ms = json_integer(body.at("start_ms"), "start_ms");
                        rec.end_ms = json_integer(body.at("end_ms"), "end_ms");
                        rec.reason = body.value("reason", std::string(""));
                        if (!is_global_role(session->role))
                        {
                            if (rec.agent_id == "*" || !can_access_agent(*session, rec.agent_id))
                            {
                                res.status = 403;
                                set_json(res, json{
                                                  {"error", "maintenance window is outside the user's groups"}
                                });
                                return;
                            }
                        }
                        if (!check_body_agent(res, rec.agent_id, true))
                            return;
                        require_valid(validation::check_text("reason", rec.reason, validation::limits::reason_bytes));
                        rec.created_by = session->username;
                        rec.created_at = now_ms();
                        require_valid(check_timestamp("start_ms", rec.start_ms));
                        require_valid(check_timestamp("end_ms", rec.end_ms));
                        if (rec.end_ms <= rec.start_ms)
                            throw validation::ValidationError("end_ms must be after start_ms");
                        auto window_id = store_.create_maintenance_window(rec);
                        set_json(res, json{
                                          {"window_id", window_id}
                        });
                    }
                    catch (const std::exception& e)
                    {
                        respond_to_exception(req, res, e);
                    }
                });

    // DELETE /api/maintenance-windows/:id — delete a maintenance window
    http_->Delete("/api/maintenance-windows/:id", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        try
        {
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto window_id = *parsed_id;
            const auto windows = store_.list_maintenance_windows();
            const auto found = std::find_if(windows.begin(), windows.end(), [&](const MaintenanceWindowRecord& w) {
                return w.window_id == window_id;
            });
            if (found == windows.end())
            {
                send_error(res, 404, "maintenance window not found");
                return;
            }
            if (!is_global_role(session->role) &&
                (found->agent_id == "*" || !can_access_agent(*session, found->agent_id)))
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "maintenance window is outside the user's groups"}
                });
                return;
            }
            store_.delete_maintenance_window(window_id);
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // POST /api/agents/:id/description — set agent description
    http_->Post("/api/agents/:id/description", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        try
        {
            const auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            const auto body = parse_json_body(req);
            const auto description = body.value("description", std::string(""));
            require_valid(validation::check_text("description", description, validation::limits::note_bytes));
            store_.set_agent_description(id, description);
            LOGF_INFO("Set agent description agent_id=%s by=%s", id.c_str(), session->username.c_str());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // GET /api/settings — return configurable server settings (admin only)
    http_->Post("/api/agents/:id/runbook", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        try
        {
            const auto id = req.path_params.at("id");
            if (!require_agent_access(req, res, "operator", id))
                return;
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            const auto body = parse_json_body(req);
            const auto markdown = body.value("markdown", std::string(""));
            require_valid(validation::check_text("markdown", markdown, validation::limits::markdown_bytes));
            store_.set_agent_runbook(id, markdown);
            LOGF_INFO("Set agent runbook agent_id=%s by=%s", id.c_str(), session->username.c_str());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    http_->Get("/api/settings", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        if (!is_global_role(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        json out = json::object();
        out["webhook_url"] = store_.get_setting("notifications.webhook_url", "");
        // A corrupt stored value falls back to the default instead of failing the page.
        out["offline_after_seconds"] = setting_int(store_, "offline_after_seconds", 120);
        out["escalation_timeout_seconds"] = setting_int(store_, "escalation_timeout_seconds", 3600);
        out["metrics_retention_days"] = setting_int(store_, "metrics_retention_days", 30);
        out["reports_enabled"] = store_.get_setting("reports.enabled", "false") == "true";
        // Effective values: a malformed stored value reads as its default.
        const auto report_schedule = load_report_schedule(store_);
        out["reports_schedule"] = report_schedule.weekly ? "weekly" : "daily";
        out["reports_hour"] = report_schedule.hour;
        out["reports_day_of_week"] = report_schedule.day_of_week;
        out["reports_webhook_url"] = store_.get_setting("reports.webhook_url", "");
        set_json(res, out);
    });

    // PUT /api/settings — update configurable server settings (admin only)
    http_->Put("/api/settings", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        if (!is_global_role(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            const auto body = parse_json_body(req);
            // Issue #147: a truncated URL is a different URL, so an oversize one
            // is rejected. Checked before any setting is written, so this
            // rejection does not leave earlier fields of the request applied.
            for (const char* field : {"webhook_url", "reports_webhook_url"})
            {
                if (body.contains(field))
                    require_valid(validation::check_text(field, body.at(field).get<std::string>(),
                                                         validation::limits::url_bytes));
            }
            if (body.contains("webhook_url"))
                store_.set_setting("notifications.webhook_url", body.at("webhook_url").get<std::string>());
            if (body.contains("offline_after_seconds"))
            {
                const auto v = json_integer(body.at("offline_after_seconds"), "offline_after_seconds");
                if (v < 10 || v > 86400)
                    throw validation::ValidationError("offline_after_seconds must be between 10 and 86400");
                store_.set_setting("offline_after_seconds", std::to_string(v));
            }
            if (body.contains("escalation_timeout_seconds"))
            {
                const auto v = json_integer(body.at("escalation_timeout_seconds"), "escalation_timeout_seconds");
                if (v < 60 || v > 604800)
                    throw validation::ValidationError("escalation_timeout_seconds must be between 60 and 604800");
                store_.set_setting("escalation_timeout_seconds", std::to_string(v));
            }
            if (body.contains("metrics_retention_days"))
            {
                const auto v = json_integer(body.at("metrics_retention_days"), "metrics_retention_days");
                if (v < 1 || v > 365)
                    throw validation::ValidationError("metrics_retention_days must be between 1 and 365");
                store_.set_setting("metrics_retention_days", std::to_string(v));
            }
            if (body.contains("reports_enabled"))
                store_.set_setting("reports.enabled", body.at("reports_enabled").get<bool>() ? "true" : "false");
            if (body.contains("reports_schedule"))
            {
                const auto v = body.at("reports_schedule").get<std::string>();
                if (v != "daily" && v != "weekly")
                    throw validation::ValidationError("reports_schedule must be 'daily' or 'weekly'");
                store_.set_setting("reports.schedule", v);
            }
            if (body.contains("reports_hour"))
            {
                const auto v = json_integer(body.at("reports_hour"), "reports_hour");
                if (v < 0 || v > 23)
                    throw validation::ValidationError("reports_hour must be between 0 and 23");
                store_.set_setting("reports.hour", std::to_string(v));
            }
            if (body.contains("reports_day_of_week"))
            {
                const auto v = json_integer(body.at("reports_day_of_week"), "reports_day_of_week");
                if (v < 0 || v > 6)
                    throw validation::ValidationError("reports_day_of_week must be between 0 and 6");
                store_.set_setting("reports.day_of_week", std::to_string(v));
            }
            if (body.contains("reports_webhook_url"))
                store_.set_setting("reports.webhook_url", body.at("reports_webhook_url").get<std::string>());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // POST /api/reports/send — immediately generate and send a fleet digest (admin only)
    http_->Post("/api/reports/send", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        if (!is_global_role(session->role))
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        const auto ts = now_ms();
        const auto payload = build_report_json(store_, ts);
        // Runs on this API request thread, not the data plane, so it can wait
        // for the endpoint. Only a 2xx response counts as sent.
        const auto notification = build_report_notification(store_, ts);
        const bool sent = notification && is_success_status(deliver_notification(*notification));
        json out;
        out["sent"] = sent;
        out["report"] = payload;
        set_json(res, out);
    });

    // PUT /api/users/:id/disable — disable a user account (admin only, not built-in)
    http_->Put("/api/users/:id/disable", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        if (normalize_role(session->role) != "global_admin")
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto user_id = *parsed_id;
            const auto affected = store_.disable_user(user_id);
            if (affected == 0)
            {
                // SEC-14: unknown id or the built_in guard refused the change;
                // a silent {"ok":true} hid both cases.
                res.status = 404;
                set_json(res, json{
                                  {"error", "user not found or built-in"}
                });
                return;
            }
            LOGF_INFO("Disabled user user_id=%lld", static_cast<long long>(user_id));
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // PUT /api/users/:id/enable — re-enable a user account (admin only)
    http_->Put("/api/users/:id/enable", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        if (normalize_role(session->role) != "global_admin")
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto user_id = *parsed_id;
            const auto users = store_.list_users();
            if (std::none_of(users.begin(), users.end(), [&](const UserRecord& u) {
                    return u.user_id == user_id;
                }))
            {
                send_error(res, 404, "user not found");
                return;
            }
            store_.enable_user(user_id);
            LOGF_INFO("Enabled user user_id=%lld", static_cast<long long>(user_id));
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // DELETE /api/users/:id — delete a user (admin only, not built-in)
    http_->Delete("/api/users/:id", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        if (normalize_role(session->role) != "global_admin")
        {
            res.status = 403;
            set_json(res, json{
                              {"error", "permission denied"}
            });
            return;
        }
        try
        {
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto user_id = *parsed_id;
            const auto affected = store_.delete_user(user_id);
            if (affected == 0)
            {
                // SEC-14: unknown id or the built_in guard refused the change.
                res.status = 404;
                set_json(res, json{
                                  {"error", "user not found or built-in"}
                });
                return;
            }
            LOGF_INFO("Deleted user user_id=%lld", static_cast<long long>(user_id));
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // PUT /api/users/:id/password — change a user's password (admin changes any, user changes own)
    http_->Put("/api/users/:id/password", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "viewer");
        if (!session)
            return;
        try
        {
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto user_id = *parsed_id;
            const auto target_user = [&]() -> std::optional<UserRecord> {
                for (const auto& u : store_.list_users())
                    if (u.user_id == user_id)
                        return u;
                return std::nullopt;
            }();
            if (!target_user)
            {
                send_error(res, 404, "user not found");
                return;
            }
            // Non-admins can only change their own password
            if (normalize_role(session->role) != "global_admin" && target_user->username != session->username)
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "forbidden"}
                });
                return;
            }
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            const auto body = parse_json_body(req);
            const auto password = body.at("password").get<std::string>();
            require_valid(validation::check_text("password", password, validation::limits::password_bytes, true));
            store_.update_user_password(user_id, hash_password(password));
            LOGF_INFO("Changed password for user_id=%lld by=%s", static_cast<long long>(user_id),
                      session->username.c_str());
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // GET /api/silences — list active and future silence rules (operator+)
    http_->Get("/api/silences", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        auto silences = store_.list_silences();
        json arr = json::array();
        for (const auto& s : silences)
        {
            if (is_global_role(session->role) || (s.agent_id != "*" && can_access_agent(*session, s.agent_id)))
                arr.push_back(silence_to_json(s));
        }
        set_json(res, arr);
    });

    // POST /api/silences — create a silence rule (operator+)
    http_->Post("/api/silences", [this, check_body_agent](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        try
        {
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            const auto body = parse_json_body(req);
            SilenceRecord rec;
            rec.agent_id = body.value("agent_id", std::string("*"));
            rec.indicator = body.value("indicator", std::string("*"));
            rec.reason = body.value("reason", std::string(""));
            if (!is_global_role(session->role))
            {
                if (rec.agent_id == "*" || !can_access_agent(*session, rec.agent_id))
                {
                    res.status = 403;
                    set_json(res, json{
                                      {"error", "silence is outside the user's groups"}
                    });
                    return;
                }
            }
            if (!check_body_agent(res, rec.agent_id, true))
                return;
            require_valid(validation::check_text("reason", rec.reason, validation::limits::reason_bytes));
            require_valid(validation::check_text("indicator", rec.indicator, validation::limits::name_bytes, true));
            rec.until_ms = json_integer(body.at("until_ms"), "until_ms");
            require_valid(check_timestamp("until_ms", rec.until_ms));
            rec.created_by = session->username;
            rec.created_at = now_ms();
            if (rec.until_ms <= rec.created_at)
                throw validation::ValidationError("until_ms must be in the future");
            const auto silence_id = store_.create_silence(rec);
            LOGF_INFO("Created silence silence_id=%lld agent_id=%s indicator=%s by=%s",
                      static_cast<long long>(silence_id), rec.agent_id.c_str(), rec.indicator.c_str(),
                      session->username.c_str());
            set_json(res, json{
                              {"silence_id", silence_id}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // DELETE /api/silences/:id — remove a silence rule (operator+)
    http_->Delete("/api/silences/:id", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = require_role(req, res, "operator");
        if (!session)
            return;
        try
        {
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto silence_id = *parsed_id;
            const auto silences = store_.list_silences();
            const auto found = std::find_if(silences.begin(), silences.end(), [&](const SilenceRecord& sl) {
                return sl.silence_id == silence_id;
            });
            if (found == silences.end())
            {
                send_error(res, 404, "silence not found");
                return;
            }
            if (!is_global_role(session->role) &&
                (found->agent_id == "*" || !can_access_agent(*session, found->agent_id)))
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "silence is outside the user's groups"}
                });
                return;
            }
            store_.delete_silence(silence_id);
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // GET /api/agents/:id/history?limit=N — status history for one agent (viewer+)
    http_->Get("/api/agents/:id/history", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            const auto id = req.path_params.at("id");
            // SEC-11: history carries indicator transitions and alert
            // messages for one agent — enforce the same group scoping as
            // every other per-agent endpoint.
            if (!require_agent_access(req, res, "viewer", id))
                return;
            int limit = 0;
            if (!query_limit(req, res, "limit", validation::limits::default_history_limit,
                             validation::limits::max_history_limit, limit))
                return;
            auto rows = store_.list_status_history(id, limit);
            json arr = json::array();
            for (const auto& h : rows)
                arr.push_back(status_history_to_json(h));
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // ── Views ─────────────────────────────────────────────────────────────────

    auto view_to_json = [](const ViewRecord& v) -> json {
        return {
            {"view_id",        v.view_id       },
            {"name",           v.name          },
            {"owner_user_id",  v.owner_user_id },
            {"owner_username", v.owner_username},
            {"is_public",      v.is_public     },
            {"group_id",       v.group_id      },
            {"agent_ids",      v.agent_ids     },
            {"created_at",     v.created_at    },
        };
    };

    // 404 when the view names an agent or group that does not exist. Answers on
    // res and returns false in that case.
    auto view_references_exist = [this, first_missing_group](httplib::Response& res,
                                                             const std::vector<std::string>& agent_ids,
                                                             int64_t group_id) {
        for (const auto& agent_id : agent_ids)
        {
            if (!store_.get_agent(agent_id))
            {
                send_error(res, 404, "agent " + agent_id + " not found");
                return false;
            }
        }
        if (group_id > 0 && first_missing_group({group_id}))
        {
            send_error(res, 404, "group " + std::to_string(group_id) + " not found");
            return false;
        }
        return true;
    };

    // Size limits for a view's name and agent list (400 when exceeded).
    auto validate_view_name = [](const std::string& name) {
        require_valid(validation::check_text("name", name, validation::limits::name_bytes, true));
    };
    auto validate_view_agents = [](const std::vector<std::string>& agent_ids) {
        require_valid(validation::check_count("agent_ids", agent_ids.size(), validation::limits::max_ids_per_request));
        for (const auto& agent_id : agent_ids)
            require_valid(
                validation::check_text("agent_ids entry", agent_id, validation::limits::agent_id_bytes, true));
    };

    // GET /api/views — list views accessible to current user (own + public)
    http_->Get("/api/views", [this, view_to_json](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "viewer");
            if (!session)
                return;
            auto rows = store_.list_views(is_global_role(session->role) ? 0 : session->user_id);
            json arr = json::array();
            for (const auto& v : rows)
            {
                if (group_visible_to_session(store_, *session, v.group_id))
                    arr.push_back(view_to_json(v));
            }
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("GET /api/views failed: %s", e.what());
            res.status = 500;
            set_json(res, json{
                              {"error", "internal error"}
            });
        }
    });

    // POST /api/views — create a view (operator+)
    http_->Post("/api/views", [this, view_to_json, validate_view_name, validate_view_agents,
                               view_references_exist](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "operator");
            if (!session)
                return;
            auto body = parse_json_body(req);
            ViewRecord rec;
            rec.name = body.at("name").get<std::string>();
            rec.owner_user_id = session->user_id;
            rec.is_public = body.value("is_public", false);
            rec.group_id = body.value("group_id", static_cast<int64_t>(0));
            if (!is_global_role(session->role))
            {
                const auto groups = store_.get_user_groups(session->user_id);
                if (std::find(groups.begin(), groups.end(), rec.group_id) == groups.end())
                    throw validation::ValidationError("view group is outside the user's groups");
            }
            if (body.contains("agent_ids"))
            {
                if (!body["agent_ids"].is_array())
                    throw validation::ValidationError("agent_ids must be an array of agent ids");
                rec.agent_ids = body["agent_ids"].get<std::vector<std::string>>();
            }
            validate_view_name(rec.name);
            validate_view_agents(rec.agent_ids);
            // SEC-11: a view may only reference agents its creator can see.
            if (!is_global_role(session->role))
            {
                for (const auto& agent_id : rec.agent_ids)
                {
                    if (!can_access_agent(*session, agent_id))
                        throw validation::ValidationError("view references an agent outside your access");
                }
            }
            if (!view_references_exist(res, rec.agent_ids, rec.group_id))
                return;
            rec.created_at = now_ms();
            const auto id = store_.create_view(rec);
            rec.view_id = id;
            rec.owner_username = session->username;
            res.status = 201;
            set_json(res, view_to_json(rec));
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // GET /api/views/:id
    http_->Get("/api/views/:id", [this, view_to_json](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "viewer");
            if (!session)
                return;
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            auto v = store_.get_view(*parsed_id);
            if (!v)
            {
                res.status = 404;
                set_json(res, json{
                                  {"error", "not found"}
                });
                return;
            }
            if (!group_visible_to_session(store_, *session, v->group_id))
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "forbidden"}
                });
                return;
            }
            set_json(res, view_to_json(*v));
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // PUT /api/views/:id — update (owner or admin)
    http_->Put("/api/views/:id", [this, view_to_json, validate_view_name, validate_view_agents,
                                  view_references_exist](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "operator");
            if (!session)
                return;
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto id = *parsed_id;
            auto existing = store_.get_view(id);
            if (!existing)
            {
                res.status = 404;
                set_json(res, json{
                                  {"error", "not found"}
                });
                return;
            }
            if (existing->owner_user_id != session->user_id && !is_global_role(session->role))
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "forbidden"}
                });
                return;
            }
            auto body = parse_json_body(req);
            const auto stored_agent_ids = existing->agent_ids;
            existing->name = body.value("name", existing->name);
            existing->is_public = body.value("is_public", existing->is_public);
            existing->group_id = body.value("group_id", existing->group_id);
            if (!is_global_role(session->role))
            {
                const auto groups = store_.get_user_groups(session->user_id);
                if (std::find(groups.begin(), groups.end(), existing->group_id) == groups.end())
                    throw validation::ValidationError("view group is outside the user's groups");
            }
            if (body.contains("agent_ids"))
            {
                if (!body["agent_ids"].is_array())
                    throw validation::ValidationError("agent_ids must be an array of agent ids");
                existing->agent_ids = body["agent_ids"].get<std::vector<std::string>>();
            }
            // Only what the request supplies is validated: a rename must not fail on a
            // legacy agent list it did not touch.
            if (body.contains("name"))
                validate_view_name(existing->name);
            if (body.contains("agent_ids"))
                validate_view_agents(existing->agent_ids);
            // SEC-11: a view may only reference agents its editor can see.
            if (!is_global_role(session->role))
            {
                for (const auto& agent_id : existing->agent_ids)
                {
                    if (!can_access_agent(*session, agent_id))
                        throw validation::ValidationError("view references an agent outside your access");
                }
            }
            // Only references the request adds are checked, so a view that still holds
            // an old stale id can be renamed or re-saved with it.
            std::vector<std::string> added_agent_ids;
            if (body.contains("agent_ids"))
            {
                for (const auto& agent_id : existing->agent_ids)
                {
                    if (std::find(stored_agent_ids.begin(), stored_agent_ids.end(), agent_id) == stored_agent_ids.end())
                        added_agent_ids.push_back(agent_id);
                }
            }
            if (!view_references_exist(res, added_agent_ids, body.contains("group_id") ? existing->group_id : 0))
                return;
            store_.update_view(*existing);
            set_json(res, view_to_json(*existing));
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // DELETE /api/views/:id — owner or admin
    http_->Delete("/api/views/:id", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "operator");
            if (!session)
                return;
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto id = *parsed_id;
            auto existing = store_.get_view(id);
            if (!existing)
            {
                res.status = 404;
                set_json(res, json{
                                  {"error", "not found"}
                });
                return;
            }
            if (existing->owner_user_id != session->user_id && !is_global_role(session->role))
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "forbidden"}
                });
                return;
            }
            store_.delete_view(id);
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // ── Runbooks ──────────────────────────────────────────────────────────────

    // GET /api/runbooks — list runbooks visible to the session (viewer+)
    http_->Get("/api/runbooks", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "viewer");
            if (!session)
                return;
            auto rows = store_.list_runbooks();
            json arr = json::array();
            for (const auto& r : rows)
            {
                // SEC-11: generic runbooks (no agent_id) are shared knowledge;
                // agent-specific ones are only visible to sessions that can
                // already see that agent.
                if (r.agent_id.empty() || is_global_role(session->role) || can_access_agent(*session, r.agent_id))
                    arr.push_back(runbook_to_json(r));
            }
            set_json(res, arr);
        }
        catch (const std::exception& e)
        {
            LOGF_WARNING("GET /api/runbooks failed: %s", e.what());
            send_internal_error(res);
        }
    });

    // POST /api/runbooks — create a runbook (admin only)
    http_->Post("/api/runbooks", [this, check_body_agent](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "viewer");
            if (!session)
                return;
            if (normalize_role(session->role) != "global_admin")
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "permission denied"}
                });
                return;
            }
            if (!is_json_content_type(req))
            {
                res.status = 415;
                set_json(res, json{
                                  {"error", "Content-Type must be application/json"}
                });
                return;
            }
            const auto body = parse_json_body(req);
            RunbookRecord rec;
            // SEC-11: an optional agent_id scopes the runbook to one agent;
            // it is only shown to sessions that can see that agent.
            rec.agent_id = body.value("agent_id", std::string(""));
            rec.indicator = body.value("indicator", std::string("*"));
            rec.status = body.at("status").get<std::string>();
            rec.url = body.at("url").get<std::string>();
            rec.notes = body.value("notes", std::string(""));
            rec.created_by = session->username;
            rec.created_at = now_ms();
            // An empty agent_id is a generic runbook; otherwise the agent must exist.
            if (!rec.agent_id.empty() && !check_body_agent(res, rec.agent_id, false))
                return;
            require_valid(validation::check_text("indicator", rec.indicator, validation::limits::name_bytes, true));
            require_valid(validation::check_text("url", rec.url, validation::limits::url_bytes, true));
            require_valid(validation::check_text("notes", rec.notes, validation::limits::note_bytes));
            if (rec.url.rfind("https://", 0) != 0 && rec.url.rfind("http://", 0) != 0)
                throw validation::ValidationError("url must start with https:// or http://");
            if (rec.status != "yellow" && rec.status != "amber" && rec.status != "red")
                throw validation::ValidationError("status must be yellow, amber, or red");
            const auto id = store_.create_runbook(rec);
            rec.runbook_id = id;
            res.status = 201;
            set_json(res, runbook_to_json(rec));
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });

    // DELETE /api/runbooks/:id — delete a runbook (admin only)
    http_->Delete("/api/runbooks/:id", [this](const httplib::Request& req, httplib::Response& res) {
        try
        {
            auto session = require_role(req, res, "viewer");
            if (!session)
                return;
            if (normalize_role(session->role) != "global_admin")
            {
                res.status = 403;
                set_json(res, json{
                                  {"error", "permission denied"}
                });
                return;
            }
            const auto parsed_id = path_id(req, res);
            if (!parsed_id)
                return;
            const auto runbooks = store_.list_runbooks();
            if (std::none_of(runbooks.begin(), runbooks.end(), [&](const RunbookRecord& r) {
                    return r.runbook_id == *parsed_id;
                }))
            {
                send_error(res, 404, "runbook not found");
                return;
            }
            store_.delete_runbook(*parsed_id);
            set_json(res, json{
                              {"ok", true}
            });
        }
        catch (const std::exception& e)
        {
            respond_to_exception(req, res, e);
        }
    });
}

} // namespace thewatcher::server
