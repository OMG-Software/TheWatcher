#pragma once

#include "common/log_settings.hpp"

#include <filesystem>
#include <optional>
#include <string>

namespace thewatcher::agent
{

struct AgentConfig
{
    std::string agent_id;
    std::string server_address = "tcp://127.0.0.1:5555";
    std::string enrollment_address = "tcp://127.0.0.1:5556";
    std::string server_public_key; // z85, 40 chars - set after enrollment
    std::string server_public_key_fingerprint;
    std::string agent_public_key; // z85, 40 chars
    std::string agent_secret_key; // z85, 40 chars
    // SEC-08: when false (default), an enrollment reply without a server key
    // pin is a hard error — the data plane never connects without CURVE
    // silently. Set via ALLOW_INSECURE=1 in the config or --insecure.
    bool allow_insecure = false;
    // Process-local --insecure opt-in. Never persisted by save(), so a one-off
    // CLI flag does not become a permanent ALLOW_INSECURE=1 in the config file.
    bool allow_insecure_cli = false;
    int collection_interval = 30;
    int heartbeat_interval = 5;
    int process_limit = 25;
    // Log file level and rotation. Config keys LOG_LEVEL, LOG_MAX_SIZE_MB and
    // LOG_MAX_FILES; an invalid value makes load_or_create throw
    // std::invalid_argument.
    thewatcher::logging::LogSettings log;
    std::string config_path;
    // SEC-05: pre-shared enrollment token, required by servers that
    // configure ENROLLMENT_TOKEN. Empty when unused.
    std::string enrollment_token;

    // Issue #150: the file values of fields replaced by a command-line
    // override. save() writes these, not the overrides, so --server,
    // --enrollment and --server-key apply to the running process only.
    // nullopt means "not overridden": save() writes the current value.
    std::optional<std::string> file_server_address;
    std::optional<std::string> file_enrollment_address;
    std::optional<std::string> file_server_public_key;
    std::optional<std::string> file_server_public_key_fingerprint;

    // Applies the non-empty command-line overrides for this process and
    // remembers the file values they replace (issue #150). Any override also
    // keeps the file's server key and fingerprint pin: enrollment may learn
    // another server's key in this process, and that must not be saved next
    // to the file's own endpoints.
    void apply_cli_overrides(const std::string& server, const std::string& enrollment, const std::string& server_key);

    static AgentConfig load_or_create(const std::filesystem::path& path);
    // For package and installer scripts (--init-config): creates the config at
    // path for an agent that reports to server_host and returns true. The file
    // has a new agent id and CURVE keypair, THEWATCHER_SERVER, and
    // ENROLLMENT_TOKEN when enrollment_token is non-empty. An existing file is
    // neither read nor written and the function returns false, so it is safe on
    // every upgrade. server_host is a host name, an IPv4 address or a bracketed
    // IPv6 address; a port or tcp:// prefix is accepted and ignored, as for
    // THEWATCHER_SERVER. Throws std::invalid_argument for an empty host or one
    // with whitespace or control characters, a value that names no host (only a
    // port or a scheme) or an unbracketed IPv6 address, and
    // std::runtime_error for a token with a line break or a path that cannot be
    // inspected or written. Nothing is written when it throws.
    static bool create_installed(const std::filesystem::path& path, const std::string& server_host,
                                 const std::string& enrollment_token);
    // Writes the config as KEY=VALUE lines, atomically: an owner-only temp file
    // in the same directory is flushed and renamed over the target (it holds
    // the CURVE secret key). Throws std::runtime_error if any value contains
    // CR or LF (issue #148) or a write or rename fails (issue #149).
    // ALLOW_INSECURE is written only when allow_insecure is set;
    // allow_insecure_cli is never persisted. Fields overridden on the
    // command line are written with their file values (issue #150).
    // ENROLLMENT_TOKEN is written only when non-empty.
    void save(const std::filesystem::path& path) const;

    static std::filesystem::path default_path();
};

} // namespace thewatcher::agent
