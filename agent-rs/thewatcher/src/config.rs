//! `TheWatcherAgent.conf` (port of `agent/config.hpp` and `agent/config.cpp`).
//!
//! The file is KEY=VALUE lines, shared with the C++ agent: either agent must
//! read a file the other wrote and write one the other can read. It holds the
//! CURVE secret key, so it is written atomically and owner-only
//! (see `secure_file`).

use std::path::{Path, PathBuf};

use crate::log_settings::LogSettings;

/// A config file that could not be read, parsed, created or written. The
/// message names the key or path at fault.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A value or argument is invalid (the C++ agent's std::invalid_argument).
    #[error("{0}")]
    Invalid(String),
    /// Reading, writing or inspecting the file failed (std::runtime_error).
    #[error("{0}")]
    Io(String),
}

#[derive(Clone, PartialEq)]
pub struct AgentConfig {
    pub agent_id: String,
    pub server_address: String,
    pub enrollment_address: String,
    /// Z85, 40 characters; learned at enrollment.
    pub server_public_key: String,
    pub server_public_key_fingerprint: String,
    /// Z85, 40 characters.
    pub agent_public_key: String,
    /// Z85, 40 characters. Never logged.
    pub agent_secret_key: String,
    /// SEC-08: when false (the default) an enrollment reply without a server
    /// key pin is a hard error. `ALLOW_INSECURE=1` in the file.
    pub allow_insecure: bool,
    /// Process-local `--insecure`; never written by `save`.
    pub allow_insecure_cli: bool,
    pub collection_interval: i32,
    pub heartbeat_interval: i32,
    pub process_limit: i32,
    /// `LOG_LEVEL`, `LOG_MAX_SIZE_MB`, `LOG_MAX_FILES`.
    pub log: LogSettings,
    pub config_path: String,
    /// SEC-05 pre-shared enrollment token; empty when unused.
    pub enrollment_token: String,
    /// Issue #150: the file values of fields replaced by a command-line
    /// override. `save` writes these, not the overrides. `None` means "not
    /// overridden": `save` writes the current value.
    pub file_server_address: Option<String>,
    pub file_enrollment_address: Option<String>,
    pub file_server_public_key: Option<String>,
    pub file_server_public_key_fingerprint: Option<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            agent_id: String::new(),
            server_address: "tcp://127.0.0.1:5555".to_string(),
            enrollment_address: "tcp://127.0.0.1:5556".to_string(),
            server_public_key: String::new(),
            server_public_key_fingerprint: String::new(),
            agent_public_key: String::new(),
            agent_secret_key: String::new(),
            allow_insecure: false,
            allow_insecure_cli: false,
            collection_interval: 30,
            heartbeat_interval: 5,
            process_limit: 25,
            log: LogSettings::default(),
            config_path: String::new(),
            enrollment_token: String::new(),
            file_server_address: None,
            file_enrollment_address: None,
            file_server_public_key: None,
            file_server_public_key_fingerprint: None,
        }
    }
}

// The secret key and the enrollment token must never reach a log.
impl std::fmt::Debug for AgentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentConfig")
            .field("agent_id", &self.agent_id)
            .field("server_address", &self.server_address)
            .field("enrollment_address", &self.enrollment_address)
            .field("server_public_key", &self.server_public_key)
            .field("server_public_key_fingerprint", &self.server_public_key_fingerprint)
            .field("agent_public_key", &self.agent_public_key)
            .field("agent_secret_key", &"<redacted>")
            .field("allow_insecure", &self.allow_insecure)
            .field("allow_insecure_cli", &self.allow_insecure_cli)
            .field("collection_interval", &self.collection_interval)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("process_limit", &self.process_limit)
            .field("log", &self.log)
            .field("config_path", &self.config_path)
            .field(
                "enrollment_token",
                &if self.enrollment_token.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .finish_non_exhaustive()
    }
}

impl AgentConfig {
    /// Applies the non-empty command-line overrides for this process and
    /// remembers the file values they replace (issue #150).
    pub fn apply_cli_overrides(&mut self, _server: &str, _enrollment: &str, _server_key: &str) {
        todo!("config workstream")
    }

    /// Loads the config at `path`, creating it (new agent id and key pair)
    /// when it does not exist.
    pub fn load_or_create(_path: &Path) -> Result<Self, ConfigError> {
        todo!("config workstream")
    }

    /// For package and installer scripts (`--init-config`): creates the config
    /// for an agent reporting to `server_host` and returns `Ok(true)`; an
    /// existing file is neither read nor written and gives `Ok(false)`.
    pub fn create_installed(_path: &Path, _server_host: &str, _enrollment_token: &str) -> Result<bool, ConfigError> {
        todo!("config workstream")
    }

    /// Writes the config atomically and owner-only.
    pub fn save(&self, _path: &Path) -> Result<(), ConfigError> {
        todo!("config workstream")
    }

    /// The platform default config path.
    pub fn default_path() -> PathBuf {
        todo!("config workstream")
    }
}
